package mcpportal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

// Inspect decoded leaves rather than a JSON serialization. Escaped strings
// must not evade matching, nor may redaction alter the JSON structure.
func (s *Server) inspect(ctx context.Context, v any, event *telemetry.Event) (any, error) {
	switch x := v.(type) {
	case string:
		clean, findings, err := s.dlp.Scan(ctx, x)
		if event != nil {
			event.DLPFindings = append(event.DLPFindings, findings...)
		}
		return clean, err
	case map[string]any:
		for key, item := range x {
			k, err := s.inspect(ctx, key, event)
			if err != nil || k != key {
				return nil, blocked
			}
			clean, err := s.inspect(ctx, item, event)
			if err != nil {
				return nil, err
			}
			x[key] = clean
		}
	case []any:
		for i, item := range x {
			clean, err := s.inspect(ctx, item, event)
			if err != nil {
				return nil, err
			}
			x[i] = clean
		}
	}
	return v, nil
}

func (s *Server) record(ctx context.Context, e *telemetry.Event, start time.Time, failure *rpcError) {
	e.DurationMs = time.Since(start).Milliseconds()
	e.Status = 200
	if failure != nil {
		switch failure.Code {
		case -32001:
			e.Status = 401
		case -32003, -32004:
			e.Status = 403
		case -32002:
			e.Status = 502
		case -32603:
			e.Status = 500
		default:
			e.Status = 400
		}
	}
	s.audit.Record(context.WithoutCancel(ctx), *e)
}

func (s *Server) invoke(ctx context.Context, portal, kind, name string, args map[string]any) (result json.RawMessage, failure *rpcError) {
	start := time.Now()
	event := telemetry.Event{Plane: "mcp_portal", RequestedTarget: name, CacheStatus: "BYPASS"}
	defer func() { s.record(ctx, &event, start, failure) }()
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	id := auth.Identity(ctx)
	entries, err := s.entries(ctx, s.db, `WHERE portal_id=? AND kind=? AND alias=?`, portal, kind, name)
	if err != nil {
		return nil, internalFailure
	}
	if len(entries) != 1 {
		return nil, denied
	}
	e := entries[0]
	c := s.cfg.Servers[e.Server]
	event.ActualProviderOrServer = e.Server
	event.UpstreamAuthMode = c.AuthMode
	event.UpstreamIdentity = c.UpstreamIdentity
	switch c.AuthMode {
	case "per_user_oauth":
		event.UpstreamIdentity = id.Subject
	case "service_token", "admin_credential":
		if event.UpstreamIdentity == "" {
			event.UpstreamIdentity = e.Server
		}
	case "":
		event.UpstreamAuthMode = "none"
	}
	if e.Status != "approved" || !s.policy.MCP(id, portal, e.Server, e.Name, args) {
		return nil, denied
	}
	if _, err := s.inspect(ctx, args, &event); err != nil {
		return nil, blocked
	}
	// Redaction can change the arguments used by CEL; the final argument set
	// must also satisfy the policy before it can be sent upstream.
	if len(event.DLPFindings) > 0 && !s.policy.MCP(id, portal, e.Server, e.Name, args) {
		return nil, denied
	}
	credential, err := s.credential(ctx, e.Server)
	if err != nil {
		return nil, s.login(e.Server)
	}
	tool := c.Tools[e.Name]
	var key string
	var raw []byte
	if kind == "tools" && tool.ReadOnly && tool.CacheTTL > 0 {
		key = cache.Key("mcp", portal, e.Server, e.Name, e.SchemaHash, c.AuthMode, event.UpstreamIdentity, args)
		if cached, ok := s.cache.Get(ctx, key); ok {
			event.CacheStatus = "HIT"
			raw = cached
		} else {
			event.CacheStatus = "MISS"
		}
	}
	if raw == nil {
		method := kind + "/call"
		params := map[string]any{"name": e.Name, "arguments": args}
		switch kind {
		case "prompts":
			method = "prompts/get"
		case "resources":
			method = "resources/read"
			params = map[string]any{"uri": e.Name}
		}
		conn, err := s.upstreams[e.Server].transport.connect(ctx, credential)
		if err == nil {
			raw, err = conn.call(ctx, method, params)
			conn.release(err == nil)
		}
		if err != nil {
			if errors.Is(err, errUnauthorized) && c.AuthMode == "per_user_oauth" {
				return nil, s.login(e.Server)
			}
			return nil, upstreamFailure
		}
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&value) != nil || value == nil {
		return nil, upstreamFailure
	}
	if _, err := s.inspect(ctx, value, &event); err != nil {
		return nil, blocked
	}
	if kind == "resources" && e.Name != e.Alias {
		contents, _ := value["contents"].([]any)
		for _, item := range contents {
			if obj, ok := item.(map[string]any); ok && obj["uri"] == e.Name {
				obj["uri"] = e.Alias
			}
		}
	}
	result, err = json.Marshal(value)
	if err != nil {
		return nil, upstreamFailure
	}
	if event.CacheStatus == "MISS" && value["isError"] != true {
		s.cache.Set(ctx, key, result, tool.CacheTTL)
	}
	event.Payload, _ = json.Marshal(map[string]any{"arguments": args, "result": result})
	return result, nil
}
