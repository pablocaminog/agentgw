package mcpportal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/approval"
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
	if failure != nil {
		e.RPCCode = failure.Code
		switch failure.Code {
		case -32001:
			e.Status, e.ErrorCode = 401, "authorization_required"
		case -32002:
			e.Status, e.ErrorCode = 502, "upstream_failure"
		case -32003:
			e.Status, e.ErrorCode = 403, "access_denied"
		case -32004:
			e.Status, e.ErrorCode = 403, "dlp_blocked"
		case -32005:
			e.Status, e.ErrorCode = 504, "script_timeout"
		case -32006:
			e.Status, e.ErrorCode = 429, "call_limit"
		case -32007:
			e.Status, e.ErrorCode = 400, "script_error"
		case -32008:
			e.Status, e.ErrorCode = 202, "approval_pending"
		case -32009:
			e.Status, e.ErrorCode = 403, "approval_denied"
		case -32010:
			e.Status, e.ErrorCode = 503, "approval_unavailable"
		case -32601:
			e.Status, e.ErrorCode = 400, "method_not_found"
		case -32602:
			e.Status, e.ErrorCode = 400, "invalid_params"
		case -32603:
			e.Status, e.ErrorCode = 500, "internal_error"
		case -32700:
			e.Status, e.ErrorCode = 400, "parse_error"
		default:
			e.Status, e.ErrorCode = 400, "invalid_request"
		}
	}
	s.audit.Record(context.WithoutCancel(ctx), *e)
}

func (s *Server) attribute(ctx context.Context, event *telemetry.Event, server string) {
	c := s.cfg.Servers[server]
	event.ActualProviderOrServer = server
	event.Transport = c.Transport
	if event.Transport == "" {
		event.Transport = "streamable_http"
	}
	event.UpstreamAuthMode = c.AuthMode
	event.UpstreamIdentity = c.UpstreamIdentity
	switch c.AuthMode {
	case "per_user_oauth":
		event.UpstreamIdentity = auth.Identity(ctx).Subject
	case "service_token", "admin_credential":
		if event.UpstreamIdentity == "" {
			event.UpstreamIdentity = server
		}
	case "":
		event.UpstreamAuthMode = "none"
	}
}

func (s *Server) invoke(ctx context.Context, event *telemetry.Event, kind, name string, args map[string]any) (json.RawMessage, *rpcError) {
	portal := event.Portal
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
	s.attribute(ctx, event, e.Server)
	// Only record resolved catalog identifiers. Resource identifiers are URIs.
	if kind != "resources" && !strings.ContainsAny(e.Alias, ":/?#") {
		event.RequestedTarget = e.Alias
	}
	if kind == "tools" && !strings.ContainsAny(e.Name, ":/?#") {
		event.Tool = e.Name
	}
	if e.Status != "approved" || !s.policy.MCPEntry(id, portal, e.Server, e.Kind, e.Name, args) {
		return nil, denied
	}
	if _, err := s.inspect(ctx, args, event); err != nil {
		return nil, blocked
	}
	// Redaction can change the arguments used by CEL; the final argument set
	// must also satisfy the policy before it can be sent upstream.
	if len(event.DLPFindings) > 0 && !s.policy.MCPEntry(id, portal, e.Server, e.Kind, e.Name, args) {
		return nil, denied
	}
	rule := c.Approval
	if kind == "tools" && !rule.Human() && c.Tools[e.Name].Approval.Mode != "" {
		rule = c.Tools[e.Name].Approval
	}
	if rule.Human() {
		// Re-evaluate live catalog and policy on every retry. The link authorizes
		// only this inspected argument set, never an executable continuation.
		result := s.approvals.Check(ctx, rule, approval.Action{Portal: portal, Server: e.Server, Kind: kind, Name: e.Name, Alias: e.Alias, SchemaHash: e.SchemaHash, Arguments: args})
		event.ApprovalID, event.ApprovalMode, event.ApprovalState = result.ID, result.Mode, result.State
		data := map[string]string{"approval_id": result.ID, "mode": result.Mode, "state": result.State}
		switch result.State {
		case "approved":
		case "pending":
			return nil, &rpcError{Code: -32008, Message: "Approval pending. Wait for the emailed decision, then retry the identical action once.", Data: data}
		case "denied":
			return nil, &rpcError{Code: -32009, Message: "Action denied by reviewer", Data: data}
		default:
			return nil, &rpcError{Code: -32010, Message: "Human approval unavailable", Data: data}
		}
	} else if kind == "tools" {
		event.ApprovalMode, event.ApprovalState = "auto", "auto"
	}
	credential, err := s.credential(ctx, e.Server)
	if err != nil {
		return nil, s.login(e.Server)
	}
	tool := c.Tools[e.Name]
	var key string
	var raw []byte
	if !rule.Human() && kind == "tools" && tool.ReadOnly && tool.CacheTTL > 0 {
		key = cache.Key("mcp", portal, e.Server, e.Name, e.SchemaHash, c.AuthMode, event.UpstreamIdentity, args)
		if cached, ok := s.cache.Get(ctx, key); ok {
			event.CacheStatus = "HIT"
			raw = cached
		} else {
			event.CacheStatus = "MISS"
		}
	}
	if raw == nil {
		params := map[string]any{"name": e.Name, "arguments": args}
		if kind == "resources" {
			params = map[string]any{"uri": e.Name}
		}
		event.Attempts++
		conn, err := s.upstreams[e.Server].transport.connect(ctx, credential)
		if err == nil {
			raw, err = conn.call(ctx, event.Operation, params)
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
	if _, err := s.inspect(ctx, value, event); err != nil {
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
	result, err := json.Marshal(value)
	if err != nil {
		return nil, upstreamFailure
	}
	if kind == "tools" && value["isError"] == true {
		event.ErrorCode = "tool_error"
	} else if event.CacheStatus == "MISS" {
		s.cache.Set(ctx, key, result, tool.CacheTTL)
	}
	event.Payload, _ = json.Marshal(map[string]any{"arguments": args, "result": result})
	return result, nil
}
