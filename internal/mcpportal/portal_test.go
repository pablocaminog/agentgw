package mcpportal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type fixture struct {
	*Server
	vault   *auth.Vault
	calls   atomic.Int32
	version atomic.Int32
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func as(user string) context.Context {
	return auth.WithIdentity(context.Background(), auth.VerifiedIdentity{Subject: user, TokenID: user + "-id", AuthMethod: "api_key"})
}

func setup(t *testing.T, c config.Config) *fixture {
	t.Helper()
	f := &fixture{}
	host := httptest.NewServer(http.HandlerFunc(f.upstream))
	t.Cleanup(host.Close)
	keys := []string{}
	for key, server := range c.MCPPortal.Servers {
		if server.URL == "" {
			server.URL = host.URL
			c.MCPPortal.Servers[key] = server
		}
		keys = append(keys, key)
	}
	if c.MCPPortal.Portals == nil {
		c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: keys}}
	}
	c.Server.Origin = "https://gateway.test"
	db, err := sqlite.Open(":memory:")
	must(t, err)
	t.Cleanup(func() { db.Close() })
	f.vault, err = auth.NewVault(db, make([]byte, 32))
	must(t, err)
	svc, err := auth.New(db, c, f.vault)
	must(t, err)
	engine, err := policy.New(db, c)
	must(t, err)
	d, err := dlp.New(c.DLP)
	must(t, err)
	a, err := telemetry.New(db, c.Telemetry)
	must(t, err)
	t.Cleanup(func() { a.Close() })
	f.Server, err = New(db, c, svc, engine, d, a, cache.New(db, 16))
	must(t, err)
	t.Cleanup(func() { f.Close() })
	must(t, f.Sync(context.Background()))
	return f
}

func configFor(server config.MCPServer) config.Config {
	return config.Config{MCPPortal: config.MCPPortalConfig{Servers: map[string]config.MCPServer{"docs": server}}}
}

func (f *fixture) upstream(w http.ResponseWriter, r *http.Request) {
	var req request
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		w.WriteHeader(400)
		return
	}
	var params struct {
		Name, URI, Cursor string
		Arguments         map[string]any
	}
	json.Unmarshal(req.Params, &params)
	var result any
	switch req.Method {
	case "initialize":
		result = map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{"tools": struct{}{}, "prompts": struct{}{}, "resources": struct{}{}}}
	case "notifications/initialized":
		w.WriteHeader(202)
		return
	case "tools/list":
		if params.Cursor == "" {
			result = map[string]any{"tools": []any{map[string]any{"name": "read", "description": fmt.Sprintf("Read a document v%d", f.version.Load()), "inputSchema": map[string]string{"type": "object"}}}, "nextCursor": "page2"}
		} else {
			result = json.RawMessage(`{"tools":[{"name":"write","inputSchema":{"type":"object"}},{"name":"private","inputSchema":{"type":"object"}}]}`)
		}
	case "prompts/list":
		result = json.RawMessage(`{"prompts":[{"name":"help"}]}`)
	case "resources/list":
		result = json.RawMessage(`{"resources":[{"uri":"skill://testing","name":"Testing"}]}`)
	case "prompts/get":
		result = map[string]any{"messages": []any{map[string]any{"role": "user", "content": map[string]string{"type": "text", "text": params.Name}}}}
	case "resources/read":
		result = map[string]any{"contents": []any{map[string]string{"uri": params.URI, "text": "skill body"}}}
	case "tools/call":
		f.calls.Add(1)
		text := params.Name + ":" + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if path, ok := params.Arguments["path"].(string); ok {
			text += ":" + path
		}
		if params.Name == "private" {
			text = "canary-secret"
		}
		output := map[string]any{"content": []any{map[string]string{"type": "text", "text": text}}}
		if params.Arguments["fail"] == true {
			output["isError"] = true
		}
		result = output
	default:
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

func post(t *testing.T, s http.Handler, user, path, method string, params any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "request", "method": method, "params": params})
	must(t, err)
	r := httptest.NewRequestWithContext(as(user), "POST", path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func rpc(t *testing.T, s http.Handler, user, method string, params any) response {
	t.Helper()
	w := post(t, s, user, "/mcp", method, params, nil)
	if w.Code != 200 {
		t.Fatalf("%s: HTTP %d: %s", method, w.Code, w.Body)
	}
	var reply response
	must(t, json.Unmarshal(w.Body.Bytes(), &reply))
	if string(reply.ID) != `"request"` || reply.JSONRPC != "2.0" {
		t.Fatalf("unexpected response %s", w.Body)
	}
	return reply
}

func tool(t *testing.T, s http.Handler, user, name string, args map[string]any) response {
	t.Helper()
	return rpc(t, s, user, "tools/call", map[string]any{"name": name, "arguments": args})
}
func expect(t *testing.T, r response, part string) {
	t.Helper()
	if r.Error != nil || !bytes.Contains(r.Result, []byte(part)) {
		t.Fatalf("expected %q; result=%s error=%v", part, r.Result, r.Error)
	}
}
func expectError(t *testing.T, r response, code int) {
	t.Helper()
	if r.Error == nil || r.Error.Code != code || r.Result != nil {
		t.Fatalf("expected %d; result=%s error=%+v", code, r.Result, r.Error)
	}
}

func TestMCPAnalytics(t *testing.T) {
	c := configFor(config.MCPServer{Transport: "streamable_http", Tools: map[string]config.Tool{
		"read": {Status: "approved", Alias: "lookup", ReadOnly: true, CacheTTL: time.Minute},
	}})
	c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: []string{"docs"}, CodeMode: "offer"}}
	f := setup(t, c)
	must(t, f.SetStatus(t.Context(), "default", "docs", "resources", "skill://testing", "approved"))
	var after int64
	events := func(count int) []telemetry.Event {
		t.Helper()
		rows, err := f.audit.Query(t.Context(), telemetry.Filter{Identity: "alice", AfterID: after})
		must(t, err)
		if len(rows) != count {
			t.Fatalf("expected %d new events, got %+v", count, rows)
		}
		for _, e := range rows {
			after = max(after, e.ID)
			data, err := json.Marshal(e)
			must(t, err)
			if e.Portal != "default" || e.Plane != "mcp_portal" || bytes.Contains(data, []byte("canary")) || bytes.Contains(data, []byte("://")) {
				t.Fatalf("unsafe or unattributed metadata: %s", data)
			}
		}
		return rows
	}
	init := post(t, f, "alice", "/mcp", "initialize", map[string]string{"protocolVersion": protocol}, nil)
	sid := init.Header().Get("Mcp-Session-Id")
	if e := events(1)[0]; sid == "" || e.Operation != "initialize" || e.Outcome != "success" || e.Nested {
		t.Fatal(e)
	}
	post(t, f, "alice", "/mcp", "initialize", nil, map[string]string{"Mcp-Session-Id": sid})
	if e := events(1)[0]; e.RPCCode != -32602 || e.ErrorCode != "invalid_params" || e.Outcome != "error" {
		t.Fatal(e)
	}
	expect(t, rpc(t, f, "alice", "tools/list", nil), "lookup")
	if e := events(1)[0]; e.Operation != "tools/list" || e.Attempts != 0 || e.Nested || e.CodeMode {
		t.Fatal(e)
	}
	expect(t, rpc(t, f, "alice", "resources/read", map[string]string{"uri": "skill://testing"}), "skill body")
	if e := events(1)[0]; e.Operation != "resources/read" || e.Tool != "" || e.Attempts != 1 || e.RequestedTarget != "" {
		t.Fatal(e)
	}
	expectError(t, rpc(t, f, "alice", "resources/read", map[string]string{"uri": "skill://testing?token=canary"}), -32003)
	if e := events(1)[0]; e.RPCCode != -32003 || e.Outcome != "denied" || e.Attempts != 0 {
		t.Fatal(e)
	}
	for _, status := range []string{"MISS", "HIT"} {
		expect(t, tool(t, f, "alice", "lookup", map[string]any{"path": "canary"}), "read:")
		e := events(1)[0]
		if e.Tool != "read" || e.RequestedTarget != "lookup" || e.Transport != "streamable_http" || e.CacheStatus != status || e.Nested || e.Operation != "tools/call" || (e.Attempts == 1) != (status == "MISS") {
			t.Fatal(e)
		}
	}
	code := func(name string, args map[string]any) response {
		t.Helper()
		w := post(t, f, "alice", "/mcp", "tools/call", map[string]any{"name": name, "arguments": args}, map[string]string{"X-MCP-Code-Mode": "true"})
		var reply response
		must(t, json.Unmarshal(w.Body.Bytes(), &reply))
		return reply
	}
	expect(t, code("search", map[string]any{"query": "canary"}), "[]")
	if e := events(1)[0]; e.Tool != "search" || !e.CodeMode || e.Nested || e.Attempts != 0 {
		t.Fatal(e)
	}
	expect(t, code("execute", map[string]any{"tool": "lookup", "arguments": map[string]any{"fail": true}}), `"isError":true`)
	for _, e := range events(2) {
		if !e.CodeMode || e.Status != 200 || e.ErrorCode != "tool_error" || e.Outcome != "error" || e.RPCCode != 0 || e.Nested != (e.Tool == "read") {
			t.Fatal(e)
		}
	}
	expect(t, code("execute", map[string]any{"code": `mcp.call("lookup", {path:"one"}); return mcp.call("lookup", {path:"two"})`}), "two")
	nested := 0
	for _, e := range events(3) {
		if !e.CodeMode || e.Operation != "tools/call" || e.Outcome != "success" {
			t.Fatal(e)
		}
		if e.Nested {
			nested++
			if e.Tool != "read" || e.ActualProviderOrServer != "docs" || e.Attempts != 1 {
				t.Fatal(e)
			}
		} else if e.Tool != "execute" || e.Attempts != 0 {
			t.Fatal(e)
		}
	}
	if nested != 2 {
		t.Fatalf("got %d nested tool invocations, want 2", nested)
	}
}

func TestPortalSessions(t *testing.T) {
	f := setup(t, configFor(config.MCPServer{}))
	w := post(t, f, "alice", "/portals/default/mcp", "initialize", map[string]string{"protocolVersion": "2025-03-26"}, nil)
	sid := w.Header().Get("Mcp-Session-Id")
	if w.Code != 200 || sid == "" || !strings.Contains(w.Body.String(), "2025-03-26") {
		t.Fatal(w.Code, w.Body)
	}
	headers := map[string]string{"Mcp-Session-Id": sid}
	if w := post(t, f, "bob", "/mcp", "ping", nil, headers); w.Code != 404 {
		t.Fatal("cross-user session accepted")
	}
	if w := post(t, f, "alice", "/mcp", "ping", nil, map[string]string{"Origin": "https://untrusted.invalid"}); w.Code != 403 {
		t.Fatal("unsafe origin accepted")
	}
	if w := post(t, f, "alice", "/mcp", "ping", nil, headers); w.Code != 200 {
		t.Fatal(w.Code)
	}
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), auth.Identity(as("alice")))))
	}))
	defer host.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", host.URL+"/mcp", nil)
	must(t, err)
	req.Header.Set("Mcp-Session-Id", sid)
	res, err := host.Client().Do(req)
	must(t, err)
	defer res.Body.Close()
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(res.Status)
	}
	must(t, f.SetStatus(ctx, "default", "docs", "tools", "read", "approved"))
	kind, msg, err := readEvent(scanner(res.Body))
	must(t, err)
	if kind != "message" || !bytes.Contains(msg, []byte("notifications/tools/list_changed")) {
		t.Fatal(kind, string(msg))
	}
	req.Method = "DELETE"
	res2, err := host.Client().Do(req)
	must(t, err)
	res2.Body.Close()
	if res2.StatusCode != 204 {
		t.Fatal(res2.Status)
	}
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatal(err)
	}
	if w := post(t, f, "alice", "/mcp", "ping", nil, headers); w.Code != 404 {
		t.Fatal("deleted session accepted")
	}
}

func (f *fixture) grant(t *testing.T, user string) {
	t.Helper()
	must(t, f.vault.Put(t.Context(), "oauth:"+user, "docs", []byte(`{"access_token":"`+user+`-grant"}`)))
}

func TestPortalOAuthCache(t *testing.T) {
	f := setup(t, configFor(config.MCPServer{AuthMode: "per_user_oauth", RequirePerUser: true, Tools: map[string]config.Tool{"read": {Status: "approved", ReadOnly: true, CacheTTL: time.Minute}, "write": {Status: "approved", CacheTTL: time.Minute}}}))
	missing := rpc(t, f, "alice", "tools/list", nil)
	expectError(t, missing, -32001)
	if missing.Error.Data.(map[string]any)["login_url"] != "https://gateway.test/oauth/mcp/docs/authorize" {
		t.Fatal(missing.Error.Data)
	}
	f.grant(t, "alice")
	expect(t, rpc(t, f, "alice", "tools/list", nil), "read")
	expectError(t, tool(t, f, "bob", "read", nil), -32001)
	f.grant(t, "bob")
	for _, user := range []string{"alice", "bob", "alice", "bob"} {
		expect(t, tool(t, f, user, "read", nil), user+"-grant")
	}
	if f.calls.Load() != 2 {
		t.Fatalf("calls: %d", f.calls.Load())
	}
	for range 2 {
		expect(t, tool(t, f, "alice", "write", nil), "write")
	}
	if f.calls.Load() != 4 {
		t.Error("cached a mutating tool")
	}
	events, err := f.audit.Query(t.Context(), telemetry.Filter{Identity: "alice"})
	must(t, err)
	if !slices.ContainsFunc(events, func(e telemetry.Event) bool {
		return e.CacheStatus == "HIT" && e.UpstreamIdentity == "alice" && e.UpstreamAuthMode == "per_user_oauth"
	}) {
		t.Fatalf("missing OAuth attribution: %+v", events)
	}
	must(t, f.vault.Put(t.Context(), "oauth:alice", "docs", []byte(`{"access_token":"expired","expiry":"2000-01-01T00:00:00Z"}`)))
	expectError(t, tool(t, f, "alice", "read", nil), -32001)
}

func TestPortalDLPAttribution(t *testing.T) {
	for _, mode := range []string{"service_token", "admin_credential"} {
		t.Run(mode, func(t *testing.T) {
			c := configFor(config.MCPServer{AuthMode: mode, Credential: "svc-token", UpstreamIdentity: "service-principal", Tools: map[string]config.Tool{"read": {Status: "approved"}, "private": {Status: "approved"}}})
			c.DLP = config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"custom": "canary-secret"}}
			f := setup(t, c)
			expect(t, tool(t, f, "alice", "read", map[string]any{"path": "canary-secret"}), "read:svc-token:[REDACTED]")
			expect(t, tool(t, f, "alice", "private", nil), "[REDACTED]")
			events, err := f.audit.Query(t.Context(), telemetry.Filter{Identity: "alice"})
			must(t, err)
			if len(events) != 2 {
				t.Fatal(events)
			}
			for _, e := range events {
				if e.UpstreamAuthMode != mode || e.UpstreamIdentity != "service-principal" || e.ActualProviderOrServer != "docs" || !slices.Contains(e.DLPFindings, "custom") {
					t.Fatalf("bad attribution: %+v", e)
				}
			}
		})
	}
	if _, err := newTransport(config.MCPServer{URL: "https://server.test", RequirePerUser: true, AuthMode: "service_token", Credential: "secret"}); err == nil {
		t.Fatal("accepted service credentials when per-user required")
	}
}
