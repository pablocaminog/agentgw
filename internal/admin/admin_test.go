package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/mcpportal"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

func fixture(t *testing.T) *Server {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg request
		if json.NewDecoder(r.Body).Decode(&msg) != nil {
			w.WriteHeader(400)
			return
		}
		if msg.ID == nil {
			w.WriteHeader(202)
			return
		}
		var result string
		switch msg.Method {
		case "initialize":
			result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}}}`
		case "tools/list":
			result = `{"tools":[{"name":"deploy","description":"untrusted-data","inputSchema":{"type":"object"}}]}`
		case "resources/list":
			result = `{"resources":[]}`
		case "prompts/list":
			result = `{"prompts":[]}`
		default:
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, msg.ID, result)
	}))
	t.Cleanup(upstream.Close)
	c := config.Config{
		Telemetry: config.TelemetryConfig{PayloadStorage: "full"},
		AIGateway: config.AIGatewayConfig{Policies: []config.AIPolicy{{ID: "staff", Groups: []string{"staff"}, Providers: []string{"local"}, Models: []string{"m"}}}},
		MCPPortal: config.MCPPortalConfig{
			Servers:  map[string]config.MCPServer{"ci": {Transport: "streamable_http", URL: upstream.URL}},
			Portals:  map[string]config.Portal{"default": {Servers: []string{"ci"}}},
			Policies: []config.MCPPolicy{{Subjects: []string{"ops"}, Expression: `args.env == 'test'`}},
		},
	}
	db, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	v, err := auth.NewVault(db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(db, c, v)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.New(db, c)
	if err != nil {
		t.Fatal(err)
	}
	d, err := dlp.New(c.DLP)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := telemetry.New(db, c.Telemetry)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rec.Close() })
	m, err := mcpportal.New(db, c, a, p, d, rec, cache.New(db, 10))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return New(a, m, p, rec, func(context.Context) (any, error) { return map[string]string{"health": "ready"}, nil }, func(context.Context) (any, error) { return nil, errors.New("private-credential") })
}

func requestBody(t *testing.T, s *Server, method, path, body string, status int) string {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(w, r)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: got %d (%s)", method, path, w.Code, w.Body.String())
	}
	return w.Body.String()
}

func tokenAccepted(s *Server, secret string) bool {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	s.auth.Middleware("ai", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, r)
	return w.Code == 204
}

func TestAdminAPI(t *testing.T) {
	s := fixture(t)
	const root = "/admin/v1/"
	post := func(path, body string, status int) string { return requestBody(t, s, "POST", root+path, body, status) }
	get := func(path string) string { return requestBody(t, s, "GET", root+path, "", 200) }
	post("tokens", `{"subject":"dev","scopes":["ai"],"id":"dev"} {}`, 400)
	body := post("tokens", `{"subject":"dev","scopes":["ai"],"id":"dev"}`, 201)
	var issued config.Token
	if err := json.Unmarshal([]byte(body), &issued); err != nil || issued.ID != "dev" || issued.Secret == "" || !tokenAccepted(s, issued.Secret) {
		t.Fatal("new credential unusable", err)
	}
	requestBody(t, s, "DELETE", root+"tokens/dev", "", 204)
	if tokenAccepted(s, issued.Secret) {
		t.Fatal("credential still accepted after revocation")
	}
	post("catalog/sync", "", 200)
	var entries []mcpportal.Entry
	if err := json.Unmarshal([]byte(get("catalog")), &entries); err != nil || len(entries) != 1 || entries[0].Status != "disabled" {
		t.Fatalf("unexpected catalog: %+v, %v", entries, err)
	}
	for _, status := range []string{"approved", "disabled"} {
		entries[0].Status = status
		b, err := json.Marshal(entries[0])
		if err != nil {
			t.Fatal(err)
		}
		post("catalog/status", string(b), 200)
		if !strings.Contains(get("catalog"), `"status":"`+status+`"`) {
			t.Fatal("catalog did not persist", status)
		}
	}
	for _, tc := range []struct {
		args    string
		allowed bool
	}{
		{`{"plane":"ai","subject":"ops","provider":"local","model":"m","groups":["staff"]}`, true},
		{`{"plane":"ai","subject":"ops","provider":"local","model":"m"}`, false},
		{`{"plane":"mcp","subject":"ops","portal":"default","server":"ci","tool":"deploy","arguments":{"env":"test"}}`, true},
		{`{"plane":"mcp","subject":"ops","portal":"default","server":"ci","tool":"deploy"}`, false},
	} {
		got := post("simulate", tc.args, 200)
		if !strings.Contains(got, fmt.Sprintf(`"allowed":%t`, tc.allowed)) {
			t.Errorf("%s: %s", tc.args, got)
		}
	}
	s.audit.Record(t.Context(), telemetry.Event{TraceID: "trace-A", Plane: "ai", Identity: "dev", Status: 200, Payload: json.RawMessage(`{"content":"sensitive"}`)})
	s.audit.Record(t.Context(), telemetry.Event{TraceID: "trace-B", Plane: "ai", Identity: "ops", Status: 403})
	result := get("audit?trace_id=trace-A&status=200&identity=dev&limit=2")
	if !strings.Contains(result, "trace-A") || strings.Contains(result, "trace-B") || strings.Contains(result, "sensitive") || strings.Contains(result, issued.Secret) {
		t.Fatal("unexpected audit selection", result)
	}
	requestBody(t, s, "GET", root+"audit?limit=NaN", "", 400)
	metrics := get("metrics")
	if !strings.Contains(metrics, `gateway_mcp_tools{status="disabled"} 1`) || strings.Contains(metrics, issued.Secret) {
		t.Fatal(metrics)
	}
}

func TestAdminMCP(t *testing.T) {
	s := fixture(t)
	if err := s.catalog.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	post := func(body string) string { return requestBody(t, s, "POST", "/admin/mcp", body, 200) }
	init := post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if !strings.Contains(init, `"protocolVersion":"2025-06-18"`) {
		t.Fatal(init)
	}
	requestBody(t, s, "POST", "/admin/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202)
	list := post(`{"jsonrpc":"2.0","id":"x","method":"tools/list"}`)
	for _, name := range []string{"gateway_doctor", "gateway_verify", "mcp_list_pending_tools", "mcp_approve_tool", "token_issue", "token_revoke", "audit_query", "policy_simulate"} {
		if !strings.Contains(list, `"name":"`+name+`"`) {
			t.Errorf("missing %s", name)
		}
	}
	call := func(name, args string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
	}
	pending := post(call("mcp_list_pending_tools", `{}`))
	if !strings.Contains(pending, "deploy") || strings.Contains(pending, "untrusted-data") {
		t.Fatal(pending)
	}
	approve := call("mcp_approve_tool", `{"portal":"default","server":"ci","name":"deploy"}`)
	requestBody(t, s, "POST", "/admin/mcp", strings.Replace(approve, `"id":9007199254740993,`, "", 1), 202)
	if !strings.Contains(post(call("mcp_list_pending_tools", `{}`)), "deploy") {
		t.Fatal("notification approved a tool")
	}
	if got := post(approve); !strings.Contains(got, `"isError":false`) || strings.Contains(post(call("mcp_list_pending_tools", `{}`)), "deploy") {
		t.Fatal(got)
	}
	if got := post(call("gateway_verify", `{}`)); !strings.Contains(got, `"isError":true`) || strings.Contains(got, "private-credential") {
		t.Fatal(got)
	}
	if got := post(call("unknown", `{}`)); !strings.Contains(got, `"code":-32602`) {
		t.Fatal(got)
	}
	got := post(call("token_issue", `{"subject":"dev","scopes":["ai"],"id":"stdio-test"}`))
	var reply struct {
		Result struct{ Content []struct{ Text string } }
	}
	var token config.Token
	if err := json.Unmarshal([]byte(got), &reply); err != nil || len(reply.Result.Content) != 1 || json.Unmarshal([]byte(reply.Result.Content[0].Text), &token) != nil || !tokenAccepted(s, token.Secret) {
		t.Fatal("MCP did not issue a usable token")
	}
	in := strings.Join([]string{`{`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, call("gateway_doctor", `{}`), call("token_revoke", `{"id":"stdio-test"}`)}, "\n")
	var out bytes.Buffer
	if err := s.Stdio(t.Context(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "-32700") || !strings.Contains(lines[1], "ready") || !strings.Contains(lines[1], "9007199254740993") || !strings.Contains(lines[2], `"isError":false`) || tokenAccepted(s, token.Secret) || strings.Contains(out.String(), token.Secret) {
		t.Fatal(out.String())
	}
}
