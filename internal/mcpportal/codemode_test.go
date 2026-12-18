package mcpportal

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

func TestCodeModeOverrides(t *testing.T) {
	for _, mode := range []string{"disabled", "offer", "default", "required"} {
		t.Run(mode, func(t *testing.T) {
			c := configFor(config.MCPServer{Tools: map[string]config.Tool{"read": {Status: "approved"}}})
			c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: []string{"docs"}, CodeMode: mode}}
			f := setup(t, c)
			for _, override := range []string{"", "true", "false"} {
				w := post(t, f, "alice", "/mcp", "tools/list", nil, map[string]string{"X-MCP-Code-Mode": override})
				var resp struct {
					Result struct{ Tools []struct{ Name string } }
				}
				must(t, json.Unmarshal(w.Body.Bytes(), &resp))
				tools := resp.Result.Tools
				if mode == "required" || mode == "default" && override != "false" || mode == "offer" && override == "true" {
					if len(tools) != 2 || tools[0].Name != "search" || tools[1].Name != "execute" {
						t.Fatalf("override %q: %s", override, w.Body)
					}
				} else if len(tools) != 1 || tools[0].Name != "read" {
					t.Fatalf("override %q: %s", override, w.Body)
				}
			}
		})
	}
}

func TestCodeModeRedactComputedResult(t *testing.T) {
	c := configFor(config.MCPServer{})
	c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: []string{"docs"}, CodeMode: "required"}}
	c.DLP = config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"canary": "canary-secret"}}
	f := setup(t, c)
	r := tool(t, f, "alice", "execute", map[string]any{"code": `'canary-'+'secret'`})
	expect(t, r, "[REDACTED]")
	if strings.Contains(string(r.Result), "canary-secret") {
		t.Fatal("computed result leaked")
	}
}

func TestCodeMode(t *testing.T) {
	c := configFor(config.MCPServer{AuthMode: "per_user_oauth", Tools: map[string]config.Tool{"read": {Status: "approved", Alias: "get"}, "write": {Status: "approved"}, "private": {Status: "approved"}}})
	c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: []string{"docs"}, CodeMode: "required", MaxCalls: 2, Timeout: 350 * time.Millisecond}}
	c.MCPPortal.Policies = []config.MCPPolicy{{Tools: []string{"read"}, Expression: `args.path.startsWith("/")`}, {Tools: []string{"private"}}}
	c.DLP = config.DLPConfig{Enabled: true, Action: "block", Patterns: map[string]string{"canary": "canary-secret"}}
	f := setup(t, c)
	f.grant(t, "alice")
	expect(t, rpc(t, f, "alice", "tools/list", nil), "execute")
	search := tool(t, f, "alice", "search", map[string]any{"query": "document"})
	expect(t, search, "get")
	expect(t, search, "inputSchema")
	if strings.Contains(string(search.Result), "private") {
		t.Fatal("search returned unrelated tool")
	}
	expectError(t, tool(t, f, "alice", "get", nil), -32003)
	expect(t, tool(t, f, "alice", "execute", map[string]any{"tool": "get", "arguments": map[string]any{"path": "/a"}}), "read:alice-grant:/a")
	js := func(code string) response { return tool(t, f, "alice", "execute", map[string]any{"code": code}) }
	expect(t, js(`mcp.listTools().map(t=>t.name).join(',')`), "private,get")
	expect(t, js(`const one=mcp.call('get',{path:'/first'});return mcp.call('get',{path:'/second/'+one.content[0].text})`), "read:alice-grant:/second/read:alice-grant:/first")
	expect(t, js(`async () => (await mcp.call('get',{path:'/async'})).content[0].text`), "read:alice-grant:/async")
	expect(t, js(`[typeof process,typeof require,typeof fetch,typeof Deno].join(',')`), "undefined,undefined,undefined,undefined")
	if f.calls.Load() != 4 {
		t.Fatal("unexpected upstream invocation count", f.calls.Load())
	}
	expectError(t, js(`mcp.call('write',{})`), -32003)
	expectError(t, js(`mcp.call('get',{path:'denied'})`), -32003)
	expectError(t, js(`mcp.call('get',{path:'/canary-'+'secret'})`), -32004)
	expectError(t, tool(t, f, "bob", "execute", map[string]any{"code": `mcp.call('get',{path:'/a'})`}), -32001)
	if f.calls.Load() != 4 {
		t.Fatal("forbidden call reached the upstream")
	}
	expectError(t, js(`mcp.call('private',{})`), -32004)
	expectError(t, js(`for(let i=0;i<3;i++) mcp.call('get',{path:'/limit'});`), -32006)
	if f.calls.Load() != 7 {
		t.Fatal("max calls or result DLP was not enforced", f.calls.Load())
	}
	expectError(t, js(`while(true){}`), -32005)
	events, err := f.audit.Query(t.Context(), telemetry.Filter{Identity: "alice", Limit: 100})
	must(t, err)
	count := 0
	for _, e := range events {
		if e.RequestedTarget == "get" && e.ActualProviderOrServer == "docs" && e.UpstreamIdentity == "alice" && e.Status == 200 {
			count++
		}
	}
	if count != 6 {
		t.Fatalf("missing per-call audit events: %d", count)
	}
}
