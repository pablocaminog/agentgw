package mcpportal

import (
	"bytes"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestCatalog(t *testing.T) {
	c := configFor(config.MCPServer{Tools: map[string]config.Tool{"read": {Alias: "lookup"}}})
	c.MCPPortal.Policies = []config.MCPPolicy{{Subjects: []string{"alice"}}, {Subjects: []string{"bob"}, Tools: []string{"write"}}}
	f := setup(t, c)
	ctx := as("admin")
	rows, err := f.List(ctx)
	must(t, err)
	if len(rows) != 5 {
		t.Fatalf("incomplete paginated sync: %+v", rows)
	}
	for _, e := range rows {
		if e.Status != "disabled" || e.SchemaHash == "" {
			t.Fatalf("bad initial status: %+v", e)
		}
	}
	expect(t, rpc(t, f, "alice", "tools/list", nil), `"tools":[]`)
	expectError(t, tool(t, f, "alice", "lookup", nil), -32003)
	must(t, f.SetStatus(ctx, "default", "docs", "tools", "read", "approved"))
	must(t, f.Sync(ctx))
	expect(t, rpc(t, f, "alice", "tools/list", nil), `"name":"lookup"`)
	expect(t, tool(t, f, "alice", "lookup", nil), "read:")
	expectError(t, tool(t, f, "alice", "read", nil), -32003)
	expect(t, rpc(t, f, "bob", "tools/list", nil), `"tools":[]`)
	expectError(t, tool(t, f, "bob", "lookup", nil), -32003)
	must(t, f.SetStatus(ctx, "default", "docs", "tools", "read", "blocked"))
	expect(t, rpc(t, f, "alice", "tools/list", nil), `"tools":[]`)
	expectError(t, tool(t, f, "alice", "lookup", nil), -32003)
	must(t, f.SetStatus(ctx, "default", "docs", "tools", "read", "approved"))
	f.version.Add(1)
	must(t, f.Sync(ctx))
	expectError(t, tool(t, f, "alice", "lookup", nil), -32003)
	for _, tc := range []struct{ kind, name, method, body string }{{"prompts", "help", "prompts/get", "help"}, {"resources", "skill://testing", "resources/read", "skill body"}} {
		params := map[string]string{identifier(tc.kind): tc.name}
		expectError(t, rpc(t, f, "alice", tc.method, params), -32003)
		must(t, f.SetStatus(ctx, "default", "docs", tc.kind, tc.name, "approved"))
		expect(t, rpc(t, f, "alice", tc.kind+"/list", nil), tc.name)
		expect(t, rpc(t, f, "alice", tc.method, params), tc.body)
	}
}

func TestCatalogCollisions(t *testing.T) {
	disabled := false
	c := configFor(config.MCPServer{DefaultDisabled: &disabled, Prefix: "public"})
	c.MCPPortal.Servers["team"] = config.MCPServer{DefaultDisabled: &disabled}
	f := setup(t, c)
	list := rpc(t, f, "alice", "tools/list", nil)
	expect(t, list, "public__read")
	expect(t, list, "team__read")
	if bytes.Contains(list.Result, []byte(`"name":"read"`)) {
		t.Fatal("ambiguous unqualified name")
	}
	expectError(t, tool(t, f, "alice", "read", nil), -32003)
	expect(t, tool(t, f, "alice", "team__read", nil), "read:")
	must(t, f.SetStatus(as("admin"), "default", "team", "tools", "read", "disabled"))
	f.version.Add(1)
	must(t, f.Sync(t.Context()))
	expectError(t, tool(t, f, "alice", "team__read", nil), -32003)
}
