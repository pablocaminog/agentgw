package policy

import (
	"testing"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

func TestMCPPolicy(t *testing.T) {
	alice := auth.VerifiedIdentity{Subject: "alice", Groups: []string{"engineering"}, TokenID: "work"}
	var c config.Config
	c.AIGateway.Policies = []config.AIPolicy{{Subjects: []string{"bob"}}}
	e, err := New(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	if !e.MCP(alice, "dev", "files", "read", map[string]any{}) {
		t.Fatal("AI policy restricted authenticated MCP use")
	}
	c.MCPPortal.Policies = []config.MCPPolicy{
		{Groups: []string{"engineering"}, Tokens: []string{"work"}, Portals: []string{"dev"}, Servers: []string{"files"}, Tools: []string{"read"}, Expression: `args.path.startsWith("/workspace/") && args.limit <= 10`},
		{Subjects: []string{"alice"}, Portals: []string{"dev"}, Servers: []string{"search"}, Tools: []string{"query"}},
		{Subjects: []string{"bob"}, Portals: []string{"ops"}},
	}
	e, err = New(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	valid := map[string]any{"path": "/workspace/file", "limit": float64(2)}
	for _, tc := range []struct {
		name, portal, server, tool string
		args                       map[string]any
		want                       bool
	}{
		{"portal admission", "dev", "", "", nil, true},
		{"other portal", "ops", "", "", nil, false},
		{"server admission", "dev", "files", "", nil, true},
		{"other server", "dev", "mail", "", nil, false},
		{"discovery ignores args only", "dev", "files", "read", nil, true},
		{"discovery hides denied tool", "dev", "files", "write", nil, false},
		{"selectors not combined across policies", "dev", "files", "query", nil, false},
		{"allowed second policy", "dev", "search", "query", map[string]any{}, true},
		{"valid arguments", "dev", "files", "read", valid, true},
		{"missing argument", "dev", "files", "read", map[string]any{}, false},
		{"wrong type", "dev", "files", "read", map[string]any{"path": true, "limit": 2}, false},
		{"predicate denies", "dev", "files", "read", map[string]any{"path": "/private/file", "limit": 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := e.MCP(alice, tc.portal, tc.server, tc.tool, tc.args); got != tc.want {
				t.Fatalf("allowed=%t, want %t", got, tc.want)
			}
		})
	}
	for _, expr := range []string{`args.path.`, `unknown == true`, `1 + 1`} {
		c.MCPPortal.Policies[0].Expression = expr
		if _, err := New(nil, c); err == nil {
			t.Errorf("accepted invalid predicate %q", expr)
		}
	}
}
