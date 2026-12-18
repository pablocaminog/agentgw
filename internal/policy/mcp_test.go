package policy

import (
	"testing"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

func TestMCPIdentityLevels(t *testing.T) {
	var c config.Config
	c.MCPPortal.Portals = map[string]config.Portal{
		"dev": {Servers: []string{"files"}, Identity: config.IdentityRule{
			Subjects: []string{"alice", "bob"}, Groups: []string{"engineering", "ops"},
		}},
	}
	c.MCPPortal.Servers = map[string]config.MCPServer{
		"other": {},
		"files": {
			Identity: config.IdentityRule{Issuers: []string{"https://login.example"}, AuthMethods: []string{"oidc_jwt"}},
			Tools: map[string]config.Tool{
				"write": {Alias: "save", Identity: config.IdentityRule{Groups: []string{"writers"}, Tokens: []string{"work"}}},
			},
		},
	}
	e, err := New(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	alice := auth.VerifiedIdentity{Subject: "alice", Groups: []string{"ops", "writers"}, Issuer: "https://login.example", AuthMethod: "oidc_jwt", TokenID: "work"}
	if e.MCP(alice, "unknown", "", "", nil) || e.MCP(alice, "dev", "other", "", nil) ||
		e.MCP(alice, "dev", "other", "write", nil) || e.MCP(alice, "dev", "", "write", nil) {
		t.Fatal("admitted a target outside the configured portal hierarchy")
	}
	for _, tc := range []struct {
		name                 string
		change               func(*auth.VerifiedIdentity)
		portal, server, tool bool
	}{
		{"all selectors", nil, true, true, true},
		{"anonymous", func(id *auth.VerifiedIdentity) { id.Subject = "" }, false, false, false},
		{"other subject", func(id *auth.VerifiedIdentity) { id.Subject = "eve" }, false, false, false},
		{"missing portal group", func(id *auth.VerifiedIdentity) { id.Groups = []string{"writers"} }, false, false, false},
		{"other issuer", func(id *auth.VerifiedIdentity) { id.Issuer = "https://other.example" }, true, false, false},
		{"other method", func(id *auth.VerifiedIdentity) { id.AuthMethod = "oauth2" }, true, false, false},
		{"missing tool group", func(id *auth.VerifiedIdentity) { id.Groups = []string{"engineering"} }, true, true, false},
		{"missing token", func(id *auth.VerifiedIdentity) { id.TokenID = "" }, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := alice
			if tc.change != nil {
				tc.change(&id)
			}
			if e.MCP(id, "dev", "", "", nil) != tc.portal || e.MCP(id, "dev", "files", "", nil) != tc.server {
				t.Fatal("incorrect portal or server admission")
			}
			if e.MCP(id, "dev", "files", "write", nil) != tc.tool || e.MCP(id, "dev", "files", "write", map[string]any{}) != tc.tool {
				t.Fatal("incorrect tool discovery or simulated call")
			}
			for _, kind := range []string{"prompts", "resources"} {
				if e.MCPEntry(id, "dev", "files", kind, "write", nil) != tc.server {
					t.Errorf("incorrect %s admission for same-name entry", kind)
				}
			}
		})
	}

	c.MCPPortal.Policies = []config.MCPPolicy{
		{Tools: []string{"write"}, Expression: `args.allowed == true`},
		{},
	}
	e, err = New(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	if !e.MCP(alice, "dev", "files", "write", nil) || e.MCP(alice, "dev", "files", "write", map[string]any{}) {
		t.Fatal("discovery must skip CEL but a simulated call must enforce the first predicate")
	}
	alice.TokenID = "other"
	if e.MCP(alice, "dev", "files", "write", map[string]any{"allowed": true}) {
		t.Fatal("a matching policy must not bypass tool identity")
	}
}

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
