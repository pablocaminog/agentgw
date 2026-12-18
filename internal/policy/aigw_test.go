package policy

import (
	"testing"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

func TestAIGWPolicy(t *testing.T) {
	alice := auth.VerifiedIdentity{Subject: "alice", Groups: []string{"users", "eng"}, TokenID: "work"}
	var c config.Config
	c.MCPPortal.Policies = []config.MCPPolicy{{Subjects: []string{"someone-else"}}}
	e, err := New(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.AI(alice, "provider", "model", ""); !ok {
		t.Fatal("MCP policy restricted authenticated AI use")
	}
	if _, ok := e.AI(auth.VerifiedIdentity{}, "provider", "model", ""); ok {
		t.Fatal("anonymous request admitted")
	}
	c.AIGateway.Policies = []config.AIPolicy{
		{ID: "work", Subjects: []string{"alice"}, Groups: []string{"eng"}, Tokens: []string{"work"}, Providers: []string{"primary"}, Models: []string{"fast", "specific"}},
		{ID: "public", Models: []string{"specific", "shared"}},
	}
	e, err = New(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                         string
		id                           auth.VerifiedIdentity
		provider, model, alias, want string
	}{
		{"first actual model match", alice, "primary", "specific", "", "work"},
		{"alias", alice, "primary", "other", "fast", "work"},
		{"unmatched model", alice, "primary", "other", "", ""},
		{"alias cannot allow provider", alice, "fallback", "other", "fast", ""},
		{"other policy", alice, "fallback", "shared", "", "public"},
		{"subject required", auth.VerifiedIdentity{Subject: "bob", TokenID: "work", Groups: alice.Groups}, "primary", "fast", "", ""},
		{"group required", auth.VerifiedIdentity{Subject: "alice", TokenID: "work"}, "primary", "fast", "", ""},
		{"token required", auth.VerifiedIdentity{Subject: "alice", Groups: alice.Groups}, "primary", "fast", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := e.AI(tc.id, tc.provider, tc.model, tc.alias)
			if ok != (tc.want != "") || p.ID != tc.want {
				t.Fatalf("got policy %q allowed=%t, want %q", p.ID, ok, tc.want)
			}
		})
	}
}
