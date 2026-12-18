// Package policy evaluates verified identities against independent AI and MCP policies.
package policy

import (
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

type Engine struct {
	db      *sql.DB
	now     func() time.Time
	ai      []config.AIPolicy
	mcp     []mcpRule
	portals map[string]config.Portal
	servers map[string]config.MCPServer
}

func New(db *sql.DB, c config.Config) (*Engine, error) {
	e := &Engine{
		db: db, now: time.Now, ai: c.AIGateway.Policies,
		portals: c.MCPPortal.Portals, servers: c.MCPPortal.Servers,
	}
	for i, p := range c.MCPPortal.Policies {
		program, err := compileExpression(p.Expression)
		if err != nil {
			return nil, fmt.Errorf("mcp_portal.policies[%d].expression: %w", i, err)
		}
		e.mcp = append(e.mcp, mcpRule{p, program})
	}
	return e, nil
}

// AI returns the first matching policy. An alias may select a model, but never
// overrides a provider restriction, including on fallback candidates.
func (e *Engine) AI(id auth.VerifiedIdentity, provider, model, alias string) (config.AIPolicy, bool) {
	if id.Subject == "" {
		return config.AIPolicy{}, false
	}
	for i := range e.ai {
		p := &e.ai[i]
		if matchesIdentity(id, p.Subjects, p.Groups, p.Tokens) && matches(p.Providers, provider) &&
			(matches(p.Models, model) || alias != "" && slices.Contains(p.Models, alias)) {
			return *p, true
		}
	}
	return config.AIPolicy{}, len(e.ai) == 0
}

func matches(allowed []string, value string) bool {
	return len(allowed) == 0 || value != "" && slices.Contains(allowed, value)
}

// Nonempty selectors are conjunctive; any value within one selector suffices.
func matchesIdentity(id auth.VerifiedIdentity, subjects, groups, tokens []string) bool {
	if !matches(subjects, id.Subject) || !matches(tokens, id.TokenID) {
		return false
	}
	for _, group := range groups {
		if slices.Contains(id.Groups, group) {
			return true
		}
	}
	return len(groups) == 0
}
