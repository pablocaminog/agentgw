package policy

import (
	"fmt"
	"slices"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

type mcpRule struct {
	config.MCPPolicy
	predicate cel.Program
}

var expressionEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
		cel.CrossTypeNumericComparisons(true))
})

// ValidateExpression applies the same checks as New without opening storage.
func ValidateExpression(expression string) error {
	_, err := compileExpression(expression)
	return err
}

func compileExpression(expression string) (cel.Program, error) {
	if expression == "" {
		return nil, nil
	}
	env, err := expressionEnv()
	if err != nil {
		return nil, err
	}
	ast, issues := env.Compile(expression)
	if err := issues.Err(); err != nil {
		return nil, err
	}
	if t := ast.OutputType(); !t.IsExactType(cel.BoolType) && !t.IsExactType(cel.DynType) {
		return nil, fmt.Errorf("expected a boolean predicate, got %s", t)
	}
	return env.Program(ast, cel.CostLimit(100_000))
}

// MCP checks admission at the requested depth. An empty server and tool means
// portal admission. Discovery passes nil args; calls must supply a non-nil map,
// even for tools accepting no arguments. Catalog approval is checked separately.
func (e *Engine) MCP(id auth.VerifiedIdentity, portal, server, tool string, args map[string]any) bool {
	return e.MCPEntry(id, portal, server, "tools", tool, args)
}

func allowsIdentity(id auth.VerifiedIdentity, r config.IdentityRule) bool {
	return matchesIdentity(id, r.Subjects, r.Groups, r.Tokens) &&
		matches(r.Issuers, id.Issuer) && matches(r.AuthMethods, id.AuthMethod)
}

// MCPEntry checks the raw catalog name. Only tools inherit tool-specific
// identity rules; MCP policy selectors and predicates apply to every kind.
func (e *Engine) MCPEntry(id auth.VerifiedIdentity, portal, server, kind, name string, args map[string]any) bool {
	if id.Subject == "" || portal == "" || server == "" && name != "" {
		return false
	}
	if len(e.portals) != 0 {
		p, ok := e.portals[portal]
		if !ok || !allowsIdentity(id, p.Identity) || server != "" && !slices.Contains(p.Servers, server) {
			return false
		}
	}
	if server != "" {
		s := e.servers[server]
		if !allowsIdentity(id, s.Identity) || kind == "tools" && name != "" && !allowsIdentity(id, s.Tools[name].Identity) {
			return false
		}
	}
	for i := range e.mcp {
		r := &e.mcp[i]
		if !matchesIdentity(id, r.Subjects, r.Groups, r.Tokens) || !matches(r.Portals, portal) ||
			server != "" && !matches(r.Servers, server) || name != "" && !matches(r.Tools, name) {
			continue
		}
		if name == "" || args == nil || r.predicate == nil {
			return true
		}
		// A failed predicate cannot fall through to a broader rule.
		result, _, err := r.predicate.Eval(map[string]any{"args": args})
		return err == nil && result == types.True
	}
	return len(e.mcp) == 0
}
