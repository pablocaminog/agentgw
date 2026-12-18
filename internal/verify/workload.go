package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func trafficConfig(c *config.Config) {
	autoConfig(c)
	ai := &c.AIGateway
	cached := ai.Routes["verify-allowed"]
	cached.CacheTTL = 24 * time.Hour
	ai.Routes["cached"] = cached
	ai.Policies[0].Models = append(ai.Policies[0].Models, "cached")
	// A request larger than this dedicated token limit is always denied,
	// independent of request ordering or the duration of a paced run.
	ai.Routes["limited"] = ai.Routes["verify-allowed"]
	ai.Policies = append(ai.Policies, config.AIPolicy{ID: "limited", Subjects: []string{"verify-user"}, Models: []string{"limited"}, TPM: 1})
	m := &c.MCPPortal
	m.Portals["code"] = config.Portal{Servers: []string{"verify"}, CodeMode: "required"}
	m.Policies[0].Portals = append(m.Policies[0].Portals, "code")
}

func (r runner) workload() []scenario {
	mix := []scenario{
		{"chat", func(ctx context.Context) error {
			_, err := r.completion(ctx, r.opts.Token, "verify-allowed")
			return err
		}},
		{"public_tool", r.toolCheck(r.opts.OtherToken, "verify_public", answer, 0)},
		{"stream_redaction", func(ctx context.Context) error {
			res, err := r.chat(ctx, r.opts.Token, "verify-allowed", true, 200)
			if err != nil {
				return err
			}
			return checkStream(res)
		}},
		{"model_denied", r.deniedModel},
		{"cache_hit", func(ctx context.Context) error { return r.cacheCheck(ctx, "HIT") }},
		{"tool_denied", r.toolCheck(r.opts.OtherToken, "verify_private", "", -32003)},
		{"anthropic_translation", r.messages},
		{"budget_exhausted", r.limitCheck(r.opts.BudgetToken, "verify-allowed", "budget_exhausted")},
		{"filtered_discovery", func(ctx context.Context) error { return r.discovery(ctx, r.opts.OtherToken, false, false) }},
		{"approved_fallback", r.fallbackResponse},
		{"tool_redaction", r.toolCheck(r.opts.Token, "verify_private", redacted, 0)},
		{"gemini_translation", r.generate},
		{"rate_limited", r.limitCheck(r.opts.Token, "limited", "rate_limited")},
		{"code_mode", r.codeMode},
		{"admin_policy", r.adminPolicy},
		{"invalid_token", r.invalidToken},
	}
	// The measured workload sends one client request per scenario. Trace
	// lookups run only during the acceptance self-test.
	return append(mix, r.autoScenarios(false)...)
}

func (r runner) cacheCheck(ctx context.Context, want string) error {
	res, err := r.completion(ctx, r.opts.Token, "cached")
	if err != nil {
		return err
	}
	if res.header.Get("X-Gateway-Cache") != want {
		return fmt.Errorf("expected cache %s", want)
	}
	return nil
}

func (r runner) deniedModel(ctx context.Context) error {
	res, err := r.chat(ctx, r.opts.Token, "verify-denied", false, 403)
	if err != nil {
		return err
	}
	var reply struct{ Error struct{ Code string } }
	if json.Unmarshal(res.body, &reply) != nil || reply.Error.Code != "model_access_denied" {
		return errors.New("wrong model denial reason")
	}
	return nil
}

func (r runner) invalidToken(ctx context.Context) error {
	res, err := r.data.request(ctx, "GET", "/v1/models", "invalid-fixture-token", nil, 401)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(res.header.Get("WWW-Authenticate"), "Bearer resource_metadata=") {
		return errors.New("missing OAuth challenge")
	}
	return nil
}

func (r runner) messages(ctx context.Context) error {
	res, err := r.data.request(ctx, "POST", "/v1/messages", r.opts.Token, object{"model": "verify-allowed", "max_tokens": 32, "messages": []object{{"role": "user", "content": "summarize"}}}, 200)
	if err != nil {
		return err
	}
	var reply struct{ Content []struct{ Text string } }
	if json.Unmarshal(res.body, &reply) != nil || len(reply.Content) != 1 || reply.Content[0].Text != answer {
		return errors.New("invalid translated Anthropic message")
	}
	return nil
}

func (r runner) generate(ctx context.Context) error {
	res, err := r.data.request(ctx, "POST", "/v1beta/models/verify-allowed:generateContent", r.opts.Token, object{"contents": []object{{"role": "user", "parts": []object{{"text": "explain"}}}}}, 200)
	if err != nil {
		return err
	}
	var reply struct {
		Candidates []struct {
			Content struct{ Parts []struct{ Text string } }
		}
	}
	if json.Unmarshal(res.body, &reply) != nil || len(reply.Candidates) != 1 {
		return errors.New("invalid translated Gemini candidate")
	}
	parts := reply.Candidates[0].Content.Parts
	if len(parts) != 1 || parts[0].Text != answer {
		return errors.New("invalid translated Gemini text")
	}
	return nil
}

func (r runner) toolCheck(token, name, text string, code int) func(context.Context) error {
	return func(ctx context.Context) error {
		result, err := r.call(ctx, token, name)
		if err != nil {
			return err
		}
		if result.code != code || result.text != text {
			return fmt.Errorf("unexpected tool result (RPC code %d, expected %d)", result.code, code)
		}
		return nil
	}
}

func (r runner) codeMode(ctx context.Context) error {
	args := object{"code": `mcp.call("verify_public", {}).content[0].text`}
	params := object{"name": "execute", "arguments": args}
	res, err := r.data.request(ctx, "POST", "/portals/code/mcp", r.opts.Token, object{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}, 200)
	if err != nil {
		return err
	}
	var reply rpcResult
	if json.Unmarshal(res.body, &reply) != nil || reply.JSONRPC != "2.0" || reply.ID != 1 || reply.Error != nil || reply.Result == nil || reply.Result.IsError || len(reply.Result.Content) != 1 || reply.Result.Content[0].Text != strconv.Quote(answer) {
		return errors.New("invalid JavaScript tool result")
	}
	return nil
}

func (r runner) adminPolicy(ctx context.Context) error {
	res, err := r.admin.request(ctx, "POST", "/admin/v1/simulate", r.opts.AdminToken, object{"plane": "ai", "subject": "verify-user", "provider": "verify-primary", "model": "verify-ok", "alias": "verify-allowed"}, 200)
	if err != nil {
		return err
	}
	var reply struct {
		Allowed  bool
		PolicyID string `json:"policy_id"`
	}
	if json.Unmarshal(res.body, &reply) != nil || !reply.Allowed || reply.PolicyID != "allow" {
		return errors.New("unexpected policy decision")
	}
	return nil
}
