package verify

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"

	"github.com/pablocaminog/agentgw/internal/config"
)

const (
	autoPrimary = "verify-primary/verify-fail"
	autoBackup  = "verify-backup/verify-ok"
)

func autoConfig(c *config.Config) {
	ai := &c.AIGateway
	ai.Policies[0].Models = append(ai.Policies[0].Models, "auto", "auto:cheap")
	ai.Models = map[string]config.Model{
		autoPrimary: {ContextWindow: 8192, Quality: map[string]float64{"simple": 1}},
		autoBackup:  {ContextWindow: 8192, Quality: map[string]float64{"simple": .5}},
	}
	ai.Pricing[autoPrimary] = config.Price{Output: 2}
	ai.Pricing[autoBackup] = config.Price{Output: 1}
	// The primary deliberately returns 503 on every attempt. Keep it eligible
	// across workload cycles and rank independently of concurrent EWMA updates.
	ai.Auto = config.AutoConfig{
		Enabled:  true,
		Health:   config.AutoHealth{ErrorThreshold: math.MaxInt},
		Profiles: map[string]config.AutoProfile{"cheap": {Cost: 1}, "best": {Quality: 1}},
		Tiers:    map[string][]string{"simple": {autoPrimary, autoBackup}},
	}
}

func (r runner) autoModels(ctx context.Context) error {
	res, err := r.data.request(ctx, "GET", "/v1/models", r.opts.Token, nil, 200)
	if err != nil {
		return err
	}
	var reply struct{ Data []struct{ ID string } }
	if json.Unmarshal(res.body, &reply) != nil {
		return errors.New("invalid model list")
	}
	var aliases []string
	for _, model := range reply.Data {
		if model.ID == "auto" || strings.HasPrefix(model.ID, "auto:") {
			aliases = append(aliases, model.ID)
		}
	}
	slices.Sort(aliases)
	if !slices.Equal(aliases, []string{"auto", "auto:cheap"}) {
		return errors.New("model discovery did not list exactly the permitted auto aliases")
	}
	return nil
}

type autoCheck struct {
	alias, profile, reason string
	headers                map[string]string
	candidates, chain      []string
}

func (r runner) autoScenarios(withAudit bool) []scenario {
	return []scenario{
		{"auto_model_discovery", r.autoModels},
		{"auto_ranking", r.autoChat(autoCheck{
			alias: "auto:cheap", profile: "cheap", reason: "cost",
			candidates: []string{autoBackup, autoPrimary}, chain: []string{autoBackup},
		}, withAudit)},
		{"auto_fallback", r.autoChat(autoCheck{
			alias: "auto", profile: "best", reason: "quality",
			headers:    map[string]string{"X-AGW-Auto-Strategy": "quality"},
			candidates: []string{autoPrimary, autoBackup}, chain: []string{autoPrimary, autoBackup},
		}, withAudit)},
	}
}

func (r runner) autoChat(check autoCheck, withAudit bool) func(context.Context) error {
	reason := "tier=simple; profile=" + check.profile + "; reason=" + check.reason
	chain := strings.Join(check.chain, ",")
	return func(ctx context.Context) error {
		res, err := r.data.requestWithHeaders(ctx, "POST", "/v1/chat/completions", r.opts.Token, chatBody(check.alias, false), check.headers, 200)
		if err != nil {
			return err
		}
		if err := checkCompletion(res); err != nil {
			return err
		}
		if res.header.Get("X-AGW-Route-Reason") != reason {
			return errors.New("unexpected auto tier, profile or ranking reason")
		}
		if res.header.Get("X-AGW-Resolved-Provider") != "verify-backup" || res.header.Get("X-AGW-Resolved-Model") != "verify-ok" || res.header.Get("X-Gateway-Fallback-Chain") != chain {
			return errors.New("unexpected auto resolution or fallback chain")
		}
		if !withAudit {
			return nil
		}
		e, err := r.audit(ctx, res.trace, "ai_gateway", "verify-user")
		if err != nil {
			return err
		}
		if e.RequestedTarget != check.alias || e.AutoTier != "simple" || e.AutoProfile != check.profile || !slices.Equal(e.AutoCandidates, check.candidates) {
			return errors.New("audit did not record the auto decision and ranked candidates")
		}
		if e.ActualProviderOrServer != "verify-backup" || e.ActualModel != "verify-ok" || !slices.Equal(e.FallbackChain, check.chain) {
			return errors.New("audit did not record the resolved auto target and attempted chain")
		}
		// At $1 rather than $2 per million output tokens, the 32-token
		// estimate and saving are both $0.000032, even after fallback.
		if e.EstimatedCostUSD != 32e-6 || e.EstimatedSavingsUSD != 32e-6 {
			return errors.New("unexpected estimated cost or savings for the resolved auto target")
		}
		return nil
	}
}
