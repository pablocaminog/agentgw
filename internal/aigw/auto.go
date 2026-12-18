package aigw

import (
	"cmp"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

// Decision contains only caller-visible routing information, never prompt text
// or the names of targets denied by policy.
type Decision struct {
	Tier            string             `json:"tier"`
	Profile         string             `json:"profile"`
	Reason          string             `json:"reason"`
	Candidates      []string           `json:"candidates"`
	Costs           map[string]float64 `json:"costs"`
	BestQualityCost float64            `json:"best_quality_cost"`
	Status          int                `json:"status,omitempty"`
	Code            string             `json:"code,omitempty"`
	Rejections      []string           `json:"rejections,omitempty"`
}

func (d *Decision) fail(status int, code string) {
	d.Status, d.Code, d.Reason = status, code, code
}

func (h *Handler) autoNames(id auth.VerifiedIdentity) []string {
	if !h.ai.Auto.Enabled {
		return nil
	}
	var names []string
	for _, alias := range []string{"auto", "auto:cheap", "auto:fast", "auto:best", "auto:local"} {
		for key := range h.ai.Models {
			provider, model, _ := strings.Cut(key, "/")
			if _, ok := h.policy.AI(id, provider, model, alias); ok && h.inAutoPool(key) {
				names = append(names, alias)
				break
			}
		}
	}
	return names
}

func (h *Handler) inAutoPool(key string) bool {
	// An unspecified general tier uses the entire catalog.
	if len(h.ai.Auto.Tiers["general"]) == 0 {
		return true
	}
	for _, pool := range h.ai.Auto.Tiers {
		if slices.Contains(pool, key) {
			return true
		}
	}
	return false
}

func (d *Decision) selectProfile(alias, strategy, defaultProfile string) {
	switch alias {
	case "auto":
		d.Profile = cmp.Or(defaultProfile, "balanced")
	case "auto:cheap", "auto:fast", "auto:best", "auto:local":
		d.Profile = strings.TrimPrefix(alias, "auto:")
	default:
		d.fail(http.StatusBadRequest, "invalid_auto_profile")
		return
	}
	switch strategy {
	case "":
	case "cost":
		d.Profile = "cheap"
	case "latency":
		d.Profile = "fast"
	case "quality":
		d.Profile = "best"
	case "local_first":
		d.Profile = "local"
	default:
		d.fail(http.StatusBadRequest, "invalid_auto_strategy")
	}
}

func (s signals) incompatible(m config.Model) string {
	switch {
	case s.vision && !slices.Contains(m.Capabilities, "vision"):
		return "vision"
	case s.audio && !slices.Contains(m.Capabilities, "audio"):
		return "audio"
	case s.tools && !slices.Contains(m.Capabilities, "tools"):
		return "tools"
	case s.schema && !slices.Contains(m.Capabilities, "json_schema"):
		return "json_schema"
	case s.stream && !slices.Contains(m.Capabilities, "stream"):
		return "stream"
	case s.input+s.output > m.ContextWindow:
		return "context_window"
	}
	return ""
}

type autoTarget struct {
	candidate
	key           string
	health        healthSample
	cost, quality float64
	priced, local bool
	pressure      bool
	terms         [5]float64
}

func (x *inference) autoRoute(id auth.VerifiedIdentity, limit int, dryRun bool) (config.Route, []candidate, *Decision) {
	a := x.ai.Auto
	route := config.Route{Retries: a.Retries, CacheTTL: a.CacheTTL}
	d := new(Decision)
	d.selectProfile(x.q.model, x.r.Header.Get("X-AGW-Auto-Strategy"), a.DefaultProfile)
	if d.Status != 0 {
		return route, nil, d
	}
	s := x.q.signals(x.input, limit)
	d.Tier = s.tier()
	usage := make(map[string]float64)
	targets := x.eligible(id, s, d, usage)
	if len(targets) == 0 {
		return route, nil, d
	}
	if !dryRun && d.Tier == "general" && a.Classifier.Enabled {
		// A prediction can only narrow to another eligible pool. If the
		// suggested tier cannot serve this caller, keep the heuristic pool.
		if tier := x.semanticTier(id, s.text); tier != "" && tier != d.Tier {
			prediction := &Decision{Tier: tier, Profile: d.Profile}
			if pool := x.eligible(id, s, prediction, usage); len(pool) > 0 {
				d, targets = prediction, pool
			}
		}
	}
	return route, d.rank(targets, a.Profile(d.Profile)), d
}

// Non-generation endpoints only support a subset of protocol translations.
// Consult the adapter once per destination family, not once per model.
func (q request) supports(kind string, translations map[string]bool) bool {
	if q.api.Provider() == kind {
		return true
	}
	switch q.api {
	case providers.Model, providers.Count:
		return false
	case providers.Embeddings, providers.Embed, providers.BatchEmbed:
		if supported, ok := translations[kind]; ok {
			return supported
		}
		_, _, err := providers.Adapt(q.api, kind, q.model, q.body, q.stream)
		translations[kind] = err == nil
		return err == nil
	}
	return true
}

func (x *inference) eligible(id auth.VerifiedIdentity, s signals, d *Decision, usage map[string]float64) []autoTarget {
	a := x.ai.Auto
	pool := a.Tiers[d.Tier]
	if len(pool) == 0 {
		pool = a.Tiers["general"]
	}
	if len(pool) == 0 {
		pool = slices.Sorted(maps.Keys(x.ai.Models))
	}
	var allowed, unpriced bool
	translations := make(map[string]bool)
	var targets []autoTarget
	for _, key := range pool {
		provider, model, _ := strings.Cut(key, "/")
		p, ok := x.policy.AI(id, provider, model, x.q.model)
		if !ok {
			continue
		}
		allowed = true
		if !x.q.supports(x.ai.Providers[provider].Type, translations) {
			d.Rejections = append(d.Rejections, key+": unsupported_translation")
			continue
		}
		m := x.ai.Models[key]
		if reason := s.incompatible(m); reason != "" {
			d.Rejections = append(d.Rejections, key+": "+reason)
			continue
		}
		health := x.health.snapshot(key)
		if health.Cooling {
			d.Rejections = append(d.Rejections, key+": cooldown")
			continue
		}
		price, priced := x.ai.Pricing[key]
		estimate := cost(price, s.input, s.output)
		pressure := false
		if p.BudgetUSD > 0 {
			if !priced {
				unpriced = true
				d.Rejections = append(d.Rejections, key+": pricing_unavailable")
				continue
			}
			used, ok := usage[p.ID]
			if !ok {
				var err error
				used, err = x.policy.BudgetUsage(x.r.Context(), p)
				if err != nil {
					d.fail(http.StatusServiceUnavailable, "admission_unavailable")
					return nil
				}
				usage[p.ID] = used
			}
			// Match Reserve's integer nanodollars and its closed-budget rule,
			// including for zero-cost requests once the cap has been reached.
			if math.Round(used*1e9)+max(1, math.Round(estimate*1e9)) > math.Round(p.BudgetUSD*1e9) {
				d.Rejections = append(d.Rejections, key+": budget")
				continue
			}
			pressure = used/p.BudgetUSD >= cmp.Or(a.BudgetDowngradeAt, .8)
		}
		quality, ok := m.Quality[d.Tier]
		if !ok {
			quality = m.Quality["general"]
		}
		targets = append(targets, autoTarget{
			candidate: candidate{Target: config.Target{Provider: provider, Model: model}, policy: p},
			key:       key, health: health, cost: estimate, quality: quality, priced: priced, local: m.Local, pressure: pressure,
		})
	}
	if len(targets) == 0 {
		switch {
		case !allowed:
			d.fail(http.StatusForbidden, "model_access_denied")
		case unpriced:
			d.fail(http.StatusServiceUnavailable, "pricing_unavailable")
		default:
			d.fail(http.StatusUnprocessableEntity, "auto_no_eligible_model")
		}
	}
	return targets
}

func (d *Decision) rank(targets []autoTarget, w config.AutoProfile) []candidate {
	var maxCost float64
	var maxTTFT time.Duration
	for i := range targets {
		t := &targets[i]
		maxCost = max(maxCost, t.cost)
		// Non-streaming models have no first-token event. Use their measured
		// response duration until we have a TTFT sample for that target.
		t.health.TTFT = cmp.Or(t.health.TTFT, t.health.Latency)
		maxTTFT = max(maxTTFT, t.health.TTFT)
	}
	for i := range targets {
		t := &targets[i]
		var costFactor, latencyFactor float64
		if !t.priced {
			costFactor = 1 // Unknown prices must not win as "free".
		} else if maxCost > 0 {
			costFactor = t.cost / maxCost
		}
		if maxTTFT > 0 {
			latencyFactor = float64(t.health.TTFT) / float64(maxTTFT)
			if t.health.TTFT == 0 {
				latencyFactor = .5
			}
		}
		t.terms = [5]float64{w.Quality * t.quality, -w.Cost * costFactor, -w.Latency * latencyFactor, -w.Error * t.health.ErrorRate, 0}
		if t.pressure {
			t.terms[1] -= (w.Quality + w.Latency + w.Error + w.LocalFirst) * costFactor
		}
		if t.local {
			t.terms[4] = w.LocalFirst
		}
		for _, term := range t.terms {
			t.rank += term
		}
	}
	// Stable ties preserve the configured pool order, or lexical catalog order.
	slices.SortStableFunc(targets, func(a, b autoTarget) int { return cmp.Compare(b.rank, a.rank) })
	first := &targets[0]
	out := make([]candidate, 0, len(targets))
	d.Candidates = make([]string, 0, len(targets))
	d.Costs = make(map[string]float64, len(targets))
	best := first
	var second *autoTarget
	for i := range targets {
		t := &targets[i]
		if t.policy.ID != first.policy.ID {
			continue // One reservation covers the whole fallback chain.
		}
		if len(out) == 1 {
			second = t
		}
		out = append(out, t.candidate)
		d.Candidates = append(d.Candidates, t.key)
		if t.priced {
			d.Costs[t.key] = t.cost
		}
		if t.quality > best.quality {
			best = t
		}
	}
	d.BestQualityCost = best.cost
	d.Reason = "only_eligible"
	if second != nil {
		// Explain the largest actual advantage over the next eligible choice,
		// not just the name of the profile or its largest configured weight.
		d.Reason = "tier_order"
		var largest float64
		if first.rank != second.rank {
			for i, reason := range [...]string{"quality", "cost", "latency", "error_rate", "local_first"} {
				if advantage := first.terms[i] - second.terms[i]; advantage > largest {
					largest, d.Reason = advantage, reason
				}
			}
		}
		if d.Reason == "cost" && first.pressure {
			d.Reason = "budget_downgrade"
		}
	}
	return out
}
