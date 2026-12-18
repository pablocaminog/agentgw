package aigw

import (
	"cmp"
	"context"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

type candidate struct {
	config.Target
	policy config.AIPolicy
	rank   float64
}

func (h *Handler) route(id auth.VerifiedIdentity, gateway, model, kind string) (config.Route, []candidate) {
	route, alias := h.ai.Routes[model]
	if alias {
		if len(route.Gateways) > 0 && !slices.Contains(route.Gateways, gateway) {
			return route, nil
		}
	} else {
		// Allow provider/model addressing, or an unambiguous native endpoint.
		// A prefix in a model name is only special for configured providers.
		name, actual, explicit := strings.Cut(model, "/")
		if _, known := h.ai.Providers[name]; !known || !explicit {
			name = ""
			actual = model
			for key, p := range h.ai.Providers {
				if p.Type == kind {
					if name != "" {
						return route, nil
					}
					name = key
				}
			}
		}
		if name == "" || actual == "" {
			return route, nil
		}
		route.Targets = []config.Target{{Provider: name, Model: actual}}
	}
	var allowed []candidate
	for _, t := range route.Targets {
		if _, ok := h.ai.Providers[t.Provider]; !ok {
			continue
		}
		p, ok := h.policy.AI(id, t.Provider, t.Model, model)
		if !ok {
			continue
		}
		// Exponential races give weighted sampling without replacement within
		// a priority tier. Sorting a private slice never mutates shared config.
		c := candidate{Target: t, policy: p}
		if len(route.Targets) > 1 {
			c.rank = rand.ExpFloat64() / float64(max(1, t.Weight))
		}
		allowed = append(allowed, c)
	}
	slices.SortFunc(allowed, func(a, b candidate) int {
		if n := cmp.Compare(a.Priority, b.Priority); n != 0 {
			return n
		}
		return cmp.Compare(a.rank, b.rank)
	})
	if len(allowed) > 1 {
		// A logical request makes one reservation. A later policy cannot be
		// used to widen the admitted request's provider/model allowlist.
		owner := allowed[0].policy.ID
		allowed = slices.DeleteFunc(allowed, func(c candidate) bool { return c.policy.ID != owner })
	}
	return route, allowed
}

func retryable(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500 && status < 600
}
func backoff(ctx context.Context, attempt int) error {
	ceiling := min(2*time.Second, 100*time.Millisecond<<min(attempt, 5))
	timer := time.NewTimer(ceiling/2 + rand.N(ceiling/2))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
