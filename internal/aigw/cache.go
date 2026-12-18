package aigw

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
)

// SemanticIndex is an optional similarity index over canonical prompts. It can
// suggest only a prompt digest, never a cache entry outside the caller's scope.
// The underlying cache remains authoritative for TTL and response contents.
type SemanticIndex interface {
	Nearest(ctx context.Context, scope string, prompt []byte) (digest string, similarity float64)
	Remember(ctx context.Context, scope string, prompt []byte, digest string)
}

type responseKey struct {
	scope, digest string
	prompt        []byte
	ttl           time.Duration
}

func cacheTTL(r *http.Request, ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return 0
	}
	for _, line := range r.Header.Values("Cache-Control") {
		for _, directive := range strings.Split(line, ",") {
			switch strings.ToLower(strings.TrimSpace(directive)) {
			case "no-cache", "no-store", "max-age=0":
				return 0
			}
		}
	}
	if value := r.Header.Get("X-Gateway-Cache-TTL"); value != "" {
		d, err := time.ParseDuration(value)
		if err != nil {
			n, err := strconv.ParseInt(value, 10, 32)
			if err != nil {
				return 0
			}
			d = time.Duration(n) * time.Second
		}
		if d <= 0 {
			return 0
		}
		if d < ttl {
			ttl = d
		}
	}
	return ttl
}
func (h *Handler) responseKey(r *http.Request, id auth.VerifiedIdentity, q request, t config.Target, ttl time.Duration, key string) responseKey {
	if ttl <= 0 || q.stream || q.body == nil {
		return responseKey{}
	}
	p := h.ai.Providers[t.Provider]
	// Do not retain credentials or share cache hits between identities, API
	// versions, aliases, resolved providers, or different generation options.
	scope := cache.Key("ai", id.Subject, id.TokenID, q.gateway, q.api, q.model, t.Provider, t.Model, p.BaseURL, p.Type, p.Mode(), p.ExtraHeaders, p.Auth, key, ttl, r.Header.Get("Anthropic-Version"), r.Header.Get("Anthropic-Beta"), r.Header.Get("OpenAI-Beta"))
	k := responseKey{scope: scope, digest: cache.Key(q.body), ttl: ttl}
	if h.Semantic != nil && h.SimilarityThreshold > 0 {
		params := make(map[string]any, len(q.body))
		for field, v := range q.body {
			switch field {
			case "messages", "contents", "input":
				k.prompt = encode(v)
			default:
				params[field] = v
			}
		}
		k.scope = cache.Key(scope, params)
	}
	return k
}
func (h *Handler) lookup(ctx context.Context, k responseKey) ([]byte, bool) {
	if k.ttl <= 0 {
		return nil, false
	}
	b, hit := h.cache.Get(ctx, cache.Key(k.scope, k.digest))
	if hit || k.prompt == nil {
		return b, hit
	}
	digest, score := h.Semantic.Nearest(ctx, k.scope, k.prompt)
	if digest != "" && score >= h.SimilarityThreshold && score <= 1 {
		return h.cache.Get(ctx, cache.Key(k.scope, digest))
	}
	return nil, false
}
func (h *Handler) store(ctx context.Context, k responseKey, b []byte) error {
	if k.ttl <= 0 {
		return nil
	}
	if err := h.cache.Set(ctx, cache.Key(k.scope, k.digest), b, k.ttl); err != nil {
		return err
	}
	if k.prompt != nil {
		h.Semantic.Remember(ctx, k.scope, k.prompt, k.digest)
	}
	return nil
}
