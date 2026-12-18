// Package aigw serves the model data plane behind verified gateway auth.
package aigw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/aigw/upstreamauth"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type Handler struct {
	ai        config.AIGatewayConfig
	vault     *auth.Vault
	policy    *policy.Engine
	dlp       *dlp.Scanner
	audit     *telemetry.Recorder
	cache     *cache.Cache
	client    *http.Client
	upstreams map[string]*upstreamauth.Client
	broker    *auth.Service
	health    *healthTracker
	// Optional. Configure before serving; exact lookup always takes precedence.
	Semantic            SemanticIndex
	SimilarityThreshold float64
}

func New(c config.Config, v *auth.Vault, p *policy.Engine, d *dlp.Scanner, a *telemetry.Recorder, store *cache.Cache) (*Handler, error) {
	h := &Handler{ai: c.AIGateway, vault: v, policy: p, dlp: d, audit: a, cache: store, client: &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, upstreams: make(map[string]*upstreamauth.Client)}
	if auto := h.ai.Auto; auto.Enabled {
		h.health = newHealth(a, auto.Health.ErrorThreshold, auto.Health.Cooldown)
	}
	for name, provider := range c.AIGateway.Providers {
		if _, err := upstreamURL(provider.BaseURL, ""); err != nil {
			return nil, fmt.Errorf("provider %s: %w", name, err)
		}
		if provider.Auth.Mode != "" {
			client, err := upstreamauth.New(provider)
			if err != nil {
				return nil, fmt.Errorf("provider %s: %w", name, err)
			}
			h.upstreams[name] = client
		}
	}
	return h, nil
}

func (h *Handler) SetAuthService(s *auth.Service) { h.broker = s }
func (h *Handler) CloseIdleConnections() {
	for _, client := range h.upstreams {
		client.CloseIdleConnections()
	}
}

type inference struct {
	*Handler
	w        http.ResponseWriter
	r        *http.Request
	q        request
	e        telemetry.Event
	start    time.Time
	input    int
	decision *Decision
	loginURL string
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x := inference{Handler: h, w: w, r: r, start: time.Now(), e: telemetry.Event{Plane: "ai_gateway", CacheStatus: "BYPASS"}}
	defer func() {
		x.e.DurationMs = time.Since(x.start).Milliseconds()
		h.audit.Record(context.WithoutCancel(r.Context()), x.e)
	}()
	q, ok := endpoint(r.URL.Path)
	if ok {
		// Use the parsed client API, not a URL or the translated provider API.
		x.e.Operation = strings.TrimPrefix(string(q.api), "/v1/")
		if q.models {
			x.e.Operation = "models"
		}
		if validModel(q.gateway) {
			x.e.Gateway = q.gateway
		}
		x.e.Stream = q.stream
	}
	id := auth.Identity(r.Context())
	if id.Subject == "" {
		x.fail(401, "authentication_required")
		return
	}
	if !ok {
		x.fail(404, "unknown_endpoint")
		return
	}
	method := http.MethodPost
	if q.models || q.api == providers.Model {
		method = http.MethodGet
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		x.fail(405, "method_not_allowed")
		return
	}
	if q.models {
		x.q = q
		x.models(id)
		return
	}
	if method == http.MethodPost {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			if _, ok := err.(*http.MaxBytesError); ok {
				x.fail(413, "request_too_large")
			} else {
				x.fail(400, "invalid_request")
			}
			return
		}
		if err := q.parse(data); err != nil {
			x.fail(400, "invalid_request")
			return
		}
	} else if !validModel(q.model) {
		x.fail(400, "invalid_model")
		return
	}
	x.q = q
	x.e.Stream = q.stream
	x.e.RequestedTarget = q.model
	if q.api == providers.Model {
		x.e.RequestedTarget = "models/" + q.model
	}
	var route config.Route
	var targets []candidate
	auto := h.isAuto(q.model)
	if !auto {
		route, targets = h.route(id, q.gateway, q.model, q.api.Provider())
		if len(targets) == 0 {
			x.fail(403, "model_access_denied")
			return
		}
		x.e.PolicyID = targets[0].policy.ID
		x.e.RouteReason = "direct"
		if _, alias := h.ai.Routes[q.model]; alias {
			x.e.RouteReason = "alias"
		}
	}
	if q.body != nil {
		if err := providers.Inspect(q.body, x.scan); err != nil {
			x.fail(403, "dlp_blocked")
			return
		}
		x.e.Payload = encode(q.body)
		x.input = (len(x.e.Payload) + 3) / 4
	}
	limit, err := q.maxOutput()
	if err != nil {
		x.fail(400, "invalid_token_limit")
		return
	}
	if auto {
		route, targets, x.decision = x.autoRoute(id, limit, false)
		d := x.decision
		x.e.AutoTier, x.e.AutoProfile, x.e.AutoCandidates = d.Tier, d.Profile, d.Candidates
		x.e.RouteReason = d.Reason
		if d.Status != 0 {
			x.fail(d.Status, d.Code)
			return
		}
		x.e.PolicyID = targets[0].policy.ID
	}
	var reserve *policy.Reservation
	ctx := r.Context()
	defer func() {
		if reserve != nil {
			if err := reserve.Finish(context.WithoutCancel(ctx), x.e.TokensIn+x.e.TokensOut, x.e.CostUSD); err != nil {
				slog.ErrorContext(ctx, "settling model usage failed", "policy", targets[0].policy.ID)
			}
		}
	}()
	ttl := cacheTTL(r, route.CacheTTL)
	lastStatus, lastError := 400, "unsupported_translation"
	for _, t := range targets {
		p := h.ai.Providers[t.Provider]
		api, body, err := providers.Adapt(q.api, p.Type, t.Model, q.body, q.stream)
		if err != nil {
			continue
		}
		if p.Preset == "cloudflare" && strings.HasPrefix(t.Model, "@cf/") && p.GatewayID == "" {
			lastStatus, lastError = 400, "cloudflare_gateway_id_required"
			continue
		}
		key, err := h.credential(ctx, r, t.Provider, p)
		if err != nil {
			if len(x.e.FallbackChain) == 0 {
				lastStatus, lastError = 502, "credential_unavailable"
				if p.Mode() == "passthrough" {
					lastStatus, lastError = 400, "upstream_key_required"
				}
				if p.Mode() == "per_user_oauth" {
					lastStatus, lastError = 403, "upstream_authorization_required"
					x.loginURL = "/oauth/ai/" + url.PathEscape(t.Provider) + "/authorize"
				}
			}
			continue
		}
		k := h.responseKey(r, id, q, t.Target, ttl, key)
		if k.ttl > 0 {
			x.e.CacheStatus = "MISS"
			if data, hit := h.lookup(ctx, k); hit {
				// Reinspect under today's DLP rules, even for persisted entries.
				cached, err := decode(data)
				if err == nil {
					if err := providers.Inspect(cached, x.scan); err != nil {
						x.fail(403, "dlp_blocked")
						return
					}
					x.recordTarget(t, p, id)
					x.e.CacheStatus = "HIT"
					x.e.UsageSource = "cache"
					x.json(200, encode(cached))
					return
				}
			}
		}
		if reserve == nil {
			var estimated float64
			for _, c := range targets {
				price, ok := h.ai.Pricing[c.Provider+"/"+c.Model]
				if c.policy.BudgetUSD > 0 && !ok {
					x.fail(503, "pricing_unavailable")
					return
				}
				estimated = max(estimated, cost(price, x.input, limit))
			}
			reserve, err = h.policy.Reserve(ctx, t.policy, id, x.input+limit, estimated)
			if err != nil {
				var l *policy.LimitError
				if errors.As(err, &l) {
					w.Header().Set("Retry-After", strconv.Itoa(l.RetryAfter))
					w.Header().Set("X-Gateway-Limit-Reason", l.Reason)
					x.fail(429, l.Reason)
				} else {
					x.fail(503, "admission_unavailable")
				}
				return
			}
		}
		var data []byte
		if body != nil {
			data = encode(body)
		}
		x.recordTarget(t, p, id)
		started := time.Now()
		observe := func(failed bool) {
			if h.health == nil || ctx.Err() != nil || q.api == providers.Model {
				return
			}
			name := t.Provider + "/" + t.Model
			if _, ok := h.ai.Models[name]; !ok {
				return
			}
			ttft := time.Duration(x.e.TTFTMs) * time.Millisecond
			if ttft > 0 {
				ttft = max(time.Millisecond, ttft-started.Sub(x.start))
			}
			h.health.observe(name, ttft, time.Since(started), failed)
		}
		resp, err := x.attempt(p, api, t.Model, key, data, route.Retries)
		if err != nil {
			if ctx.Err() != nil {
				x.fail(499, "request_cancelled")
				return
			}
			observe(true)
			lastStatus, lastError = 502, "upstream_unavailable"
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			lastStatus, lastError = resp.StatusCode, "upstream_error"
			if retryable(resp.StatusCode) {
				observe(true)
				continue
			}
			if lastStatus < 400 {
				lastStatus = 502
			}
			break
		}
		defer resp.Body.Close()
		x.respond(resp, api, k)
		observe(x.e.Status >= 500)
		return
	}
	x.fail(lastStatus, lastError)
}
func (x *inference) attempt(p config.Provider, api providers.API, model, key string, data []byte, retries int) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := upstream(x.r, p, api, model, x.q.stream, key, data)
		if err != nil {
			return nil, err
		}
		client := x.client
		if credentials := x.upstreams[x.e.ActualProviderOrServer]; credentials != nil {
			client, err = credentials.Prepare(client, req, data, key)
		}
		var resp *http.Response
		if err == nil {
			x.e.Attempts++
			x.e.UpstreamStatus = 0
			resp, err = client.Do(req)
			if resp != nil {
				x.e.UpstreamStatus = resp.StatusCode
			}
		}
		if attempt >= retries || err == nil && !retryable(resp.StatusCode) {
			return resp, err
		}
		if resp != nil {
			resp.Body.Close()
		}
		if err := backoff(x.r.Context(), attempt); err != nil {
			return nil, err
		}
	}
}
func (x *inference) models(id auth.VerifiedIdentity) {
	x.e.RequestedTarget = "models"
	// With no aliases, an unambiguous native provider can supply its own
	// catalog. Restrict discovery to the same verified policy as inference.
	if len(x.ai.Routes) == 0 && !x.ai.Auto.Enabled {
		name := ""
		for id, provider := range x.ai.Providers {
			if provider.Type == x.q.api.Provider() {
				if name != "" {
					name = ""
					break
				}
				name = id
			}
		}
		if name != "" && x.nativeModels(id, name) {
			return
		}
	}
	var names []string
	if x.ai.Auto.Enabled {
		names = x.autoNames(id)
	}
	for name := range x.ai.Routes {
		if _, allowed := x.route(id, x.q.gateway, name, x.q.api.Provider()); len(allowed) > 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	models := make([]any, 0, len(names))
	for _, name := range names {
		if x.q.api == providers.Generate {
			models = append(models, map[string]any{"name": "models/" + name, "displayName": name})
		} else {
			models = append(models, map[string]any{"id": name, "object": "model", "created": 0, "owned_by": "gateway"})
		}
	}
	if x.q.api == providers.Generate {
		x.json(200, encode(map[string]any{"models": models}))
	} else {
		x.json(200, encode(map[string]any{"object": "list", "data": models}))
	}
}
func (x *inference) nativeModels(id auth.VerifiedIdentity, name string) bool {
	rule, allowed := x.policy.AI(id, name, "", "")
	for _, p := range x.ai.Policies {
		if allowed {
			break
		}
		for _, model := range p.Models {
			if rule, allowed = x.policy.AI(id, name, model, ""); allowed {
				break
			}
		}
	}
	if !allowed {
		return false
	}
	x.e.PolicyID = rule.ID
	x.e.RouteReason = "direct"
	p := x.ai.Providers[name]
	key, err := x.credential(x.r.Context(), x.r, name, p)
	if err != nil {
		if p.Mode() == "passthrough" {
			x.fail(400, "upstream_key_required")
		} else {
			x.fail(502, "credential_unavailable")
		}
		return true
	}
	x.e.ActualProviderOrServer = name
	x.attribution(p, name, id)
	resp, err := x.attempt(p, x.q.api, "", key, nil, 0)
	if err != nil {
		x.fail(502, "upstream_unavailable")
		return true
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		x.fail(502, "upstream_error")
		return true
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		x.fail(502, "invalid_upstream_response")
		return true
	}
	b, err := decode(data)
	field, modelKey := "data", "id"
	if p.Type == "gemini" {
		field, modelKey = "models", "name"
	}
	models, ok := b[field].([]any)
	if err != nil || !ok {
		x.fail(502, "invalid_upstream_response")
		return true
	}
	b[field] = slices.DeleteFunc(models, func(item any) bool {
		m, _ := item.(map[string]any)
		model, _ := m[modelKey].(string)
		if p.Type == "gemini" {
			model = strings.TrimPrefix(model, "models/")
		}
		_, ok := x.policy.AI(id, name, model, "")
		return !validModel(model) || !ok
	})
	if err := providers.Inspect(b, x.scan); err != nil {
		x.fail(403, "dlp_blocked")
		return true
	}
	x.json(200, encode(b))
	return true
}

func (x *inference) recordTarget(t candidate, p config.Provider, id auth.VerifiedIdentity) {
	x.e.ActualProviderOrServer, x.e.ActualModel = t.Provider, t.Model
	x.attribution(p, t.Provider, id)
	key := t.Provider + "/" + t.Model
	x.e.FallbackChain = append(x.e.FallbackChain, key)
	if d := x.decision; d != nil {
		price, known := d.Costs[key]
		x.e.EstimatedCostUSD = price
		x.e.EstimatedSavingsUSD = 0
		if known && d.BestQualityCost > 0 {
			x.e.EstimatedSavingsUSD = d.BestQualityCost - price
		}
	}
}

func (x *inference) attribution(p config.Provider, name string, id auth.VerifiedIdentity) {
	x.e.UpstreamAuthMode = p.Mode()
	x.e.UpstreamIdentity = name
	if p.Mode() == "passthrough" || p.Mode() == "per_user_oauth" || p.Mode() == "oauth_passthrough" || p.Auth.SubjectTokenHeader != "" {
		x.e.UpstreamIdentity = id.Subject
	}
}

func (x *inference) scan(text string) (string, error) {
	clean, findings, err := x.dlp.Scan(x.r.Context(), text)
	for _, name := range findings {
		if !slices.Contains(x.e.DLPFindings, name) {
			x.e.DLPFindings = append(x.e.DLPFindings, name)
		}
	}
	return clean, err
}
func (x *inference) headers() {
	h := x.w.Header()
	h.Set("X-Gateway-Cache", x.e.CacheStatus)
	if d := x.decision; d != nil {
		h.Set("X-AGW-Route-Reason", "tier="+d.Tier+"; profile="+d.Profile+"; reason="+d.Reason)
		if x.e.ActualModel != "" {
			h.Set("X-AGW-Resolved-Provider", x.e.ActualProviderOrServer)
			h.Set("X-AGW-Resolved-Model", x.e.ActualModel)
		}
	}
	if x.e.RequestedTarget != "" {
		h.Set("X-Gateway-Requested-Model", x.e.RequestedTarget)
	}
	if x.e.ActualProviderOrServer != "" {
		h.Set("X-Gateway-Provider", x.e.ActualProviderOrServer)
		h.Set("X-Gateway-Model", x.e.ActualModel)
		h.Set("X-Gateway-Fallback-Chain", strings.Join(x.e.FallbackChain, ","))
	}
}
func (x *inference) json(status int, b []byte) {
	x.e.Status = status
	x.headers()
	x.w.Header().Set("Content-Type", "application/json")
	x.w.WriteHeader(status)
	_, _ = x.w.Write(b)
}
func (x *inference) fail(status int, code string) {
	x.e.ErrorCode = code
	err := map[string]any{"message": code, "type": code, "code": code}
	body := map[string]any{"error": err}
	if code == "upstream_authorization_required" {
		err["login_url"] = x.loginURL
	}
	if d := x.decision; d != nil && status == 422 {
		err["reasons"] = d.Rejections
	}
	switch x.q.api.Provider() {
	case "anthropic":
		body["type"] = "error"
	case "gemini":
		if x.q.api != "" {
			err["code"] = status
			err["status"] = code
		}
	}
	x.json(status, encode(body))
}
