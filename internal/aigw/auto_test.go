package aigw

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

func autoFixture() config.AIGatewayConfig {
	return config.AIGatewayConfig{
		Providers: map[string]config.Provider{
			"a": {Type: "openai", BaseURL: "http://127.0.0.1:11434"},
			"b": {Type: "openai", BaseURL: "https://example.org"},
		},
		Models: map[string]config.Model{
			"a/small":      {ContextWindow: 8192, Local: true, Quality: map[string]float64{"general": .3}},
			"b/team/large": {ContextWindow: 65536, Capabilities: []string{"vision", "audio", "tools", "json_schema", "stream"}, Quality: map[string]float64{"general": .95}},
		},
		Pricing: map[string]config.Price{"a/small": {}, "b/team/large": {Output: 10000}},
		Auto:    config.AutoConfig{Enabled: true, Tiers: map[string][]string{"general": {"b/team/large", "a/small"}}, Health: config.AutoHealth{ErrorThreshold: 1, Cooldown: time.Minute}},
	}
}

func decisionFor(t *testing.T, h *Handler, alias, strategy string, body map[string]any, input int, dryRun bool) *Decision {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), "POST", string(providers.Chat), nil)
	r.Header.Set("X-AGW-Auto-Strategy", strategy)
	r.Header.Set("Authorization", "Bearer gateway-secret")
	x := inference{Handler: h, r: r, q: request{api: providers.Chat, model: alias, body: body}, input: input}
	_, _, d := x.autoRoute(auth.VerifiedIdentity{Subject: "alice"}, 10, dryRun)
	return d
}

func TestAutoFilter(t *testing.T) {
	cfg := autoFixture()
	h := testHandler(t, cfg)
	for _, s := range []signals{{vision: true}, {audio: true}, {tools: true}, {schema: true}, {stream: true}, {input: 8183, output: 10}} {
		x := inference{Handler: h, q: request{api: providers.Chat, model: "auto"}}
		d := &Decision{Tier: s.tier()}
		pool := x.eligible(auth.VerifiedIdentity{Subject: "alice"}, s, d, nil)
		if len(pool) != 1 || pool[0].key != "b/team/large" || len(d.Rejections) != 1 {
			t.Fatalf("%+v: eligible %+v, decision %+v", s, pool, d)
		}
	}
	if d := decisionFor(t, h, "auto", "", nil, 8182, true); len(d.Candidates) != 2 {
		t.Fatalf("exact context fit rejected: %+v", d)
	}
	h.health.observe("b/team/large", 0, time.Second, true)
	if d := decisionFor(t, h, "auto", "", nil, 8183, true); d.Status != 422 || d.Code != "auto_no_eligible_model" || !slices.Contains(d.Rejections, "b/team/large: cooldown") || !slices.Contains(d.Rejections, "a/small: context_window") {
		t.Fatalf("missing exclusion reasons: %+v", d)
	}
	t.Run("requested alias only", func(t *testing.T) {
		cfg := autoFixture()
		cfg.Policies = []config.AIPolicy{{ID: "restricted", Models: []string{"auto:cheap"}, Providers: []string{"a"}}}
		h := testHandler(t, cfg)
		if names := h.autoNames(auth.VerifiedIdentity{Subject: "alice"}); !slices.Equal(names, []string{"auto:cheap"}) {
			t.Fatalf("disclosed aliases: %v", names)
		}
		for _, name := range []string{"auto", "auto:best", "auto:fast", "auto:local"} {
			d := decisionFor(t, h, name, "cost", nil, 20, true)
			if d.Status != 403 || d.Code != "model_access_denied" || len(d.Rejections) != 0 || len(d.Candidates) != 0 {
				t.Fatalf("strategy bypassed %q: %+v", name, d)
			}
		}
		if d := decisionFor(t, h, "auto:cheap", "", nil, 20, true); !slices.Equal(d.Candidates, []string{"a/small"}) {
			t.Fatalf("alias escaped provider restriction: %+v", d)
		}
		if d := decisionFor(t, h, "auto:cheap", "", nil, 9000, true); d.Status != 422 || strings.Contains(string(encode(d)), "team/large") {
			t.Fatalf("disclosed denied model: %+v", d)
		}
	})
	t.Run("one policy per fallback chain", func(t *testing.T) {
		cfg := autoFixture()
		cfg.Policies = []config.AIPolicy{{ID: "only-small", Models: []string{"small"}}, {ID: "only-large", Models: []string{"team/large"}}}
		h := testHandler(t, cfg)
		if d := decisionFor(t, h, "auto:best", "", nil, 20, true); !slices.Equal(d.Candidates, []string{"b/team/large"}) || len(d.Costs) != 1 {
			t.Fatalf("mixed policies: %+v", d)
		}
	})
	t.Run("budget and unavailable pricing", func(t *testing.T) {
		cfg := autoFixture()
		cfg.Policies = []config.AIPolicy{{ID: "limit", BudgetUSD: .09}}
		h := testHandler(t, cfg)
		if d := decisionFor(t, h, "auto:best", "", nil, 20, true); !slices.Equal(d.Candidates, []string{"a/small"}) || !slices.Contains(d.Rejections, "b/team/large: budget") {
			t.Fatalf("budget fit: %+v", d)
		}
		cfg.Pricing = nil
		h = testHandler(t, cfg)
		if d := decisionFor(t, h, "auto:best", "", nil, 20, true); d.Status != 503 || d.Code != "pricing_unavailable" {
			t.Fatalf("unpriced budgeted candidates: %+v", d)
		}
	})
	t.Run("operation support", func(t *testing.T) {
		cfg := autoFixture()
		cfg.Providers["b"] = config.Provider{Type: "anthropic", BaseURL: "https://example.org"}
		h := testHandler(t, cfg)
		for _, api := range []providers.API{providers.Count, providers.Model, providers.Embeddings} {
			x := inference{Handler: h, q: request{api: api, model: "auto", body: map[string]any{"input": "hello"}}}
			d := &Decision{Tier: "simple"}
			pool := x.eligible(auth.VerifiedIdentity{Subject: "alice"}, signals{}, d, nil)
			if api == providers.Embeddings && (len(pool) != 1 || pool[0].key != "a/small") || api != providers.Embeddings && d.Status != 422 {
				t.Errorf("%s: eligible %+v, decision %+v", api, pool, d)
			}
		}
	})
}

func TestAutoClassifier(t *testing.T) {
	for _, tc := range []struct {
		s    signals
		tier string
	}{
		{signals{schema: true}, "extract"}, {signals{extraction: true}, "extract"},
		{signals{vision: true}, "vision"}, {signals{text: "```golang\nfunc main() {}"}, "code"},
		{signals{text: "Traceback (most recent call last):"}, "code"}, {signals{text: "fix src/server/main.go"}, "code"},
		{signals{text: "diff --git a/config b/config"}, "code"}, {signals{text: "Prove the following theorem"}, "reasoning"},
		{signals{reasoning: true}, "reasoning"}, {signals{text: "What is 4 * 19?"}, "reasoning"},
		{signals{input: 15000}, "long_context"}, {signals{input: 300}, "general"}, {signals{text: "Hi", input: 12}, "simple"},
	} {
		if got := tc.s.tier(); got != tc.tier {
			t.Errorf("%+v: got %s, want %s", tc.s, got, tc.tier)
		}
	}
	h := testHandler(t, autoFixture())
	for strategy, profile := range map[string]string{"cost": "cheap", "latency": "fast", "quality": "best", "local_first": "local"} {
		header := decisionFor(t, h, "auto", strategy, nil, 10, true)
		alias := decisionFor(t, h, "auto:"+profile, "", nil, 10, true)
		if header.Status != 0 || header.Profile != profile || alias.Profile != profile || !slices.Equal(header.Candidates, alias.Candidates) {
			t.Errorf("%s: header %+v, alias %+v", strategy, header, alias)
		}
	}
	if d := decisionFor(t, h, "auto:unknown", "quality", nil, 10, true); d.Status != 400 {
		t.Fatalf("accepted unknown alias: %+v", d)
	}
	if d := decisionFor(t, h, "auto", "unknown", nil, 10, true); d.Status != 400 {
		t.Fatalf("accepted unknown strategy: %+v", d)
	}
}

func TestAutoScorer(t *testing.T) {
	cfg := autoFixture()
	cfg.Policies = []config.AIPolicy{{ID: "one", BudgetUSD: 1}}
	h := testHandler(t, cfg)
	h.health.observe("a/small", 0, time.Second, false)
	h.health.observe("b/team/large", time.Millisecond, 2*time.Second, false)
	for alias, want := range map[string]string{"auto:fast": "b/team/large", "auto:cheap": "a/small", "auto:best": "b/team/large", "auto:local": "a/small"} {
		d := decisionFor(t, h, alias, "", nil, 20, true)
		if len(d.Candidates) != 2 || d.Candidates[0] != want || d.BestQualityCost != .1 || d.Costs["b/team/large"] != .1 {
			t.Errorf("%s: ranked %+v", alias, d)
		}
	}
	r, err := h.policy.Reserve(t.Context(), cfg.Policies[0], auth.VerifiedIdentity{Subject: "alice"}, 1, .81)
	if err != nil {
		t.Fatal(err)
	}
	if d := decisionFor(t, h, "auto:best", "", nil, 20, true); len(d.Candidates) != 2 || d.Candidates[0] != "a/small" || d.Reason != "budget_downgrade" {
		t.Fatalf("budget pressure: %+v", d)
	}
	if err := r.Finish(t.Context(), 0, 0); err != nil {
		t.Fatal(err)
	}
	if d := decisionFor(t, h, "auto:best", "", nil, 20, true); len(d.Candidates) != 2 || d.Candidates[0] != "b/team/large" {
		t.Fatalf("pressure mutated profile: %+v", d)
	}
	t.Run("error penalty and deterministic ties", func(t *testing.T) {
		cfg := autoFixture()
		cfg.Auto.Profiles = map[string]config.AutoProfile{"balanced": {Error: 1}}
		cfg.Auto.Health.ErrorThreshold = 5
		h := testHandler(t, cfg)
		if d := decisionFor(t, h, "auto", "", nil, 20, true); !slices.Equal(d.Candidates, cfg.Auto.Tiers["general"]) || d.Reason != "tier_order" {
			t.Fatalf("unstable tie: %+v", d)
		}
		h.health.observe("b/team/large", time.Millisecond, time.Second, true)
		if d := decisionFor(t, h, "auto", "", nil, 20, true); len(d.Candidates) != 2 || d.Candidates[0] != "a/small" || d.Reason != "error_rate" {
			t.Fatalf("error penalty: %+v", d)
		}
	})
	t.Run("ranked fallback", func(t *testing.T) {
		cfg := autoFixture()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if strings.Contains(string(body), `"model":"team/large"`) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, answer)
		}))
		defer server.Close()
		for key := range cfg.Providers {
			cfg.Providers[key] = config.Provider{Type: "openai", BaseURL: server.URL}
		}
		w := call(testHandler(t, cfg), "alice", string(providers.Chat), strings.Replace(chat, "alias", "auto:best", 1))
		if w.Code != 200 || w.Header().Get("X-Gateway-Fallback-Chain") != "b/team/large,a/small" || w.Header().Get("X-AGW-Resolved-Model") != "small" {
			t.Fatalf("fallback: %d %+v %s", w.Code, w.Header(), w.Body)
		}
	})
}
