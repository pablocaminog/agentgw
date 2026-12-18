package aigw

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

const chat = `{"model":"alias","messages":[{"role":"user","content":"hello"}],"max_tokens":24}`
const answer = `{"choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":3}}`

func testHandler(t *testing.T, c config.AIGatewayConfig) *Handler {
	t.Helper()
	db, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	v, err := auth.NewVault(db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{AIGateway: c}
	p, err := policy.New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	d, err := dlp.New(config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"canary": "CANARY"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := telemetry.New(db, config.TelemetryConfig{PayloadStorage: "metadata_only"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	h, err := New(cfg, v, p, d, a, cache.New(db, 16))
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func call(h *Handler, subject, path, body string, headers ...string) *httptest.ResponseRecorder {
	method := http.MethodPost
	if body == "" {
		method = http.MethodGet
	}
	ctx := auth.WithIdentity(context.Background(), auth.VerifiedIdentity{Subject: subject, AuthMethod: "api_key"})
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer gateway-secret")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func single(url, kind string) config.AIGatewayConfig {
	return config.AIGatewayConfig{Providers: map[string]config.Provider{"p": {Type: kind, BaseURL: url, AuthMode: "standard"}}, Routes: map[string]config.Route{"alias": {Targets: []config.Target{{Provider: "p", Model: "actual"}}}}, Pricing: map[string]config.Price{"p/actual": {Input: 1, Output: 2}}}
}

func TestNativeModelDiscovery(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/v1/models" {
			t.Errorf("unexpected discovery %s %s", r.Method, r.URL)
		}
		io.WriteString(w, `{"object":"list","data":[{"id":"visible","native":true},{"id":"denied"}]}`)
	}))
	defer s.Close()
	cfg := single(s.URL, "openai")
	cfg.Routes = nil
	cfg.Policies = []config.AIPolicy{{ID: "test", Subjects: []string{"alice"}, Models: []string{"visible"}}}
	h := testHandler(t, cfg)
	if w := call(h, "bob", "/v1/models", ""); w.Code != 200 || strings.Contains(w.Body.String(), "visible") || calls.Load() != 0 {
		t.Fatalf("unscoped discovery %d %s", w.Code, w.Body)
	}
	if w := call(h, "alice", "/v1/models", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"native":true`) || strings.Contains(w.Body.String(), "denied") || calls.Load() != 1 {
		t.Fatalf("filtered discovery %d %s", w.Code, w.Body)
	}
}

func TestRouter(t *testing.T) {
	var primary, backup atomic.Int32
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { primary.Add(1); w.WriteHeader(503) }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backup.Add(1)
		if r.URL.Path != "/v1/messages" || r.Header.Get("Authorization") != "" || r.Header.Get("Anthropic-Version") == "" {
			t.Errorf("bad upstream request %s %+v", r.URL, r.Header)
		}
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":3}}`)
	}))
	defer b.Close()
	cfg := single(a.URL, "openai")
	cfg.Providers["b"] = config.Provider{Type: "anthropic", BaseURL: b.URL + "/v1"}
	cfg.Pricing["b/fallback"] = config.Price{Input: 1, Output: 2}
	cfg.Routes["alias"] = config.Route{Retries: 1, Gateways: []string{"project"}, Targets: []config.Target{{Provider: "b", Model: "fallback", Priority: 5, Weight: 100}, {Provider: "p", Model: "actual", Priority: 1}}}
	cfg.Policies = []config.AIPolicy{{ID: "restricted", Subjects: []string{"restricted"}, Providers: []string{"p"}, Models: []string{"alias"}}, {ID: "both", Subjects: []string{"both"}, Models: []string{"alias"}, RPM: 1}}
	h := testHandler(t, cfg)
	const path = "/gw/project/openai/v1/chat/completions"
	if w := call(h, "unknown", path, chat); w.Code != 403 || primary.Load() != 0 {
		t.Fatalf("policy denied: %v %s", w.Code, w.Body)
	}
	if w := call(h, "both", "/gw/other/openai/chat/completions", chat); w.Code != 403 || primary.Load() != 0 {
		t.Fatalf("gateway scope: %v %s", w.Code, w.Body)
	}
	if w := call(h, "restricted", path, chat); w.Code != 503 || primary.Load() != 2 || backup.Load() != 0 {
		t.Fatalf("fallback escaped allowlist: %d, primary %d backup %d", w.Code, primary.Load(), backup.Load())
	}
	w := call(h, "both", path, chat)
	if w.Code != 200 || w.Header().Get("X-Gateway-Provider") != "b" || w.Header().Get("X-Gateway-Model") != "fallback" || w.Header().Get("X-Gateway-Fallback-Chain") != "p/actual,b/fallback" || !strings.Contains(w.Body.String(), `"content":"ok"`) || primary.Load() != 4 || backup.Load() != 1 {
		t.Fatalf("approved fallback: %v %v %s", w.Code, w.Header(), w.Body)
	}
	events, err := h.audit.Query(t.Context(), telemetry.Filter{Identity: "both", Status: 200, Plane: "ai_gateway"})
	if err != nil || len(events) != 1 || events[0].ActualProviderOrServer != "b" || !slices.Equal(events[0].FallbackChain, []string{"p/actual", "b/fallback"}) || events[0].CostUSD != 18e-6 {
		t.Fatalf("audit %+v: %v", events, err)
	}
	w = call(h, "both", path, chat)
	if w.Code != 429 || w.Header().Get("X-Gateway-Limit-Reason") != "rate_limited" || w.Header().Get("Retry-After") == "" || primary.Load() != 4 {
		t.Fatalf("rate limit %v %v", w.Code, w.Header())
	}
}

func TestAIAnalytics(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"model":"team/large"`) {
			http.Error(w, "private upstream diagnostics", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/v1/responses" {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"type\":\"response.created\"}\n\ndata: {\"type\":\"error\",\"message\":\"private upstream diagnostics\"}\n\n")
			return
		}
		io.WriteString(w, `{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":7},"completion_tokens_details":{"reasoning_tokens":2}}}`)
	}))
	defer s.Close()
	cfg := autoFixture()
	for key := range cfg.Providers {
		cfg.Providers[key] = config.Provider{Type: "openai", BaseURL: s.URL}
	}
	cfg.Pricing["a/small"] = config.Price{Input: 1, Output: 2}
	cfg.Auto.Retries = 1
	cfg.Policies = []config.AIPolicy{{ID: "team-ai", Subjects: []string{"alice"}, RPM: 2}}
	h := testHandler(t, cfg)
	const path = "/gw/team-a/openai/v1/chat/completions?key=private-query"
	body := strings.Replace(chat, "alias", "auto:best", 1)
	if w := call(h, "bob", path, body); w.Code != 403 || calls.Load() != 0 {
		t.Fatalf("denied request: %d, calls=%d", w.Code, calls.Load())
	}
	if w := call(h, "alice", path, body); w.Code != 200 || calls.Load() != 3 {
		t.Fatalf("retried request: %d, calls=%d", w.Code, calls.Load())
	}
	if w := call(h, "alice", "/v1/responses", `{"model":"a/small","stream":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), "upstream_stream_error") {
		t.Fatalf("committed stream: %d %s", w.Code, w.Body)
	}
	if w := call(h, "alice", "/v1/messages", strings.Replace(chat, "alias", "a/small", 1)); w.Code != 429 || calls.Load() != 4 {
		t.Fatalf("limited request: %d, calls=%d", w.Code, calls.Load())
	}
	events, err := h.audit.Query(t.Context(), telemetry.Filter{Plane: "ai_gateway"})
	if err != nil || len(events) != 4 {
		t.Fatalf("got %d events: %v", len(events), err)
	}
	denied, success, stream, limited := events[0], events[1], events[2], events[3]
	if denied.Operation != "chat/completions" || denied.Gateway != "team-a" || denied.ErrorCode != "model_access_denied" || denied.Outcome != "denied" || denied.Attempts != 0 || denied.UpstreamStatus != 0 {
		t.Errorf("denied: %+v", denied)
	}
	if success.PolicyID != "team-ai" || success.RouteReason != "quality" || success.Attempts != 3 || success.UpstreamStatus != 200 || success.Outcome != "success" || success.ErrorCode != "" || !slices.Equal(success.FallbackChain, []string{"b/team/large", "a/small"}) {
		t.Errorf("fallback: %+v", success)
	}
	if success.UsageSource != "reported" || success.CachedTokens != 7 || success.ReasoningTokens != 2 || success.TokensIn != 12 || success.TokensOut != 3 || success.CostUSD != 18e-6 {
		t.Errorf("usage: %+v", success)
	}
	if !stream.Stream || stream.Operation != "responses" || stream.UpstreamStatus != 200 || stream.Status != 502 || stream.ErrorCode != "upstream_stream_error" || stream.Outcome != "error" || stream.UsageSource != "estimated" {
		t.Errorf("stream: %+v", stream)
	}
	if limited.Operation != "messages" || limited.PolicyID != "team-ai" || limited.ErrorCode != "rate_limited" || limited.Outcome != "limited" || limited.Attempts != 0 {
		t.Errorf("limit: %+v", limited)
	}
	audit := string(encode(events))
	for _, value := range []string{"private-query", "private upstream diagnostics", "gateway-secret", "/gw/", s.URL, "hello"} {
		if strings.Contains(audit, value) {
			t.Errorf("audit leaked %q", value)
		}
	}
}

func TestResponseCache(t *testing.T) {
	var count atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { count.Add(1); io.WriteString(w, answer) }))
	defer s.Close()
	cfg := single(s.URL, "openai")
	route := cfg.Routes["alias"]
	route.CacheTTL = time.Minute
	cfg.Routes["alias"] = route
	cfg.Policies = []config.AIPolicy{{ID: "allowed", Subjects: []string{"alice", "bob"}, Models: []string{"alias"}}}
	h := testHandler(t, cfg)
	path := "/v1/chat/completions"
	for i, tt := range []struct {
		user, body, cache string
		headers           []string
		code, n           int32
	}{
		{"alice", chat, "MISS", nil, 200, 1},
		{"alice", `{"max_tokens":24,"messages":[{"content":"hello","role":"user"}],"model":"alias"}`, "HIT", nil, 200, 1},
		{"denied", chat, "BYPASS", nil, 403, 1},
		{"bob", chat, "MISS", nil, 200, 2},
		{"alice", strings.Replace(chat, "24", "25", 1), "MISS", nil, 200, 3},
		{"alice", chat, "BYPASS", []string{"Cache-Control", "no-cache"}, 200, 4},
		{"alice", chat, "BYPASS", []string{"X-Gateway-Cache-TTL", "0"}, 200, 5},
		{"alice", chat, "MISS", []string{"X-Gateway-Cache-TTL", "1ns"}, 200, 6},
		{"alice", chat, "MISS", []string{"X-Gateway-Cache-TTL", "1ns"}, 200, 7},
	} {
		w := call(h, tt.user, path, tt.body, tt.headers...)
		if int32(w.Code) != tt.code || w.Header().Get("X-Gateway-Cache") != tt.cache || count.Load() != tt.n {
			t.Fatalf("case %d: %d %v calls=%d body=%s", i, w.Code, w.Header(), count.Load(), w.Body)
		}
	}
	events, err := h.audit.Query(t.Context(), telemetry.Filter{Plane: "ai_gateway", Identity: "alice"})
	if err != nil || !slices.ContainsFunc(events, func(e telemetry.Event) bool {
		return e.CacheStatus == "HIT" && e.CostUSD == 0 && e.ActualModel == "actual" && e.UsageSource == "cache" && e.Attempts == 0 && e.UpstreamStatus == 0
	}) {
		t.Fatalf("hit missing: %v %+v", err, events)
	}
	r := httptest.NewRequest("POST", path, nil)
	r.Header.Set("X-Gateway-Cache-TTL", "3600")
	if cacheTTL(r, 0) != 0 || cacheTTL(r, time.Minute) != time.Minute {
		t.Fatal("header enabled or lengthened retention")
	}
}

func TestProviderCredentials(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("X-Goog-Api-Key") != "upstream" || r.Header.Get("Authorization") != "" || r.Header.Get("Cf-Aig-Authorization") != "" || r.URL.RawQuery != "" || r.URL.Path != "/v1beta/models/actual:generateContent" {
			t.Errorf("unexpected request: %+v %s", r.Header, r.URL)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["extension"] != true {
			t.Errorf("native field lost: %v %+v", err, body)
		}
		io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"native"}]}}]}`)
	}))
	defer s.Close()
	cfg := single(s.URL, "gemini")
	p := cfg.Providers["p"]
	p.AuthMode = "byok"
	cfg.Providers["p"] = p
	h := testHandler(t, cfg)
	if err := h.vault.Put(t.Context(), "provider", "p", []byte("upstream")); err != nil {
		t.Fatal(err)
	}
	const path = "/gw/demo/google-ai-studio/v1beta/models/alias:generateContent?key=gateway-secret"
	const body = `{"extension":true,"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`
	if w := call(h, "u", path, body); w.Code != 200 || !strings.Contains(w.Body.String(), "native") {
		t.Fatalf("BYOK %d: %v", w.Code, w.Body)
	}
	p.AuthMode = "passthrough"
	cfg.Providers["p"] = p
	h = testHandler(t, cfg)
	if w := call(h, "u", path, body, "X-Goog-Api-Key", "gateway-secret"); w.Code != 400 || requests.Load() != 1 {
		t.Fatalf("forwarded gateway key %d", w.Code)
	}
	if w := call(h, "u", path, body, "Cf-Aig-Authorization", "Bearer gateway-secret", "X-Goog-Api-Key", "upstream"); w.Code != 200 || requests.Load() != 2 {
		t.Fatalf("passthrough %d: %s", w.Code, w.Body)
	}
}

func TestGatewayStreamAndBudget(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "CANARY") || !strings.Contains(string(b), "[REDACTED]") {
			t.Errorf("request inspection: %s", b)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, part := range []string{`{"choices":[{"delta":{"content":"hello CAN"}}]}`, `{"choices":[{"delta":{"content":"ARY"}}]}`, `{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3}}`, `[DONE]`} {
			io.WriteString(w, "data: "+part+"\n\n")
		}
	}))
	defer s.Close()
	cfg := single(s.URL, "openai")
	cfg.Policies = []config.AIPolicy{{ID: "limited", Subjects: []string{"limited"}, BudgetUSD: 0.000001}, {ID: "normal", Subjects: []string{"normal"}}}
	h := testHandler(t, cfg)
	body := strings.Replace(strings.Replace(chat, "hello", "CANARY", 1), `"max_tokens"`, `"stream":true,"max_tokens"`, 1)
	if w := call(h, "limited", "/v1/chat/completions", body); w.Code != 429 || w.Header().Get("X-Gateway-Limit-Reason") != "budget_exhausted" || calls.Load() != 0 {
		t.Fatalf("budget admitted %d %v", w.Code, w.Header())
	}
	w := call(h, "normal", "/v1/chat/completions", body)
	if w.Code != 200 || !w.Flushed || w.Header().Get("X-Gateway-Cache") != "BYPASS" || !strings.Contains(w.Body.String(), "hello [REDACTED]") || strings.Contains(w.Body.String(), "CAN") || !strings.HasSuffix(w.Body.String(), "data: [DONE]\n\n") {
		t.Fatalf("stream %d: %s", w.Code, w.Body)
	}
	events, err := h.audit.Query(t.Context(), telemetry.Filter{Plane: "ai_gateway", Identity: "normal"})
	if err != nil || len(events) != 1 || events[0].TTFTMs <= 0 || len(events[0].DLPFindings) == 0 || events[0].TokensOut != 3 || events[0].CostUSD != 18e-6 {
		t.Fatalf("stream audit %v %+v", err, events)
	}
}
