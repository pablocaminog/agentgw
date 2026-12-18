package aigw

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestAutoSemanticClassifier(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected classifier request: %s %v", r.URL, r.Header)
		}
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if !strings.Contains(string(payload), `"model":"small"`) || strings.Contains(string(payload), "private metadata") {
			t.Errorf("classifier received unexpected fields: %s", payload)
		}
		switch {
		case strings.Contains(string(payload), "stall"):
			<-release
		case strings.Contains(string(payload), "offline"):
			w.WriteHeader(503)
		case strings.Contains(string(payload), "invalid"):
			io.WriteString(w, `{"choices":[{"message":{"content":"b/team/large"}}]}`)
		default:
			io.WriteString(w, `{"choices":[{"message":{"content":"code"}}]}`)
		}
	}))
	defer server.Close()
	defer close(release)
	cfg := autoFixture()
	cfg.Providers["a"] = config.Provider{Type: "openai", BaseURL: server.URL + "/v1"}
	cfg.Auto.Tiers["code"] = []string{"b/team/large"}
	cfg.Auto.Classifier = config.AutoClassifier{Provider: "a", Model: "small", Timeout: 100 * time.Millisecond}
	body := map[string]any{"input": "ambiguous", "metadata": "private metadata"}
	if d := decisionFor(t, testHandler(t, cfg), "auto", "", body, 300, false); d.Tier != "general" || calls.Load() != 0 {
		t.Fatalf("disabled classifier: %+v", d)
	}
	cfg.Auto.Classifier.Enabled = true
	h := testHandler(t, cfg)
	if d := decisionFor(t, h, "auto", "", body, 300, true); d.Tier != "general" || calls.Load() != 0 {
		t.Fatalf("dry-run classification: %+v", d)
	}
	if d := decisionFor(t, h, "auto", "", body, 10, false); d.Tier != "simple" || calls.Load() != 0 {
		t.Fatalf("unambiguous classification: %+v", d)
	}
	if d := decisionFor(t, h, "auto", "", body, 300, false); d.Tier != "code" || !slices.Equal(d.Candidates, []string{"b/team/large"}) || calls.Load() != 1 {
		t.Fatalf("semantic prediction: %+v", d)
	}
	for _, prompt := range []string{"offline", "invalid"} {
		body["input"] = prompt
		if d := decisionFor(t, h, "auto", "", body, 300, false); d.Tier != "general" || len(d.Candidates) != 2 {
			t.Fatalf("%s fallback: %+v", prompt, d)
		}
	}
	cfg.Policies = []config.AIPolicy{{ID: "deny-classifier", Providers: []string{"b"}}}
	if d := decisionFor(t, testHandler(t, cfg), "auto", "", body, 300, false); d.Tier != "general" || calls.Load() != 3 {
		t.Fatalf("classifier policy violation: %+v, calls %d", d, calls.Load())
	}
	body["input"] = "stall"
	result := make(chan *Decision, 1)
	go func() { result <- decisionFor(t, h, "auto", "", body, 300, false) }()
	select {
	case d := <-result:
		if d.Tier != "general" || len(d.Candidates) != 2 || calls.Load() != 4 {
			t.Fatalf("timeout fallback: %+v, calls %d", d, calls.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("classifier blocked routing beyond its deadline")
	}
}
