package gateway

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestDoctorPresets(t *testing.T) {
	var probes atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		if r.Method != http.MethodGet || r.ContentLength != 0 || r.URL.RawQuery != "" {
			t.Errorf("doctor must only request the model list, got %s %s", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/openai/v1/models":
			if r.Header.Get("Authorization") != "Bearer bedrock-secret" || r.Header.Get("X-Test") != "header-secret" {
				t.Error("doctor did not use the provider credentials and headers")
			}
			w.WriteHeader(http.StatusNotFound)
		case "/v1beta/models":
			if r.Header.Get("X-Goog-Api-Key") != "google-secret" {
				t.Error("missing Gemini key")
			}
			w.WriteHeader(http.StatusOK)
		case "/unauthorized/v1/models":
			http.Error(w, "upstream-secret", http.StatusUnauthorized)
		default:
			t.Errorf("unexpected probe path %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer s.Close()
	c := config.Defaults()
	c.Storage.Path = filepath.Join(t.TempDir(), "doctor.db")
	c.Storage.MasterKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	c.AIGateway.Providers = map[string]config.Provider{
		"aws":    {Preset: "bedrock", Type: "openai", BaseURL: s.URL + "/openai/v1", AuthMode: "byok", APIKey: "bedrock-secret", ExtraHeaders: map[string]string{"X-Test": "header-secret"}},
		"google": {Preset: "gemini", Type: "gemini", BaseURL: s.URL + "/v1beta", APIKey: "google-secret"},
		"user":   {Preset: "openai", Type: "openai", BaseURL: s.URL, AuthMode: "passthrough"},
	}
	checks, err := Preflight(t.Context(), c)
	if err != nil || probes.Load() != 2 {
		t.Fatalf("doctor: %v checks=%v probes=%d", err, checks, probes.Load())
	}
	for _, want := range []string{"provider:aws preset:bedrock type:openai auth:byok models:unsupported", "provider:google preset:gemini type:gemini auth:standard models:200", "provider:user preset:openai type:openai auth:passthrough models:skipped"} {
		if !checks[want] {
			t.Errorf("missing resolution %q: %v", want, checks)
		}
	}
	c.AIGateway.Providers = map[string]config.Provider{
		"bad":     {Preset: "openai", Type: "openai", BaseURL: s.URL + "/unauthorized", APIKey: "bad-secret"},
		"missing": {Preset: "openai", Type: "openai", BaseURL: s.URL},
	}
	checks, err = Preflight(t.Context(), c)
	if err == nil || probes.Load() != 3 {
		t.Fatalf("doctor ignored bad keys or sent an unauthenticated probe: %v %v probes=%d", err, checks, probes.Load())
	}
	for key := range checks {
		if strings.Contains(key, "secret") || strings.Contains(err.Error(), "secret") {
			t.Fatal("doctor exposed credentials or upstream body")
		}
	}
	for _, want := range []string{"provider:bad preset:openai type:openai auth:standard models:401", "provider:missing preset:openai type:openai auth:standard models:missing-key"} {
		if ok, found := checks[want]; !found || ok {
			t.Errorf("missing failure %q: %v", want, checks)
		}
	}
}
