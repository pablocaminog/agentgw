package aigw

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/config"
)

func loadPresetProvider(t *testing.T, fields string) (config.Provider, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	doc := "version: '1'\nstorage: {path: ':memory:', master_key: '" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "'}\nai_gateway:\n  providers:\n    p: {" + fields + "}\n"
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	return c.AIGateway.Providers["p"], err
}

func presetRequest(t *testing.T, p config.Provider) *http.Request {
	t.Helper()
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("Authorization", "Bearer gateway-key")
	r.Header.Set("OpenAI-Beta", "caller")
	req, err := upstream(r, p, providers.Chat, "actual", false, p.APIKey, []byte(chat))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestExtraHeaders(t *testing.T) {
	t.Setenv("HEADER_SECRET", "env-secret")
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("file-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const fields = `type: openai, base_url: https://example.org, api_key: upstream, extra_headers: `
	p, err := loadPresetProvider(t, fields+`{X-From-Env: "${HEADER_SECRET}", X-From-File: "file://`+secret+`", OpenAI-Beta: configured}`)
	if err != nil {
		t.Fatal(err)
	}
	h := presetRequest(t, p).Header
	if h.Get("X-From-Env") != "env-secret" || h.Get("X-From-File") != "file-secret" || h.Get("OpenAI-Beta") != "configured" || h.Get("Authorization") != "Bearer upstream" {
		t.Fatal("unexpected upstream credentials or extra headers")
	}
	for _, name := range []string{
		"authorization", "x-API-kEy", "X-Goog-API-Key", "Cf-Aig-Authorization", "X-Gateway-Upstream-Key", "X-Gateway-Upstream-Token",
		"X-Service-Client-Secret", "CF-Access-Client-Secret", "cf-access-jwt-assertion", "Host", "Content-Length", "Connection",
		"proxy-connection", "keep-alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "bad name",
	} {
		_, err := loadPresetProvider(t, fields+fmt.Sprintf(`{%q: "${HEADER_SECRET}"}`, name))
		if err == nil || strings.Contains(err.Error(), "env-secret") {
			t.Errorf("unsafe header %q: %v", name, err)
		}
	}
	t.Setenv("HEADER_SECRET", "env-secret\r\nInjected: 1")
	for _, headers := range []string{`{X-Extra: "${HEADER_SECRET}"}`, `{X-Extra: one, x-extra: two}`} {
		if _, err := loadPresetProvider(t, fields+headers); err == nil || strings.Contains(err.Error(), "env-secret") {
			t.Errorf("unsafe extra headers accepted or leaked: %v", err)
		}
	}
}

func TestCloudflarePreset(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "cloudflare-key")
	const fields = "preset: cloudflare, account_id: abc"
	p, err := loadPresetProvider(t, fields+", gateway_id: demo")
	if err != nil {
		t.Fatal(err)
	}
	req := presetRequest(t, p)
	if req.URL.String() != "https://api.cloudflare.com/client/v4/accounts/abc/ai/v1/chat/completions" || req.Header.Get("Authorization") != "Bearer cloudflare-key" || req.Header.Get("cf-aig-gateway-id") != "demo" {
		t.Fatal("incorrect Cloudflare endpoint, gateway or credential")
	}
	p, err = loadPresetProvider(t, fields)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := presetRequest(t, p).Header["Cf-Aig-Gateway-Id"]; exists {
		t.Fatal("gateway ID should not be sent when absent")
	}
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer s.Close()
	p.BaseURL = s.URL
	cfg := single(s.URL, "openai")
	cfg.Providers["p"] = p
	cfg.Policies = []config.AIPolicy{{ID: "allowed", Subjects: []string{"alice"}}}
	cfg.Routes["alias"] = config.Route{Targets: []config.Target{{Provider: "p", Model: "@cf/meta/example"}}}
	w := call(testHandler(t, cfg), "alice", "/v1/chat/completions", chat)
	if w.Code < 400 || w.Code == http.StatusForbidden || calls.Load() != 0 {
		t.Fatalf("Workers AI without a gateway ID: status=%d upstream calls=%d", w.Code, calls.Load())
	}
}

func TestBedrockPreset(t *testing.T) {
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-key")
	p, err := loadPresetProvider(t, "preset: bedrock, region: us-east-2")
	if err != nil {
		t.Fatal(err)
	}
	req := presetRequest(t, p)
	if req.URL.String() != "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1/chat/completions" || req.Header.Get("Authorization") != "Bearer bedrock-key" {
		t.Fatal("incorrect Bedrock endpoint or credential")
	}
}
