package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPresets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	t.Setenv("GATEWAY_MASTER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	load := func(t *testing.T, fields string) (Provider, error) {
		t.Helper()
		doc := "version: '1'\nstorage: {path: ':memory:', master_key: '${GATEWAY_MASTER_KEY}'}\nai_gateway:\n  providers:\n    upstream: {" + fields + "}\n"
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		return c.AIGateway.Providers["upstream"], err
	}
	for _, tc := range []struct{ name, kind, url, env string }{
		{"openai", "openai", "https://api.openai.com/v1", "OPENAI_API_KEY"},
		{"anthropic", "anthropic", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY"},
		{"gemini", "gemini", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY"},
		{"xai", "openai", "https://api.x.ai/v1", "XAI_API_KEY"},
		{"deepseek", "openai", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"},
		{"openrouter", "openai", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"},
		{"vercel", "openai", "https://ai-gateway.vercel.sh/v1", "AI_GATEWAY_API_KEY"},
		{"cloudflare", "openai", "https://api.cloudflare.com/client/v4/accounts/demo/ai/v1", "CLOUDFLARE_API_TOKEN"},
		{"bedrock", "openai", "https://bedrock-runtime.us-west-2.amazonaws.com/openai/v1", "AWS_BEARER_TOKEN_BEDROCK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.env, tc.name+"-test-key")
			p, err := load(t, "preset: "+tc.name+", region: us-west-2, account_id: demo")
			if err != nil || p.Type != tc.kind || p.BaseURL != tc.url || p.APIKey != tc.name+"-test-key" {
				t.Fatalf("incorrect provider resolution for %s: %v", tc.name, err)
			}
		})
	}
	t.Setenv("ANTHROPIC_API_KEY", "ambient")
	p, err := load(t, `preset: anthropic, type: openai, base_url: https://proxy.example/v1, api_key: explicit, extra_headers: {anthropic-version: custom}`)
	if err != nil || p.Type != "openai" || p.BaseURL != "https://proxy.example/v1" || p.APIKey != "explicit" || len(p.ExtraHeaders) != 1 || p.ExtraHeaders["Anthropic-Version"] != "custom" {
		t.Fatalf("explicit fields did not win: %v", err)
	}
	for _, fields := range []string{"preset: anthropic, auth_mode: passthrough", "preset: anthropic, auth: {mode: passthrough}", "type: anthropic, base_url: https://proxy.example"} {
		if p, err := load(t, fields); err != nil || p.APIKey != "" {
			t.Errorf("unexpected ambient key for %q: %v", fields, err)
		}
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	if p, err := load(t, "preset: anthropic"); err != nil || p.APIKey != "" || p.ExtraHeaders["Anthropic-Version"] != "2023-06-01" {
		t.Fatalf("implicit key should be optional at load: %v", err)
	}
	for _, fields := range []string{`preset: anthropic, api_key: "${ANTHROPIC_API_KEY}"`, "preset: misspelled"} {
		if _, err := load(t, fields); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
}

func TestPresetTemplates(t *testing.T) {
	for _, tc := range []struct {
		p     Provider
		field string
	}{
		{Provider{Preset: "bedrock"}, "region"},
		{Provider{Preset: "bedrock", Region: "us-west-2.example.com/"}, "region"},
		{Provider{Preset: "cloudflare"}, "account_id"},
		{Provider{Preset: "cloudflare", AccountID: "../other"}, "account_id"},
		{Provider{Preset: "cloudflare", AccountID: "abc", GatewayID: "demo\r\nInjected: 1"}, "gateway_id"},
		{Provider{Preset: "openai", ExtraHeaders: map[string]string{"X-Route": "{gateway_id}"}}, "gateway_id"},
	} {
		if _, err := ResolvePreset(tc.p); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("expected a %s error, got %v", tc.field, err)
		}
	}
	p, err := ResolvePreset(Provider{Preset: "bedrock", BaseURL: "https://proxy.example/v1"})
	if err != nil || p.BaseURL != "https://proxy.example/v1" {
		t.Fatalf("region required for overridden base URL: %v", err)
	}
	p, err = ResolvePreset(Provider{Preset: "cloudflare", AccountID: "acct", GatewayID: "my-gateway", ExtraHeaders: map[string]string{"X-Account": "{account_id}/{gateway_id}", "X-Secret": "${region}"}})
	if err != nil || p.ExtraHeaders["X-Account"] != "acct/my-gateway" || p.ExtraHeaders["X-Secret"] != "${region}" || p.ExtraHeaders["Cf-Aig-Gateway-Id"] != "my-gateway" {
		t.Fatalf("header template resolution: %v", err)
	}
}
