package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderAuthBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	t.Setenv("UPSTREAM_SECRET", "secret-key")
	t.Setenv("OPENAI_API_KEY", "default-key")
	load := func(s string) (Provider, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`version: "1"
storage: {path: ':memory:', master_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}
ai_gateway:
  providers:
    remote: {preset: openai, `+s+`}
`), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		return c.AIGateway.Providers["remote"], err
	}
	for mode, fields := range map[string]string{
		"byok":              "auth_mode: byok, api_key: '${UPSTREAM_SECRET}'",
		"standard":          "auth_mode: standard",
		"api_key":           "auth: {mode: api_key}",
		"passthrough":       "auth: {mode: passthrough}",
		"oauth_passthrough": "auth: {mode: oauth_passthrough, issuer: https://id.example, audience: service, scopes: [invoke]}",
		"per_user_oauth":    "auth: {mode: per_user_oauth, oauth: {client_id: client, auth_url: https://id.example/start, token_url: https://id.example/token, callback_url: https://gw.example/callback}}",
		"oidc_exchange":     "auth: {mode: oidc_exchange, subject_token_file: workload.jwt, exchange_params: {identity_provider_id: idp, service_account_id: account}}",
		"gcp_adc":           "auth: {mode: gcp_adc, credentials_file: creds.json}",
		"aws_sigv4":         "region: us-west-1, auth: {mode: aws_sigv4}",
		"vercel_oidc":       "auth: {mode: vercel_oidc, issuer: https://id.example, audience: team}",
		"mtls":              "auth: {mode: mtls, cert_file: cert.pem, key_file: key.pem}",
	} {
		p, err := load(fields)
		if err != nil || p.Mode() != mode {
			t.Errorf("%s: %v", mode, err)
		}
		switch mode {
		case "byok":
			if p.APIKey != "secret-key" {
				t.Error("explicit secret lost")
			}
		case "standard", "api_key":
			if p.APIKey != "default-key" {
				t.Error("preset default missing")
			}
		default:
			if p.APIKey != "" {
				t.Errorf("%s inherited a credential", mode)
			}
		}
	}
	for _, fields := range []string{"auth_mode: standard, auth: {mode: passthrough}", "auth: {mode: mtls}", "auth: {mode: oidc_exchange}", "auth: {mode: oauth_passthrough, issuer: https://id.example, audience: service}", "auth: {mode: aws_sigv4}", "auth: {mode: vercel_oidc}", "auth: {mode: per_user_oauth}", "api_key: '${UPSTREAM_SECRET}', auth: {mode: gcp_adc}"} {
		if _, err := load(fields); err == nil || strings.Contains(err.Error(), "secret-key") {
			t.Errorf("unsafe or invalid provider accepted: %s", fields)
		}
	}
}
