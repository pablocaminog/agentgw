package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.yaml")
	secret := filepath.Join(dir, "secret")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	t.Setenv("KEY", key)
	if err := os.WriteFile(secret, []byte("sensitive-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const base = `version: "1"
storage: {path: gateway.db, master_key: "${KEY}"}
`
	write := func(doc string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(base + `ai_gateway:
  providers:
    p: {type: openai, base_url: "https://example.org", auth_mode: byok, api_key: "file://` + secret + `"}
  routes:
    coder: {targets: [{provider: p, model: test}], cache_ttl: 30s}
`)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Storage.MasterKey != key || c.AIGateway.Providers["p"].APIKey != "sensitive-key" || c.Storage.Path != filepath.Join(dir, "gateway.db") {
		t.Fatal("unresolved secrets or path")
	}
	write(`{"version":"1","storage":{"path":":memory:","master_key":"${KEY}"}}`)
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{`server: {admin_listen: ":8081"}`, `dlp: {enabled: true, patterns: {private: "["}}`, `auth: {tokens: [{secret: sensitive-key}]}`, `server: {unknown: sensitive-key}`, `dlp: {action: bogus}`, `telemetry: {retention_days: sensitive-key}`, `mcp_portal: {servers: {a: {transport: sse, url: "https://example.com", auth_mode: per_user_oauth}}}`, `ai_gateway: {providers: {p: {type: openai, base_url: "https://a"}, q: {type: openai, base_url: "https://b"}}, policies: [{id: only, providers: [p]}], routes: {x: {targets: [{provider: p, model: x}, {provider: q, model: x}]}}}`, "---\n{}"} {
		write(base + extra)
		if _, err := Load(path); err == nil || strings.Contains(err.Error(), "sensitive-key") {
			t.Errorf("expected sanitized rejection for %s: %v", extra, err)
		}
	}
	t.Setenv("KEY", "")
	write(base)
	if _, err = Load(path); err == nil {
		t.Fatal("missing env accepted")
	}
}
