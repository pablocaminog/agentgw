package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestProviderAdd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.yaml")
	const customKey = "privateOverrideValue"
	const defaultKey = "private-default-value"
	const existingKey = "private-existing-value"
	master := base64.StdEncoding.EncodeToString(make([]byte, 32))
	t.Setenv("TEST_MASTER", master)
	t.Setenv("TEST_ACCOUNT_KEY", customKey)
	t.Setenv(customKey, "")
	t.Setenv("OPENAI_API_KEY", defaultKey)
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("UNSET_PROVIDER_KEY", "")

	checkPrivate := func(data []byte) {
		t.Helper()
		for _, secret := range []string{customKey, defaultKey, existingKey, master} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("resolved secret exposed")
			}
		}
	}
	run := func(want int, args ...string) []byte {
		t.Helper()
		var out, stderr bytes.Buffer
		code := Run(t.Context(), append([]string{"provider", "--config", path}, args...), nil, &out, &stderr)
		checkPrivate(out.Bytes())
		checkPrivate(stderr.Bytes())
		if code != want {
			t.Fatalf("exit %d, want %d: %s", code, want, stderr.String())
		}
		if code != 0 {
			if out.Len() != 0 || !json.Valid(stderr.Bytes()) {
				t.Fatal("expected a JSON error on stderr only")
			}
			return stderr.Bytes()
		}
		if stderr.Len() != 0 || !json.Valid(out.Bytes()) {
			t.Fatal("expected a JSON result on stdout only")
		}
		return out.Bytes()
	}
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		checkPrivate(data)
		return string(data)
	}

	// Discovery works before initialization, and never prints environment values.
	var list struct {
		Presets []providerInfo `json:"presets"`
	}
	if err := json.Unmarshal(run(0, "list"), &list); err != nil {
		t.Fatal(err)
	}
	vars := make(map[string]providerInfo)
	for i, item := range list.Presets {
		if i > 0 && list.Presets[i-1].Preset >= item.Preset {
			t.Fatal("presets must be unique and sorted")
		}
		vars[item.Preset] = item
	}
	if vars["openai"].KeyEnv != "OPENAI_API_KEY" || !vars["openai"].Detected || vars["anthropic"].KeyEnv != "ANTHROPIC_API_KEY" || vars["anthropic"].Detected {
		t.Fatal("incorrect detection of present or absent default keys")
	}

	keyFile := filepath.Join(dir, "provider.key")
	if err := os.WriteFile(keyFile, []byte(existingKey), 0600); err != nil {
		t.Fatal(err)
	}
	ref := (&url.URL{Scheme: "file", Path: keyFile}).String()
	const base = `# keep the private deployment settings
version: "1"
storage: {path: gateway.db, master_key: "${TEST_MASTER}"}
`
	write(base + `ai_gateway:
  providers:
    existing: {type: openai, base_url: "https://example.org", api_key: "` + ref + `"} # local credential
  routes:
    old: {targets: [{provider: existing, model: old-model}]}
`)
	const accountID = "00000000000000000000000000000000"
	const model = "@cf/meta/llama-3.1-8b-instruct"
	var added providerInfo
	if err := json.Unmarshal(run(0, "add", "cloudflare", "--name", "edge", "--account-id", accountID, "--gateway-id", "demo", "--key-env", "TEST_ACCOUNT_KEY", "--route", "workers", "--model", model), &added); err != nil {
		t.Fatal(err)
	}
	if added.Name != "edge" || added.Route != "workers" || added.KeyEnv != "TEST_ACCOUNT_KEY" || !added.Detected {
		t.Fatal("incorrect provider summary")
	}
	run(0, "add", "openai")
	run(0, "add", "bedrock", "--region", "us-east-1")
	data := read()
	for _, keep := range []string{"# keep the private deployment settings", "# local credential", ref, "${TEST_MASTER}", "${TEST_ACCOUNT_KEY}"} {
		if !strings.Contains(data, keep) {
			t.Fatalf("missing comment or secret reference %q", keep)
		}
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ai := c.AIGateway
	edge := ai.Providers["edge"]
	if edge.Preset != "cloudflare" || edge.AccountID != accountID || edge.GatewayID != "demo" || edge.APIKey != customKey || ai.Providers["openai"].APIKey != defaultKey || ai.Providers["bedrock"].Region != "us-east-1" || ai.Providers["existing"].APIKey != existingKey {
		t.Fatal("incorrect providers after reload")
	}
	if targets := ai.Routes["workers"].Targets; len(targets) != 1 || targets[0].Provider != "edge" || targets[0].Model != model || len(ai.Routes["old"].Targets) != 1 {
		t.Fatal("new or existing route corrupted")
	}

	for _, args := range [][]string{
		{"unknown"}, {"cloudflare"}, {"bedrock", "--name", "west"}, {"openai"},
		{"cloudflare", "--account-id", accountID, "--route", "missing-gateway", "--model", model},
		{"anthropic", "--route", "old", "--model", "test"}, {"anthropic", "--route", "chat"},
		{"anthropic", "--model", "test"}, {"anthropic", "--key-env", customKey}, {"anthropic", "--key-env", defaultKey},
		{"anthropic", "--key-env", "UNSET_PROVIDER_KEY"},
	} {
		run(1, append([]string{"add"}, args...)...)
		if read() != data {
			t.Fatal("failed add mutated configuration")
		}
	}
	restricted := base + `ai_gateway:
  providers: {approved: {preset: openai}}
  policies: [{id: limited, providers: [approved]}]
`
	write(restricted)
	run(1, "add", "anthropic", "--route", "blocked", "--model", "test")
	if read() != restricted {
		t.Fatal("policy-blocked route partially applied")
	}
	for _, invalid := range []string{base + "---\n{}\n", base + "auth: [" + existingKey + "\n", base + "ai_gateway: {providers: []}\n"} {
		write(invalid)
		run(1, "add", "openai")
		if got, err := os.ReadFile(path); err != nil || string(got) != invalid {
			t.Fatal("invalid input was overwritten")
		}
	}

	write(`{"version":"1","storage":{"path":":memory:","master_key":"${TEST_MASTER}"}}`)
	run(0, "add", "anthropic")
	if raw := read(); !json.Valid([]byte(raw)) || !strings.Contains(raw, "${TEST_MASTER}") || !strings.Contains(raw, "anthropic") {
		t.Fatal("JSON source format, reference or provider lost")
	}
}
