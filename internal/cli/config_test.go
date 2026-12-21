package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
	"gopkg.in/yaml.v3"
)

const configSource = `# site settings
version: "1"
storage:
  path: gateway.db
  master_key: "${TEST_CONFIG_MASTER}" # keep reference
  cache_size: 77
auth:
  tokens: [{id: existing, subject: agent, scopes: [mcp], secret: "${TEST_CONFIG_TOKEN}"}]
  trusted_proxies: ["192.0.2.0/24", "198.51.100.0/24"]
`

func configFixture(t *testing.T) string {
	t.Helper()
	t.Setenv("TEST_CONFIG_MASTER", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("TEST_CONFIG_TOKEN", "sensitive-token")
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(configSource), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runConfig(t *testing.T, path, stdin string, want int, args ...string) []byte {
	t.Helper()
	var out, stderr bytes.Buffer
	code := Run(t.Context(), append([]string{"config", "--config", path}, args...), strings.NewReader(stdin), &out, &stderr)
	for _, secret := range []string{os.Getenv("TEST_CONFIG_MASTER"), os.Getenv("TEST_CONFIG_TOKEN"), "sensitive-patch"} {
		if bytes.Contains(out.Bytes(), []byte(secret)) || bytes.Contains(stderr.Bytes(), []byte(secret)) {
			t.Fatal("configuration output exposed a credential or private patch content")
		}
	}
	if code != want {
		t.Fatalf("exit %d, want %d: %s", code, want, stderr.String())
	}
	if code == 0 {
		if stderr.Len() != 0 || !json.Valid(out.Bytes()) {
			t.Fatal("expected JSON on stdout only")
		}
	} else if out.Len() != 0 || !json.Valid(stderr.Bytes()) {
		t.Fatal("expected a JSON error on stderr only")
	}
	return out.Bytes()
}

func TestConfigInspection(t *testing.T) {
	path := configFixture(t)
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(runConfig(t, path, "", 0, "show"), &settings); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"storage", "auth", "ai_gateway", "mcp_portal"} {
		if !bytes.Equal(settings[key], bytes.TrimSpace(runConfig(t, path, "", 0, "show", key))) {
			t.Fatalf("inconsistent section %s", key)
		}
	}
	runConfig(t, path, "", 1, "show", "sensitive-patch")
	schema := runConfig(t, path+".missing", "", 0, "schema")
	if !bytes.Contains(schema, []byte(`"mcp_portal"`)) || !bytes.Contains(schema, []byte(`"ai_gateway"`)) {
		t.Fatal("schema missing gateway sections")
	}
}

func TestConfigPatch(t *testing.T) {
	path := configFixture(t)
	const patch = `{"storage":{"cache_size":null},"auth":{"trusted_proxies":["203.0.113.0/24"]},"admin_mcp":{"enabled":false},"mcp_portal":{"servers":{"docs":{"transport":"stdio","command":"tool","args":["sensitive-patch"],"proxy":null}}}}`
	var result struct {
		Written bool `json:"written"`
		Config  struct {
			AdminMCP struct {
				Enabled *bool `json:"enabled"`
			} `json:"admin_mcp"`
		} `json:"config"`
	}
	if err := json.Unmarshal(runConfig(t, path, patch, 0, "patch", "--input", "-"), &result); err != nil || result.Written || result.Config.AdminMCP.Enabled == nil || *result.Config.AdminMCP.Enabled {
		t.Fatal("dry run did not preview candidate")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != configSource {
		t.Fatal("dry run modified source")
	}
	input := path + ".patch"
	if err := os.WriteFile(input, []byte(patch), 0600); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(runConfig(t, path, "", 0, "patch", "--input", input, "--write"), &result); err != nil || !result.Written {
		t.Fatal("write not reported")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"# site settings", "# keep reference", "${TEST_CONFIG_MASTER}", "${TEST_CONFIG_TOKEN}"} {
		if !bytes.Contains(b, []byte(keep)) {
			t.Fatal("lost comment or reference")
		}
	}
	c, err := config.Load(path)
	if err != nil || c.Storage.CacheSize != config.Defaults().Storage.CacheSize || c.Storage.Path != filepath.Join(filepath.Dir(path), "gateway.db") || c.AdminMCP.Enabled || len(c.Auth.TrustedProxies) != 1 || c.Auth.TrustedProxies[0] != "203.0.113.0/24" || c.MCPPortal.Servers["docs"].Command != "tool" {
		t.Fatal("unexpected configuration after merge")
	}
}

func TestConfigServiceGroup(t *testing.T) {
	path := configFixture(t)
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	runConfig(t, path, `{"telemetry":{"config_portal":true}}`, 0, "patch", "--input", "-", "--write")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("service lost read access: %v", info.Mode())
	}
}

func TestConfigPatchJSON(t *testing.T) {
	path := configFixture(t)
	if err := os.WriteFile(path, []byte(`{"version":"1","storage":{"path":":memory:","master_key":"${TEST_CONFIG_MASTER}"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	runConfig(t, path, `{"storage":{"cache_size":12}}`, 0, "patch", "--write", "--input", "-")
	b, err := os.ReadFile(path)
	if err != nil || !json.Valid(b) || !bytes.Contains(b, []byte("${TEST_CONFIG_MASTER}")) {
		t.Fatal("JSON format or reference lost")
	}
	if c, err := config.Load(path); err != nil || c.Storage.CacheSize != 12 {
		t.Fatal("JSON edit not applied")
	}
}

func TestConfigPatchRejection(t *testing.T) {
	path := configFixture(t)
	for _, patch := range []string{
		``, `null`, `[]`, `{} {}`, `{"sensitive-patch":`, `storage: {cache_size: 1}`,
		`{"storage":{"cache_size":1,"cache_size":2}}`, `{"storage":null}`, `{"storage":{"master_key":"sensitive-patch"}}`,
		`{"mcp_portal":{"policies":[{"expression":"sensitive-patch("}]}}`,
		`{"ai_gateway":{"providers":{"sensitive-patch":{"type":"openai","base_url":"invalid"}}}}`,
	} {
		runConfig(t, path, patch, 1, "patch", "--input", "-", "--write")
	}
	runConfig(t, path, "{}", 1, "patch", "--write")
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	runConfig(t, link, `{"admin_mcp":{"enabled":false}}`, 1, "patch", "--input", "-", "--write")
	if _, err := os.Readlink(link); err != nil {
		t.Fatal("replaced symlink")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != configSource {
		t.Fatal("failed edit changed source")
	}
	if err := os.WriteFile(path, []byte(configSource+"---\n{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runConfig(t, path, "{}", 1, "patch", "--input", "-", "--write")
}

func TestConfigConcurrentEdit(t *testing.T) {
	path := configFixture(t)
	const newer = configSource + "# concurrent manual change\n"
	_, err := editConfig(path, true, func(*yaml.Node) error {
		if err := addProvider(path, "second", config.Provider{Type: "openai", BaseURL: "https://example.org"}, "", ""); err == nil {
			t.Fatal("provider writer ignored concurrent patch lock")
		}
		if err := os.WriteFile(path, []byte(newer), 0600); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if err == nil {
		t.Fatal("concurrent modification not detected")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != newer {
		t.Fatal("lost concurrent change")
	}
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		t.Fatal("temporary file or lock left behind")
	}
}
