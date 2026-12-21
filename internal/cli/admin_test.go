package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/gateway"
)

func TestAdminAgentLifecycle(t *testing.T) {
	cfg := config.Defaults()
	cfg.Storage.Path = ":memory:"
	cfg.Storage.MasterKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg.Auth.Tokens = []config.Token{{ID: "ops", Subject: "ops", Secret: "private-admin", Scopes: []string{"admin"}}}
	r, err := gateway.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Verify = func(context.Context) (any, error) { return map[string]bool{"passed": true}, nil }
	srv := httptest.NewServer(r.Admin)
	defer srv.Close()
	t.Setenv("GATEWAY_ADMIN_URL", srv.URL)
	t.Setenv("GATEWAY_ADMIN_TOKEN_FILE", "")
	t.Setenv("GATEWAY_ADMIN_TOKEN", "private-admin")
	var issued string
	run := func(code int, body, want string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		got := Run(t.Context(), append([]string{"admin"}, args...), strings.NewReader(body), &out, &stderr)
		all := out.String() + stderr.String()
		if strings.Contains(all, "private-admin") || strings.Contains(all, "gw_") || issued != "" && strings.Contains(all, issued) {
			t.Fatal("CLI exposed credential")
		}
		if got != code || !json.Valid([]byte(all)) || !strings.Contains(all, want) || code != 0 && out.Len() != 0 {
			t.Fatalf("%v: code %d, output %s", args, got, all)
		}
	}
	run(0, "", "config_inspect", "discover")
	run(0, "", `"ok":true`, "health")
	run(0, "", "gateway_mcp_tools", "metrics")
	run(0, "", `"database":true`, "doctor")
	run(0, "", `"passed":true`, "verify")
	run(0, "", `"total"`, "analytics")
	run(0, "", "[]", "audit", "--limit", "1")
	run(0, "", "[]", "catalog", "list")
	run(0, "", `"ok":true`, "catalog", "sync")
	run(1, `{"status":"bad"}`, "400", "catalog", "status", "--input", "-")
	run(0, `{"plane":"ai","provider":"example","model":"chat","subject":"ops"}`, `"allowed":true`, "simulate", "--input", "-")
	dir := t.TempDir()
	dst := filepath.Join(dir, "reader.token")
	payload := `{"id":"readonly","subject":"observer","scopes":["config:read"]}`
	run(0, payload, `"id":"readonly"`, "tokens", "issue", "--input", "-", "--secret-out", dst)
	info, err := os.Stat(dst)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe permissions")
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	issued = strings.TrimSpace(string(b))
	if issued == "" {
		t.Fatal("missing secret")
	}
	run(1, strings.Replace(payload, "readonly", "extra", 1), "never overwritten", "tokens", "issue", "--input", "-", "--secret-out", dst)
	run(0, "", "providers", "config", "ai_gateway", "--token-file", dst)
	run(1, "", "403", "catalog", "sync", "--token-file", dst)
	run(0, "", "observer", "tokens", "list")
	run(0, "", `"ok":true`, "tokens", "revoke", "readonly")
	run(1, "", "401", "config", "--token-file", dst)
	run(1, `{}`, "400", "tokens", "issue", "--input", "-", "--secret-out", dst+".failed")
	if _, err = os.Stat(dst + ".failed"); !os.IsNotExist(err) {
		t.Fatal("left unusable secret file")
	}
}
