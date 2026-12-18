package gateway

import (
	"bytes"
	"log/slog"
	"strings"

	"encoding/base64"
	"github.com/pablocaminog/agentgw/internal/telemetry"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestPlaneIsolationAndPreflight(t *testing.T) {
	c := config.Defaults()
	c.Storage.Path = filepath.Join(t.TempDir(), "deployment.db")
	c.Storage.MasterKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	c.Auth.Tokens = []config.Token{{ID: "admin", Subject: "op", Secret: "operator", Scopes: []string{"admin"}}, {ID: "test", Subject: "user", Secret: "developer", Scopes: []string{"ai"}}}
	r, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	request := func(h http.Handler, path, key string, want int) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-User-Id", "op")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("%s: %d not %d", path, w.Code, want)
		}
	}
	request(r.Data, "/admin/v1/catalog", "operator", 404)
	request(r.Data, "/v1/models", "operator", 403)
	request(r.Admin, "/admin/v1/catalog", "developer", 403)
	request(r.Data, "/mcp", "developer", 403)
	var access bytes.Buffer
	old := slog.Default()
	slog.SetDefault(telemetry.NewLogger(&access, "json"))
	defer slog.SetDefault(old)
	request(r.Admin, "/admin/v1/catalog", "operator", 200)
	if !strings.Contains(access.String(), `"subject":"op"`) || !strings.Contains(access.String(), `"auth_method":"api_key"`) {
		t.Fatalf("missing operator attribution: %s", access.String())
	}
	c.Auth.Tokens = c.Auth.Tokens[:1]
	if _, err := Preflight(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	request(r.Data, "/v1/models", "developer", 200)
	other, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	other.Close()
	request(r.Data, "/v1/models", "developer", 401)
	bad := make([]byte, 32)
	bad[0] = 1
	c.Storage.MasterKey = base64.StdEncoding.EncodeToString(bad)
	if d, err := Open(c); err == nil {
		d.Close()
		t.Fatal("accepted changed master key")
	}
	if checks, err := Preflight(t.Context(), c); err == nil || checks["vault"] {
		t.Fatal("doctor missed changed key")
	}
}
