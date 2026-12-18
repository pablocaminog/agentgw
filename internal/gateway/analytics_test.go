package gateway

import (
	"encoding/base64"
	"encoding/json"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnalytics(t *testing.T) {
	c := config.Defaults()
	c.Storage.Path = ":memory:"
	c.Storage.MasterKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	c.Auth.Tokens = []config.Token{{ID: "operator", Subject: "admin", Secret: "admin-secret", Scopes: []string{"admin"}}, {ID: "worker", Subject: "dev", Secret: "data-secret", Scopes: []string{"ai"}}}
	const ui = "/admin/analytics/"
	const api = "/admin/v1/analytics"
	call := func(h http.Handler, path, key string, status int) string {
		t.Helper()
		method := "GET"
		if path == api {
			method = "POST"
		}
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.Header.Set("X-AGW-App", "demo")
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	r, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	call(r.Admin, ui, "", 404)
	r.Close()
	c.Telemetry.Dashboard = true
	c.Telemetry.PayloadStorage = "full"
	r, err = Open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	call(r.Data, ui, "", 404)
	call(r.Data, api, "admin-secret", 404)
	call(r.Admin, ui, "", 200)
	call(r.Admin, api, "invalid", 401)
	call(r.Admin, api, "data-secret", 403)
	call(r.Data, "/v1/models?key=hidden-value", "bad", 401)
	call(r.Data, "/mcp", "data-secret", 403)
	call(r.Data, "/v1/models", "data-secret", 200)
	raw := call(r.Admin, api, "admin-secret", 200)
	var a telemetry.Analytics
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	if a.Total.Requests != 3 || a.Total.Denied != 2 || a.Total.AI != 2 || a.Recent[0].TokenID != "worker" || a.Recent[0].App != "demo" || a.Recent[1].Identity != "dev" || strings.Contains(raw, "secret") || strings.Contains(raw, "hidden-value") {
		t.Fatalf("incorrect admission events: %+v", a.Recent)
	}
}
