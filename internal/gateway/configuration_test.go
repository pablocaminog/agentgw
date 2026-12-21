package gateway

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

func TestConfigurationAccess(t *testing.T) {
	c := config.Defaults()
	c.Storage.Path = ":memory:"
	c.Storage.MasterKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	c.Auth.Tokens = []config.Token{{ID: "ops", Subject: "ops", Secret: "private-ops", Scopes: []string{"admin"}}, {ID: "app", Subject: "app", Secret: "private-app", Scopes: []string{"ai", "mcp"}}, {ID: "reader", Subject: "operator", Secret: "private-reader", Scopes: []string{"config:read"}}}
	c.AIGateway.Providers = map[string]config.Provider{"team": {Type: "openai", BaseURL: "https://example.org/private-path", APIKey: "private-key", AuthMode: "byok"}}
	c.AIGateway.Routes = map[string]config.Route{"quarterly-forecast-route": {Targets: []config.Target{{Provider: "team", Model: "small"}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	request := func(h http.Handler, method, path, key, body string, want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
		if want == 200 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("configuration or token list is cacheable")
		}
		return w.Body.String()
	}
	const api = "/admin/v1/config"
	const ui = "/admin/config/"
	const list = "/admin/v1/tokens"
	r, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	request(r.Admin, "GET", ui, "", "", 404)
	r.Close()
	c.Telemetry.ConfigPortal = true
	r, err = Open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	request(r.Data, "GET", ui, "", "", 404)
	request(r.Data, "GET", api, "private-ops", "", 404)
	shell := request(r.Admin, "GET", ui, "", "", 200)
	if strings.Contains(shell, "private-key") || strings.Contains(shell, "quarterly-forecast-route") {
		t.Fatal("public shell contains state")
	}
	request(r.Admin, "GET", "/admin/analytics/", "", "", 404)
	request(r.Admin, "GET", api, "", "", 401)
	request(r.Admin, "GET", api, "private-app", "", 403)
	for _, path := range []string{list, "/admin/v1/catalog", "/admin/v1/audit", "/admin/v1/metrics"} {
		request(r.Admin, "GET", path, "private-reader", "", 403)
	}
	for _, path := range []string{list, "/admin/mcp", "/admin/v1/catalog/sync", "/admin/v1/analytics", api} {
		request(r.Admin, "POST", path, "private-reader", "{}", 403)
	}
	request(r.Admin, "DELETE", list+"/app", "private-reader", "", 403)
	request(r.Data, "GET", "/v1/models", "private-reader", "", 403)
	request(r.Data, "GET", "/mcp", "private-reader", "", 403)
	request(r.Admin, "PUT", api, "private-ops", "{}", 405)
	request(r.Admin, "GET", api+"?section=credentials", "private-reader", "", 400)
	request(r.Admin, "GET", api+"?section=auth&section=server", "private-reader", "", 400)
	for _, key := range []string{"private-reader", "private-ops"} {
		data := request(r.Admin, "GET", api, key, "", 200)
		if !strings.Contains(data, "quarterly-forecast-route") || !strings.Contains(data, `"catalog":[]`) || strings.Contains(data, "private-") || strings.Contains(data, c.Storage.MasterKey) {
			t.Fatal("incorrect redaction or missing routes")
		}
	}
	// Verify a dynamically issued reader can be revoked without restarting.
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	issued := request(r.Admin, "POST", list, "private-ops", fmt.Sprintf(`{"subject":"helper","scopes":["config:read"],"expires_at":%q}`, exp.Format(time.RFC3339)), 201)
	var token config.Token
	if json.Unmarshal([]byte(issued), &token) != nil || token.Secret == "" {
		t.Fatal("token not issued")
	}
	view := request(r.Admin, "GET", api+"?section=ai_gateway", token.Secret, "", 200)
	if strings.Contains(view, "mcp_portal") || !strings.Contains(view, "quarterly-forecast-route") {
		t.Fatal("wrong config section")
	}
	request(r.Admin, "DELETE", list+"/"+token.ID, "private-ops", "", 204)
	request(r.Admin, "GET", api, token.Secret, "", 401)
	inventory := request(r.Admin, "GET", list, "private-ops", "", 200)
	if strings.Contains(inventory, token.Secret) || strings.Contains(inventory, "secret") || strings.Contains(inventory, "private-") {
		t.Fatal("unsafe token inventory")
	}
	var items []auth.TokenInfo
	if err := json.Unmarshal([]byte(inventory), &items); err != nil {
		t.Fatal(err)
	}
	var managed, revoked bool
	for _, item := range items {
		if item.ID == "ops" {
			managed = item.Managed
		}
		if item.ID == token.ID {
			revoked = !item.Managed && item.ExpiresAt != nil && item.ExpiresAt.Equal(exp) && item.RevokedAt != nil
		}
	}
	if !managed || !revoked {
		t.Fatal("credential lifecycle not reflected")
	}
}
