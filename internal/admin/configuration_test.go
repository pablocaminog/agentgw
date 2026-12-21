package admin

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAdminConfigCatalog(t *testing.T) {
	s := fixture(t)
	s.SetSettings(map[string]any{"version": "1", "mcp_portal": map[string]string{"sync_interval": "5m"}})
	const path = "/admin/v1/config?section=catalog"
	if out := requestBody(t, s, "GET", path, "", 200); strings.TrimSpace(out) != "[]" {
		t.Fatal("unsynced catalog should be empty")
	}
	if err := s.catalog.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	check := func(out, state string) {
		t.Helper()
		var items []catalogItem
		if strings.Contains(out, "untrusted-data") || strings.Contains(out, `"schema":`) || strings.Contains(out, "approved_by") {
			t.Fatal("configuration reader received a catalog payload")
		}
		if json.Unmarshal([]byte(out), &items) != nil || len(items) != 1 || items[0].Name != "deploy" || items[0].Status != state || items[0].SchemaHash == "" {
			t.Fatalf("expected current catalog status %s", state)
		}
	}
	check(requestBody(t, s, "GET", path, "", 200), "disabled")
	requestBody(t, s, "POST", "/admin/v1/catalog/status", `{"portal":"default","server":"ci","kind":"tools","name":"deploy","status":"approved"}`, 200)
	check(requestBody(t, s, "GET", path, "", 200), "approved")
	rpc := func(name, args string) string {
		t.Helper()
		out := requestBody(t, s, "POST", "/admin/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, 200)
		var result struct {
			Result struct{ Content []struct{ Text string } }
		}
		if json.Unmarshal([]byte(out), &result) != nil || len(result.Result.Content) != 1 {
			t.Fatal(out)
		}
		return result.Result.Content[0].Text
	}
	check(rpc("config_inspect", `{"section":"catalog"}`), "approved")
	if !strings.Contains(rpc("config_inspect", `{"section":"mcp_portal"}`), `"sync_interval":"5m"`) {
		t.Fatal("section missing")
	}
	requestBody(t, s, "POST", "/admin/v1/tokens", `{"subject":"operator","scopes":["config:read"]}`, 201)
	if out := rpc("token_list", `{}`); !strings.Contains(out, "operator") || strings.Contains(out, "secret") {
		t.Fatal("missing token metadata or leaked secret")
	}
}
