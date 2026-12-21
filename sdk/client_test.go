package sdk_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pablocaminog/agentgw/sdk"
)

func TestManagementTransport(t *testing.T) {
	for _, origin := range []string{"http://example.org", "http://127.0.0.1.example.org", "https://user:pass@host", "https://host/admin", "https://host/?secret=1", "//host"} {
		if _, err := sdk.New(origin, "credential", nil); err == nil {
			t.Errorf("accepted %s", origin)
		}
	}
	var received atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Store(true) }))
	defer other.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer private-value" {
			t.Error("missing credential")
		}
		switch r.URL.Path {
		case "/admin/v1/config":
			http.Redirect(w, r, other.URL, 307)
		case "/admin/v1/catalog":
			http.Error(w, "private-value", 403)
		case "/admin/v1/audit":
			if r.URL.Query().Get("identity") != "ops&limit=99" || r.URL.Query().Get("limit") != "" {
				t.Error("query not escaped")
			}
			w.Write([]byte(`[]`))
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	c, err := sdk.New(server.URL+"/", "private-value", server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	var apiErr *sdk.HTTPError
	if _, err = c.Config(t.Context(), ""); !errors.As(err, &apiErr) || apiErr.Status != 307 || received.Load() {
		t.Fatal("redirect not refused")
	}
	if _, err = c.Catalog(t.Context()); !errors.As(err, &apiErr) || apiErr.Status != 403 || strings.Contains(err.Error(), "private-value") {
		t.Fatal("unsafe error handling")
	}
	if _, err = c.Audit(t.Context(), url.Values{"identity": {"ops&limit=99"}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", ".", "..", "../config"} {
		if _, err = c.Revoke(t.Context(), id); err == nil {
			t.Error("unsafe id")
		}
	}
	if _, err = c.SetStatus(t.Context(), json.RawMessage(`not-json`)); err == nil {
		t.Error("invalid JSON sent")
	}
}
