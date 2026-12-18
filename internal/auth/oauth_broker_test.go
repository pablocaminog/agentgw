package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
	"golang.org/x/oauth2"
)

func TestOAuthBroker(t *testing.T) {
	var refreshes atomic.Int32
	var challenge atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "user-client" {
			failure(w, "invalid_client")
			return
		}
		switch r.FormValue("grant_type") {
		case codeGrant:
			if r.FormValue("code") != "consented" || oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != challenge.Load() {
				failure(w, "invalid_grant")
				return
			}
			respond(w, 200, object{"access_token": "initial", "refresh_token": "refresh-me", "expires_in": 5, "token_type": "Bearer"})
		case refreshGrant:
			if r.FormValue("refresh_token") != "refresh-me" {
				failure(w, "invalid_grant")
				return
			}
			refreshes.Add(1)
			respond(w, 200, object{"access_token": "fresh", "refresh_token": "rotated", "expires_in": 3600, "token_type": "Bearer"})
		default:
			failure(w, "invalid_request")
		}
	}))
	defer upstream.Close()
	c := config.Config{Auth: config.AuthConfig{Tokens: []config.Token{{ID: "alice-key", Subject: "alice", Scopes: []string{"mcp"}, Secret: "user-key"}}}, MCPPortal: config.MCPPortalConfig{Servers: map[string]config.MCPServer{"git": {AuthMode: "per_user_oauth", OAuth: config.UpstreamOAuth{AuthURL: upstream.URL + "/authorize", TokenURL: upstream.URL + "/token", ClientID: "user-client", CallbackURL: "https://gateway.test/oauth/mcp/git/callback"}}}}}
	s := testService(t, c)
	h := routes(s)
	ctx := t.Context()
	const path = "/oauth/mcp/git/authorize"
	send(t, h, request(path, nil), 401)
	r := request(path, nil)
	r.Header.Set("Authorization", "Bearer user-key")
	response := send(t, h, r, 302)
	target, err := response.Location()
	must(t, err)
	q := target.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("code_challenge") == "" {
		t.Fatal("missing PKCE challenge or state")
	}
	challenge.Store(q.Get("code_challenge"))
	callback := "/oauth/mcp/git/callback?code=consented&state=" + q.Get("state")
	send(t, h, request(callback, nil), 400)
	send(t, h, request(callback, nil, response.Cookies()...), 200)
	send(t, h, request(callback, nil, response.Cookies()...), 400)
	if _, err = s.UpstreamToken(ctx, "bob", "git"); err == nil {
		t.Fatal("cross-user grant accepted")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			access, err := s.UpstreamToken(ctx, "alice", "git")
			if err != nil || access != "fresh" {
				t.Errorf("upstream token: %q, %v", access, err)
			}
		})
	}
	wg.Wait()
	if refreshes.Load() != 1 {
		t.Fatalf("concurrent refreshes: %d", refreshes.Load())
	}
	data, err := s.vault.Get(ctx, "oauth:alice", "git")
	must(t, err)
	var stored oauth2.Token
	must(t, json.Unmarshal(data, &stored))
	if stored.RefreshToken != "rotated" {
		t.Fatal("rotated refresh token not persisted")
	}
}
