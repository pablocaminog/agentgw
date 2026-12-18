package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestOAuthBrokerAI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.FormValue("grant_type") {
		case codeGrant:
			if r.FormValue("code_verifier") == "" {
				t.Error("missing verifier")
			}
			respond(w, 200, object{"access_token": "first", "refresh_token": "renew", "expires_in": 1, "token_type": "Bearer"})
		case refreshGrant:
			if r.FormValue("refresh_token") != "renew" {
				t.Error("wrong refresh token")
			}
			respond(w, 200, object{"access_token": "fresh-ai", "expires_in": 3600, "token_type": "Bearer"})
		default:
			failure(w, "invalid_request")
		}
	}))
	defer srv.Close()
	o := config.UpstreamOAuth{AuthURL: srv.URL + "/start", TokenURL: srv.URL + "/token", CallbackURL: "https://gateway.test/oauth/ai/docs/callback", ClientID: "agent"}
	cfg := config.Config{Auth: config.AuthConfig{Tokens: []config.Token{{ID: "ai", Scopes: []string{"ai"}, Subject: "user", Secret: "ai-only"}, {ID: "mcp", Scopes: []string{"mcp"}, Subject: "user", Secret: "mcp-only"}}}, AIGateway: config.AIGatewayConfig{Providers: map[string]config.Provider{"docs": {Auth: config.ProviderAuth{Mode: "per_user_oauth", OAuth: o}}}}, MCPPortal: config.MCPPortalConfig{Servers: map[string]config.MCPServer{"docs": {AuthMode: "per_user_oauth", OAuth: o}}}}
	s := testService(t, cfg)
	h := routes(s)
	ctx := t.Context()
	authorize := func(token string, want int) *http.Response {
		r := request("/oauth/ai/docs/authorize", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return send(t, h, r, want)
	}
	authorize("mcp-only", 403)
	for _, plane := range []string{"mcp", "ai"} {
		login := authorize("ai-only", 302)
		u, err := login.Location()
		must(t, err)
		path := "/oauth/" + plane + "/docs/callback?code=ok&state=" + u.Query().Get("state")
		if plane == "mcp" {
			send(t, h, request(path, nil, login.Cookies()...), 400)
		} else {
			send(t, h, request(path, nil, login.Cookies()...), 200)
		}
	}
	if token, err := s.AIUpstreamToken(ctx, "user", "docs"); err != nil || token != "fresh-ai" {
		t.Fatal("refresh failed", err)
	}
	if _, err := s.AIUpstreamToken(ctx, "other", "docs"); err == nil {
		t.Fatal("cross-user credential reuse")
	}
	if _, err := s.UpstreamToken(ctx, "user", "docs"); err == nil {
		t.Fatal("cross-plane credential reuse")
	}
}
