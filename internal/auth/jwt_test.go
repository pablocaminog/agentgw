package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/pablocaminog/agentgw/internal/config"
	"golang.org/x/oauth2"
)

func TestOIDCVerifier(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "current"))
	must(t, err)
	sign := func(claims object) string {
		payload, err := json.Marshal(claims)
		must(t, err)
		jws, err := signer.Sign(payload)
		must(t, err)
		value, err := jws.CompactSerialize()
		must(t, err)
		return value
	}
	var idToken atomic.Value
	var challenge atomic.Value
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			respond(w, 200, object{"issuer": base, "authorization_endpoint": base + "/login", "token_endpoint": base + "/exchange", "jwks_uri": base + "/jwks"})
		case "/jwks":
			respond(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "current", Use: "sig", Algorithm: "ES256"}}})
		case "/exchange":
			if oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != challenge.Load() || r.FormValue("code") != "idp-code" {
				failure(w, "invalid_grant")
				return
			}
			respond(w, 200, object{"access_token": "external", "id_token": idToken.Load(), "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	c := config.Config{Auth: config.AuthConfig{OIDC: config.OIDC{Issuer: provider.URL, Audience: "gateway", ClientID: "federation-client", JWKSURL: provider.URL + "/jwks", Scopes: []string{"mcp"}}}}
	s := testService(t, c)
	must(t, s.Doctor(t.Context()))
	claims := object{"sub": "worker", "iss": provider.URL, "aud": "gateway", "scope": "ai mcp admin", "groups": []string{"engineering"}, "exp": time.Now().Add(time.Hour).Unix()}
	raw := sign(claims)
	id := checkIdentity(t, s, "ai", bearer(raw), 204)
	if id.Subject != "worker" || id.AuthMethod != "oidc_jwt" || id.Groups[0] != "engineering" {
		t.Fatal(id)
	}
	checkIdentity(t, s, "admin", bearer(raw), 403)
	assertion := request("/mcp", nil)
	assertion.Header.Set("Cf-Access-Jwt-Assertion", raw)
	checkIdentity(t, s, "mcp", assertion, 204)
	for name, value := range (object{"iss": "https://other.test", "aud": "another", "sub": "", "exp": time.Now().Add(-time.Hour).Unix()}) {
		old := claims[name]
		claims[name] = value
		checkIdentity(t, s, "ai", bearer(sign(claims)), 401)
		claims[name] = old
	}
	checkIdentity(t, s, "ai", bearer(raw+"corrupted"), 401)
	h := routes(s)
	reg := register(t, h, `{"redirect_uris":["http://127.0.0.1:8000/callback"],"token_endpoint_auth_method":"none"}`, 201)
	client := reg["client_id"].(string)
	verifier := oauth2.GenerateVerifier()
	for _, valid := range []bool{false, true} {
		page := send(t, h, request(authorizeURL(client, verifier), nil), 200)
		redirect := send(t, h, decision(t, page, "oidc"), 303)
		u, err := redirect.Location()
		must(t, err)
		q := u.Query()
		if u.Path != "/login" || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("code_challenge_method") != "S256" {
			t.Fatalf("incomplete federation redirect %s", u)
		}
		claims["aud"] = "federation-client"
		claims["nonce"] = q.Get("nonce")
		if !valid {
			claims["nonce"] = "wrong"
		}
		challenge.Store(q.Get("code_challenge"))
		idToken.Store(sign(claims))
		callback := request("/oauth/oidc/callback?code=idp-code&state="+q.Get("state"), nil, redirect.Cookies()...)
		if !valid {
			send(t, h, callback, 400)
			continue
		}
		consent := send(t, h, callback, 200)
		form := exchangeForm(client, verifier, send(t, h, decision(t, consent, "allow"), 303), t)
		grant := post(t, h, "/oauth/token", form, 200)
		if who := checkIdentity(t, s, "mcp", bearer(grant["access_token"].(string)), 204); who.Subject != "worker" {
			t.Fatal(who)
		}
	}
}
