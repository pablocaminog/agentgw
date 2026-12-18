package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/pablocaminog/agentgw/internal/config"
	"golang.org/x/oauth2"
)

func localIDP(t *testing.T, name, preset string) (config.OIDC, func(object) string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "same-key-id"))
	must(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			origin := "http://" + r.Host
			respond(w, 200, object{"issuer": origin, "authorization_endpoint": origin + "/sign-in", "token_endpoint": origin + "/token", "jwks_uri": origin + "/keys"})
		case "/keys":
			respond(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "same-key-id", Use: "sig", Algorithm: "ES256"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := config.OIDC{Name: name, Preset: preset, Issuer: srv.URL, Audience: "gateway", JWKSURL: srv.URL + "/keys", ClientID: name + "-client", Scopes: []string{"mcp"}}
	return cfg, func(extra object) string {
		t.Helper()
		claims := object{"iss": srv.URL, "aud": "gateway", "sub": "shared", "scope": "ai mcp admin", "exp": time.Now().Add(5 * time.Minute).Unix()}
		for k, v := range extra {
			claims[k] = v
		}
		b, err := json.Marshal(claims)
		must(t, err)
		signed, err := signer.Sign(b)
		must(t, err)
		raw, err := signed.CompactSerialize()
		must(t, err)
		return raw
	}
}
func TestMultiIDP(t *testing.T) {
	a, signA := localIDP(t, "Corporate", "okta")
	b, signB := localIDP(t, "Workspace", "google_workspace")
	s := testService(t, config.Config{Auth: config.AuthConfig{IDPs: []config.OIDC{a, b}}})
	must(t, s.Doctor(t.Context()))
	left := checkIdentity(t, s, "ai", bearer(signA(nil)), 204)
	right := checkIdentity(t, s, "ai", bearer(signB(nil)), 204)
	if left.Subject == right.Subject {
		t.Fatal("distinct issuers shared a subject")
	}
	checkIdentity(t, s, "admin", bearer(signA(nil)), 403)
	for _, claims := range []object{{"iss": b.Issuer}, {"iss": "https://not-configured.invalid"}, {"aud": "wrong"}, {"exp": 1}} {
		checkIdentity(t, s, "ai", bearer(signA(claims)), 401)
	}
	if _, err := (config.AuthConfig{IDPs: []config.OIDC{a, a}}).IdentityProviders(); err == nil {
		t.Error("duplicate issuers accepted")
	}
	if _, err := (config.AuthConfig{OIDC: a, IDPs: []config.OIDC{b}}).IdentityProviders(); err == nil {
		t.Error("ambiguous legacy issuer accepted")
	}
}
func TestIDPClaims(t *testing.T) {
	a, sign := localIDP(t, "Workspace", "google_workspace")
	b, _ := localIDP(t, "Corporate", "okta")
	a.HostedDomain = "company.test"
	a.GroupsClaim = "roles"
	a.EmailClaim = "mail"
	s := testService(t, config.Config{Auth: config.AuthConfig{IDPs: []config.OIDC{a, b}}})
	id := checkIdentity(t, s, "ai", bearer(sign(object{"hd": "company.test", "roles": []string{"dev"}, "mail": "dev@company.test", "groups": []string{"root"}})), 204)
	if !slices.Equal(id.Groups, []string{"dev"}) || id.Email != "dev@company.test" {
		t.Fatalf("bad claims: %+v", id)
	}
	for _, claims := range []object{{"hd": "other.test"}, {"email": "dev@company.test"}, {"hd": "company.test", "roles": "root"}} {
		checkIdentity(t, s, "ai", bearer(sign(claims)), 401)
	}
	h := routes(s)
	reg := register(t, h, `{"redirect_uris":["http://127.0.0.1:8000/callback"]}`, 201)
	path := authorizeURL(reg["client_id"].(string), oauth2.GenerateVerifier())
	page := send(t, h, request(path, nil), 200)
	html, err := io.ReadAll(page.Body)
	must(t, err)
	page.Body.Close()
	for _, cfg := range []config.OIDC{a, b} {
		if !strings.Contains(string(html), "Sign in with "+cfg.Name) {
			t.Fatal("missing login option")
		}
		p := send(t, h, request(path, nil), 200)
		redirect := send(t, h, decision(t, p, "oidc:"+cfg.Name), 303)
		if !strings.HasPrefix(redirect.Header.Get("Location"), cfg.Issuer+"/sign-in?") {
			t.Fatal("redirected to wrong IdP")
		}
	}
}
func TestJWTBearer(t *testing.T) {
	p, sign := localIDP(t, "CI", "okta")
	p.Workloads = []config.Workload{{ClientID: "runner", ExternalSubject: "runner", Subject: "deployer", Groups: []string{"ci"}, Scopes: []string{"ai"}}}
	s := testService(t, config.Config{Auth: config.AuthConfig{IDPs: []config.OIDC{p}}})
	h := routes(s)
	aud := s.origin + "/oauth/token"
	issue := func(id string) string {
		return sign(object{"aud": aud, "sub": "runner", "jti": id, "groups": []string{"untrusted"}})
	}
	form := url.Values{"client_id": {"runner"}, "grant_type": {jwtGrant}, "assertion": {issue("single-use")}}
	res := post(t, h, "/oauth/token", form, 200)
	check := func(o object) {
		t.Helper()
		raw := o["access_token"].(string)
		id := checkIdentity(t, s, "ai", bearer(raw), 204)
		if id.Subject != "deployer" || !slices.Equal(id.Groups, []string{"ci"}) || o["refresh_token"] != nil {
			t.Fatal("assertion escalated privileges")
		}
		checkIdentity(t, s, "mcp", bearer(raw), 403)
	}
	check(res)
	post(t, h, "/oauth/token", form, 400)
	for _, invalid := range []object{{"aud": aud, "sub": "runner"}, {"aud": aud, "sub": "other", "jti": "bad"}, {"sub": "runner", "jti": "wrong-audience"}} {
		form.Set("assertion", sign(invalid))
		post(t, h, "/oauth/token", form, 400)
	}
	form.Set("assertion", issue("scope"))
	form.Set("scope", "admin")
	post(t, h, "/oauth/token", form, 400)
	client := url.Values{"client_id": {"runner"}, "grant_type": {machineGrant}, "client_assertion_type": {jwtClient}, "client_assertion": {issue("client")}}
	check(post(t, h, "/oauth/token", client, 200))
	post(t, h, "/oauth/token", client, 401)
	client.Del("client_assertion")
	client.Del("client_assertion_type")
	post(t, h, "/oauth/token", client, 401)
}
