package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

func routes(s *Service) *http.ServeMux { mux := http.NewServeMux(); s.Register(mux); return mux }
func send(t *testing.T, h http.Handler, r *http.Request, want int) *http.Response {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d: %s", r.Method, r.URL.Path, w.Code, want, w.Body.String())
	}
	return w.Result()
}
func request(path string, form url.Values, cookies ...*http.Cookie) *http.Request {
	var r *http.Request
	if form == nil {
		r = httptest.NewRequest("GET", path, nil)
	} else {
		r = httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}
func decode(t *testing.T, response *http.Response) object {
	t.Helper()
	defer response.Body.Close()
	var out object
	must(t, json.NewDecoder(response.Body).Decode(&out))
	return out
}
func post(t *testing.T, h http.Handler, path string, form url.Values, want int) object {
	t.Helper()
	return decode(t, send(t, h, request(path, form), want))
}
func register(t *testing.T, h http.Handler, body string, want int) object {
	t.Helper()
	r := httptest.NewRequest("POST", "/oauth/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return decode(t, send(t, h, r, want))
}

var hidden = regexp.MustCompile(`name="request" value="([a-zA-Z0-9_-]+)"`)

func decision(t *testing.T, page *http.Response, action string) *http.Request {
	t.Helper()
	b, err := io.ReadAll(page.Body)
	must(t, err)
	page.Body.Close()
	if !strings.HasPrefix(page.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(b), "Requested access") {
		t.Fatalf("missing consent: %s", b)
	}
	match := hidden.FindSubmatch(b)
	if match == nil {
		t.Fatalf("no login transaction: %s", b)
	}
	return request("/oauth/authorize", url.Values{"request": {string(match[1])}, "username": {"alice"}, "password": {"correct"}, "decision": {action}}, page.Cookies()...)
}
func authorizeURL(id, verifier string) string {
	return "/oauth/authorize?" + url.Values{"response_type": {"code"}, "client_id": {id}, "redirect_uri": {"http://127.0.0.1:8000/callback"}, "scope": {"mcp"}, "state": {"original"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}}.Encode()
}
func exchangeForm(id, verifier string, response *http.Response, t *testing.T) url.Values {
	t.Helper()
	location, err := response.Location()
	must(t, err)
	if location.Host != "127.0.0.1:8000" || location.Query().Get("state") != "original" || location.Query().Get("code") == "" {
		t.Fatalf("invalid client redirect %s", location)
	}
	return url.Values{"grant_type": {codeGrant}, "code": {location.Query().Get("code")}, "code_verifier": {verifier}, "client_id": {id}, "redirect_uri": {"http://127.0.0.1:8000/callback"}}
}
func TestOAuthServer(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct"), bcrypt.MinCost)
	must(t, err)
	s := testService(t, config.Config{Auth: config.AuthConfig{Users: []config.User{{Subject: "alice", Groups: []string{"eng"}, Scopes: []string{"mcp", "admin"}, PasswordHash: string(hash)}}, Clients: []config.Client{{ID: "robot", Secret: "secret", GrantTypes: []string{machineGrant}, Subject: "service", Scopes: []string{"ai"}}}}})
	h := routes(s)
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		metadata := decode(t, send(t, h, request(path, nil), 200))
		if metadata["issuer"] != s.origin || metadata["token_endpoint"] != s.origin+"/oauth/token" {
			t.Fatal(metadata)
		}
	}
	res := decode(t, send(t, h, request("/.well-known/oauth-protected-resource", nil), 200))
	if res["resource"] != s.origin {
		t.Fatal(res)
	}
	for _, body := range []string{`{"redirect_uris":["https://client.test/"],"scope":"admin"}`, `{"grant_types":["client_credentials"]}`, `{"redirect_uris":["http://bad.test/"]}`, `{"redirect_uris":["https://bad.test/#fragment"]}`} {
		register(t, h, body, 400)
	}
	registration := register(t, h, `{"redirect_uris":["http://127.0.0.1:8000/callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"],"token_endpoint_auth_method":"none"}`, 201)
	id := registration["client_id"].(string)
	post(t, h, "/oauth/token", url.Values{"grant_type": {machineGrant}, "client_id": {id}}, 400)
	t.Run("PKCE", func(t *testing.T) {
		verifier := oauth2.GenerateVerifier()
		path := authorizeURL(id, verifier)
		for _, bad := range []string{strings.Replace(path, "S256", "plain", 1), strings.Replace(path, "scope=mcp", "scope=admin", 1), strings.Replace(path, "8000", "9000", 1)} {
			send(t, h, request(bad, nil), 400)
		}
		login := func() *http.Request { return decision(t, send(t, h, request(path, nil), 200), "allow") }
		csrf := login()
		csrf.Header.Del("Cookie")
		send(t, h, csrf, 400)
		rejected := exchangeForm(id, oauth2.GenerateVerifier(), send(t, h, login(), 303), t)
		post(t, h, "/oauth/token", rejected, 400)
		form := exchangeForm(id, verifier, send(t, h, login(), 303), t)
		grant := post(t, h, "/oauth/token", form, 200)
		post(t, h, "/oauth/token", form, 400)
		access := grant["access_token"].(string)
		refresh := grant["refresh_token"].(string)
		who := checkIdentity(t, s, "mcp", bearer(access), 204)
		if who.Subject != "alice" || who.AuthMethod != "oauth2" || who.Groups[0] != "eng" {
			t.Fatal(who)
		}
		checkIdentity(t, s, "admin", bearer(access), 403)
		rotate := url.Values{"client_id": {id}, "grant_type": {refreshGrant}, "refresh_token": {refresh}, "scope": {"admin"}}
		post(t, h, "/oauth/token", rotate, 400)
		rotate.Del("scope")
		fresh := post(t, h, "/oauth/token", rotate, 200)
		if fresh["refresh_token"] == refresh {
			t.Fatal("refresh token not rotated")
		}
		checkIdentity(t, s, "mcp", bearer(access), 401)
		access = fresh["access_token"].(string)
		checkIdentity(t, s, "mcp", bearer(access), 204)
		post(t, h, "/oauth/token", rotate, 400)
		checkIdentity(t, s, "mcp", bearer(access), 401)
	})
	t.Run("Device", func(t *testing.T) {
		device := post(t, h, "/oauth/device/code", url.Values{"client_id": {id}, "scope": {"mcp"}}, 200)
		poll := url.Values{"grant_type": {deviceGrant}, "device_code": {device["device_code"].(string)}, "client_id": {id}}
		if v := post(t, h, "/oauth/token", poll, 400); v["error"] != "authorization_pending" {
			t.Fatal(v)
		}
		if v := post(t, h, "/oauth/token", poll, 400); v["error"] != "slow_down" {
			t.Fatal(v)
		}
		entry := send(t, h, request(device["verification_uri"].(string), nil), 200)
		b, err := io.ReadAll(entry.Body)
		must(t, err)
		if !strings.Contains(string(b), `name="user_code"`) {
			t.Fatal("missing device UI")
		}
		page := send(t, h, request(device["verification_uri_complete"].(string), nil), 200)
		send(t, h, decision(t, page, "allow"), 200)
		grant := post(t, h, "/oauth/token", poll, 200)
		checkIdentity(t, s, "mcp", bearer(grant["access_token"].(string)), 204)
		post(t, h, "/oauth/token", poll, 400)
	})
	t.Run("Machine", func(t *testing.T) {
		form := url.Values{"grant_type": {machineGrant}, "client_id": {"robot"}, "client_secret": {"wrong"}}
		post(t, h, "/oauth/token", form, 401)
		form.Set("client_secret", "secret")
		form.Set("scope", "admin")
		post(t, h, "/oauth/token", form, 400)
		r := request("/oauth/token", url.Values{"grant_type": {machineGrant}})
		r.SetBasicAuth("robot", "secret")
		grant := decode(t, send(t, h, r, 200))
		access := grant["access_token"].(string)
		if grant["refresh_token"] != nil {
			t.Fatal("client credentials returned refresh token")
		}
		if who := checkIdentity(t, s, "ai", bearer(access), 204); who.Subject != "service" {
			t.Fatal(who)
		}
		form = url.Values{"token": {access}, "client_id": {"robot"}, "client_secret": {"secret"}}
		if v := post(t, h, "/oauth/introspect", form, 200); v["active"] != true || v["sub"] != "service" {
			t.Fatal(v)
		}
		send(t, h, request("/oauth/revoke", form), 200)
		checkIdentity(t, s, "ai", bearer(access), 401)
		if v := post(t, h, "/oauth/introspect", form, 200); v["active"] != false {
			t.Fatal(v)
		}
	})
}
