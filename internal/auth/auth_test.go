package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func testService(t *testing.T, c config.Config) *Service {
	t.Helper()
	db, err := sqlite.Open(":memory:")
	must(t, err)
	t.Cleanup(func() { db.Close() })
	vault, err := NewVault(db, bytes.Repeat([]byte{42}, 32))
	must(t, err)
	if c.Server.Origin == "" {
		c.Server.Origin = "https://gateway.test"
	}
	s, err := New(db, c, vault)
	must(t, err)
	must(t, s.Reconcile(t.Context(), c.Auth.Tokens))
	return s
}

func TestVault(t *testing.T) {
	s := testService(t, config.Config{})
	v := s.vault
	ctx := t.Context()
	if _, err := NewVault(s.db, []byte("too short")); err == nil {
		t.Fatal("accepted non-AES-256 key")
	}
	value := []byte("secret-BYOK-value-never-stored-in-cleartext")
	read := func() ([]byte, []byte) {
		var key, data []byte
		must(t, s.db.QueryRow(`SELECT wrapped_key,ciphertext FROM vault_secrets WHERE subject='alice'`).Scan(&key, &data))
		return key, data
	}
	must(t, v.Put(ctx, "alice", "service", value))
	key, data := read()
	if bytes.Contains(data, value) || bytes.Contains(key, value) {
		t.Fatal("secret exposed in storage")
	}
	must(t, v.Put(ctx, "alice", "service", value))
	key2, data2 := read()
	if bytes.Equal(data, data2) || bytes.Equal(key, key2) {
		t.Fatal("vault reused key or ciphertext")
	}
	got, err := v.Get(ctx, "alice", "service")
	must(t, err)
	if !bytes.Equal(got, value) {
		t.Fatal("vault value changed")
	}
	other, err := NewVault(s.db, make([]byte, 32))
	must(t, err)
	if _, err = other.Get(ctx, "alice", "service"); err == nil {
		t.Fatal("wrong master key accepted")
	}
	_, err = s.db.Exec(`UPDATE vault_secrets SET subject='bob'`)
	must(t, err)
	if _, err = v.Get(ctx, "bob", "service"); err == nil {
		t.Fatal("substituted row accepted")
	}
	if _, err = v.Get(ctx, "alice", "service"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unexpected result for missing row", err)
	}
}

func checkIdentity(t *testing.T, s *Service, scope string, r *http.Request, status int) VerifiedIdentity {
	t.Helper()
	w := httptest.NewRecorder()
	var id VerifiedIdentity
	s.Middleware(scope, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id = Identity(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s got HTTP %d, want %d: %s", r.URL.Path, w.Code, status, w.Body.String())
	}
	if status == 401 && w.Header().Get("WWW-Authenticate") != `Bearer resource_metadata="`+s.origin+`/.well-known/oauth-protected-resource"` {
		t.Fatal("missing discovery challenge")
	}
	return id
}
func bearer(token string) *http.Request {
	r := httptest.NewRequest("GET", "/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}
func TestExtractor(t *testing.T) {
	c := config.Config{Auth: config.AuthConfig{Tokens: []config.Token{
		{ID: "user", Subject: "alice", Scopes: []string{"ai", "mcp"}, Groups: []string{"writers"}, Secret: "sk-user"},
		{ID: "robot", Subject: "app", ClientID: "svc", Secret: "pair", Scopes: []string{"ai"}},
		{ID: "admin", Subject: "ops", Scopes: []string{"admin"}, Secret: "gw_admin"},
	}}}
	s := testService(t, c)
	for _, name := range []string{"Authorization", "cf-aig-authorization", "x-api-key", "x-goog-api-key"} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/v1/models", nil)
			value := "sk-user"
			if strings.Contains(strings.ToLower(name), "authorization") {
				value = "Bearer " + value
			}
			if name == "cf-aig-authorization" {
				r.Header.Set("Authorization", "Bearer unrelated-upstream")
			}
			r.Header.Set(name, value)
			id := checkIdentity(t, s, "ai", r, 204)
			if id.Subject != "alice" || id.AuthMethod != "api_key" || id.TokenID != "user" || !slices.Equal(id.Groups, []string{"writers"}) {
				t.Fatalf("unexpected identity %+v", id)
			}
			r.Header.Add(name, value)
			checkIdentity(t, s, "ai", r, 401)
		})
	}
	for _, prefix := range []string{"X-Service-Client-", "CF-Access-Client-"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(prefix+"Secret", "pair")
		checkIdentity(t, s, "ai", r, 401)
		r.Header.Set(prefix+"Id", "another")
		checkIdentity(t, s, "ai", r, 401)
		r.Header.Set(prefix+"Id", "svc")
		id := checkIdentity(t, s, "ai", r, 204)
		if id.Subject != "app" || id.AuthMethod != "service_token" {
			t.Fatal(id)
		}
		checkIdentity(t, s, "mcp", r, 403)
	}
	checkIdentity(t, s, "ai", bearer("pair"), 401)
	checkIdentity(t, s, "ai", bearer("gw_admin"), 403)
	checkIdentity(t, s, "admin", bearer("sk-user"), 403)
	checkIdentity(t, s, "admin", bearer("gw_admin"), 204)
	r := httptest.NewRequest("GET", "/?key=sk-user", nil)
	checkIdentity(t, s, "ai", r, 401)
	c.Auth.AllowQueryKey = true
	s = testService(t, c)
	checkIdentity(t, s, "ai", r, 204)
	id := VerifiedIdentity{Scopes: []string{"ai"}, Groups: []string{"eng"}}
	ctx := WithIdentity(context.Background(), id)
	id.Scopes[0] = "admin"
	Identity(ctx).Groups[0] = "other"
	if got := Identity(ctx); got.Scopes[0] != "ai" || got.Groups[0] != "eng" {
		t.Fatal("mutable context identity")
	}
}

func TestExtractorNetwork(t *testing.T) {
	c := config.Config{Auth: config.AuthConfig{TrustedProxies: []string{"10.0.0.0/8"}, IPKeys: []config.Binding{{Match: "192.0.2.0/24", Subject: "sandbox", Scopes: []string{"mcp"}}}}}
	s := testService(t, c)
	r := httptest.NewRequest("GET", "/mcp", nil)
	r.RemoteAddr = "203.0.113.2:443"
	r.Header.Set("X-Forwarded-For", "192.0.2.4")
	checkIdentity(t, s, "mcp", r, 401)
	r.RemoteAddr = "10.0.0.2:443"
	r.Header.Set("X-Forwarded-For", "192.0.2.4, 203.0.113.2, 10.0.0.3")
	checkIdentity(t, s, "mcp", r, 401)
	r.Header.Set("X-Forwarded-For", "203.0.113.2, 192.0.2.4, 10.0.0.3")
	id := checkIdentity(t, s, "mcp", r, 204)
	if id.ClientIP != "192.0.2.4" || id.AuthMethod != "ip_key" {
		t.Fatal(id)
	}
	r.Header.Del("X-Forwarded-For")
	r.Header.Set("X-Real-IP", "192.0.2.5")
	checkIdentity(t, s, "mcp", r, 204)
	r.Header.Set("x-api-key", "wrong")
	checkIdentity(t, s, "mcp", r, 401)
	uri, err := url.Parse("spiffe://cluster/test")
	must(t, err)
	cert := &x509.Certificate{Raw: []byte("certificate"), URIs: []*url.URL{uri}, Subject: pkix.Name{CommonName: "workload"}}
	fp := sha256.Sum256(cert.Raw)
	for _, match := range []string{uri.String(), "workload", "sha256:" + hex.EncodeToString(fp[:])} {
		s = testService(t, config.Config{Auth: config.AuthConfig{MTLS: []config.Binding{{Match: match, Subject: "service", Scopes: []string{"mcp"}}}}})
		r = httptest.NewRequest("GET", "/mcp", nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		checkIdentity(t, s, "mcp", r, 401)
		r.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
		id = checkIdentity(t, s, "mcp", r, 204)
		if id.AuthMethod != "mtls" || id.Subject != "service" {
			t.Fatal(id)
		}
	}
}

func TestTokenLifecycle(t *testing.T) {
	s := testService(t, config.Config{})
	ctx := t.Context()
	token, err := s.Issue(ctx, config.Token{Subject: "alice", Scopes: []string{"mcp"}, AllowedCIDRs: []string{"192.0.2.0/24"}})
	must(t, err)
	if token.ID == "" || token.Secret == "" {
		t.Fatal("missing generated credential")
	}
	var hash []byte
	must(t, s.db.QueryRow("SELECT secret_hash FROM tokens WHERE id=?", token.ID).Scan(&hash))
	if bytes.Equal(hash, []byte(token.Secret)) || len(hash) != 32 {
		t.Fatal("token not hashed")
	}
	r := bearer(token.Secret)
	r.RemoteAddr = "192.0.2.5:80"
	checkIdentity(t, s, "mcp", r, 204)
	if _, err = s.Issue(ctx, config.Token{ID: token.ID, Subject: "bob", Scopes: []string{"mcp"}}); err == nil {
		t.Fatal("issued secret over duplicate ID")
	}
	r.RemoteAddr = "127.0.0.1:80"
	checkIdentity(t, s, "mcp", r, 403)
	must(t, s.Revoke(ctx, token.ID))
	r.RemoteAddr = "192.0.2.5:80"
	checkIdentity(t, s, "mcp", r, 401)
	expired, err := s.Issue(ctx, config.Token{Subject: "bob", Scopes: []string{"ai"}, ExpiresAt: time.Now().Add(-time.Minute)})
	must(t, err)
	checkIdentity(t, s, "ai", bearer(expired.Secret), 401)
	initial := []config.Token{{ID: "first", Subject: "alice", Secret: "configured", Scopes: []string{"mcp"}}, {ID: "second", Subject: "bob", Secret: "retired", Scopes: []string{"mcp"}}}
	must(t, s.Reconcile(ctx, initial))
	checkIdentity(t, s, "mcp", bearer("configured"), 204)
	must(t, s.Revoke(ctx, "first"))
	must(t, s.Reconcile(ctx, initial[:1]))
	checkIdentity(t, s, "mcp", bearer("configured"), 401)
	checkIdentity(t, s, "mcp", bearer("retired"), 401)
}
