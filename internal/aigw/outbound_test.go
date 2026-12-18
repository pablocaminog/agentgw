package aigw

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

func TestOAuthPassthrough(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "access"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/keys" {
			t.Errorf("unexpected IdP URL %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "access", Algorithm: "ES256", Use: "sig"}}})
	}))
	defer issuer.Close()
	sign := func(iss, aud, scope, use string, ttl time.Duration) string {
		t.Helper()
		signed, err := signer.Sign(encode(map[string]any{"iss": iss, "aud": aud, "sub": "alice", "exp": time.Now().Add(ttl).Unix(), "scope": scope, "token_use": use}))
		if err != nil {
			t.Fatal(err)
		}
		value, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	token := sign(issuer.URL, "upstream", "run read", "access", time.Minute)
	var sent atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-Gateway-Upstream-Token") != "" || r.Header.Get("X-Api-Key") != "" {
			t.Error("wrong outbound token or extra credentials")
		}
		io.WriteString(w, answer)
	}))
	defer upstream.Close()
	cfg := single(upstream.URL, "openai")
	cfg.Providers["p"] = config.Provider{Type: "openai", BaseURL: upstream.URL, Auth: config.ProviderAuth{Mode: "oauth_passthrough", Issuer: issuer.URL, JWKSURL: issuer.URL + "/keys", Audience: "upstream", Scopes: []string{"run", "read"}}}
	h := testHandler(t, cfg)
	for _, bad := range []string{"", "at_local", token + "!", sign(issuer.URL, "other", "run read", "access", time.Minute), sign(issuer.URL, "upstream", "run", "access", time.Minute), sign(issuer.URL, "upstream", "run read", "id", time.Minute), sign("https://other.example", "upstream", "run read", "access", time.Minute), sign(issuer.URL, "upstream", "run read", "access", -time.Hour)} {
		w := call(h, "alice", "/v1/chat/completions", chat, "X-Gateway-Upstream-Token", bad)
		if w.Code < 400 || sent.Load() != 0 {
			t.Fatal("invalid OAuth token was forwarded")
		}
	}
	if w := call(h, "alice", "/v1/chat/completions", chat, "X-Gateway-Upstream-Token", token); w.Code != 200 || sent.Load() != 1 {
		t.Fatalf("valid OAuth response %d %s", w.Code, w.Body)
	}
	events, err := h.audit.Query(t.Context(), telemetry.Filter{Status: 200})
	if err != nil || len(events) != 1 || events[0].UpstreamAuthMode != "oauth_passthrough" || events[0].UpstreamIdentity != "alice" || strings.Contains(string(encode(events)), token) {
		t.Fatal("unexpected credential audit")
	}
}

func TestNoBlindTokenForwarding(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer vendor-key" || r.Header.Get("Cf-Access-Jwt-Assertion") != "" {
			t.Error("gateway credential copied")
		}
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	cfg := single(srv.URL, "openai")
	cfg.Providers["p"] = config.Provider{Type: "openai", BaseURL: srv.URL, Auth: config.ProviderAuth{Mode: "passthrough"}}
	h := testHandler(t, cfg)
	for _, headers := range [][]string{{"Authorization", "Bearer at_local"}, {"X-Gateway-Upstream-Key", "at_token"}, {"X-Gateway-Upstream-Key", "header.payload.signature"}, {"Cf-Aig-Authorization", "Bearer client", "Authorization", "Bearer a.b.c"}, {"Authorization", "bearer  user-key", "X-Gateway-Upstream-Key", "user-key"}, {"X-Service-Client-Secret", "service-secret", "X-Gateway-Upstream-Key", "service-secret"}} {
		if w := call(h, "u", "/v1/chat/completions", chat, headers...); w.Code != 400 || calls.Load() != 0 {
			t.Fatalf("unsafe passthrough: %d", w.Code)
		}
	}
	if w := call(h, "u", "/v1/chat/completions", chat, "X-Gateway-Upstream-Key", "vendor-key", "Cf-Access-Jwt-Assertion", "a.b.c"); w.Code != 200 || calls.Load() != 1 {
		t.Fatal("distinct key not accepted")
	}
}

func TestOAuthPassthroughMTLS(t *testing.T) {
	// Pin the local test server and require an independently generated client certificate.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || r.TLS.PeerCertificates[0].Subject.CommonName != "gateway-client" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected upstream client")
		}
		io.WriteString(w, answer)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name, typ string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	template.Subject.CommonName = "gateway-client"
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := single(server.URL, "openai")
	cfg.Providers["p"] = config.Provider{Type: "openai", BaseURL: server.URL, Auth: config.ProviderAuth{Mode: "mtls", KeyFile: write("key.pem", "PRIVATE KEY", priv), CertFile: write("cert.pem", "CERTIFICATE", cert), CAFile: write("ca.pem", "CERTIFICATE", server.Certificate().Raw)}}
	h := testHandler(t, cfg)
	defer h.CloseIdleConnections()
	if w := call(h, "client", "/v1/chat/completions", chat); w.Code != 200 {
		t.Fatalf("mTLS failed: %d %s", w.Code, w.Body)
	}
}
