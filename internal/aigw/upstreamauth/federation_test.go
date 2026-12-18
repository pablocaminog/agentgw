package upstreamauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/pablocaminog/agentgw/internal/config"
)

func TestOIDCExchange(t *testing.T) {
	const assertion = "workload.signed.jwt"
	const grant = "urn:ietf:params:oauth:grant-type:token-exchange"
	const typ = "urn:ietf:params:oauth:token-type:jwt"
	const access = "urn:ietf:params:oauth:token-type:access_token"
	for _, tc := range []struct {
		preset string
		auth   config.ProviderAuth
		json   bool
		want   map[string]string
	}{
		{"openai", config.ProviderAuth{ExchangeParams: map[string]string{"identity_provider_id": "idp", "service_account_id": "service"}}, true,
			map[string]string{"grant_type": grant, "subject_token_type": typ, "subject_token": assertion, "identity_provider_id": "idp", "service_account_id": "service"}},
		{"anthropic", config.ProviderAuth{ExchangeParams: map[string]string{"federation_rule_id": "fdrl_1", "organization_id": "org", "workspace_id": "wrkspc_2"}}, true,
			map[string]string{"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion, "federation_rule_id": "fdrl_1", "organization_id": "org", "workspace_id": "wrkspc_2"}},
		{"openrouter", config.ProviderAuth{ExchangeParams: map[string]string{"federation_policy_id": "policy"}, Scopes: []string{"inference"}}, false,
			map[string]string{"grant_type": grant, "subject_token_type": typ, "subject_token": assertion, "federation_policy_id": "policy", "scope": "inference"}},
		{"vercel", config.ProviderAuth{ClientID: "app", ExchangeParams: map[string]string{"team_id_or_slug": "team", "policy_id": "policy"}}, false,
			map[string]string{"grant_type": grant, "subject_token_type": "urn:ietf:params:oauth:token-type:id_token", "subject_token": assertion, "requested_token_type": access, "client_id": "app", "team_id_or_slug": "team", "policy_id": "policy"}},
		{"custom", config.ProviderAuth{ClientID: "client", ClientSecret: "secret", Audience: "model", Scopes: []string{"infer", "read"}}, false,
			map[string]string{"grant_type": grant, "subject_token_type": typ, "subject_token": assertion, "requested_token_type": access, "audience": "model", "scope": "infer read"}},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/exchange" || r.Method != "POST" || r.URL.RawQuery != "" {
					t.Errorf("unexpected token request: %s %s", r.Method, r.URL)
				}
				if tc.auth.ClientSecret != "" {
					if user, password, ok := r.BasicAuth(); !ok || user != tc.auth.ClientID || password != tc.auth.ClientSecret {
						t.Error("missing client authentication")
					}
				} else if r.Header.Get("Authorization") != "" {
					t.Error("unexpected Authorization at token endpoint")
				}
				got := make(map[string]string)
				if tc.json {
					if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&got) != nil {
						t.Error("expected JSON token request")
					}
				} else {
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					for k, v := range r.PostForm {
						got[k] = strings.Join(v, ",")
					}
				}
				if !maps.Equal(got, tc.want) {
					t.Errorf("token request = %v, want %v", got, tc.want)
				}
				io.WriteString(w, `{"access_token":"exchanged","token_type":"Bearer","expires_in":3600}`)
			}))
			defer server.Close()
			tc.auth.Mode = "oidc_exchange"
			tc.auth.TokenURL = server.URL + "/exchange"
			p := config.Provider{Preset: tc.preset, Auth: tc.auth}
			if tc.preset == "custom" {
				p.Preset = ""
			}
			f, err := newFederation(p)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "/v1/messages", nil)
			if err = f.apply(req, assertion); err != nil {
				t.Fatal(err)
			}
			if req.Header.Get("Authorization") != "Bearer exchanged" || req.Header.Get("X-Api-Key") != "" {
				t.Fatal("did not use exchanged bearer credential")
			}
		})
	}
}

func TestOIDCExchangeSingleUseAssertions(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct{ Assertion string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		fmt.Fprintf(w, `{"access_token":"credential-%s","expires_in":600}`, body.Assertion)
	}))
	defer server.Close()
	f, err := newFederation(config.Provider{Preset: "anthropic", Auth: config.ProviderAuth{Mode: "oidc_exchange", TokenURL: server.URL, ExchangeParams: map[string]string{"federation_rule_id": "fdrl_1", "organization_id": "org"}}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			assertion := fmt.Sprintf("workload-%d", i%2)
			req := httptest.NewRequest("POST", "/", nil)
			if err := f.apply(req, assertion); err != nil || req.Header.Get("Authorization") != "Bearer credential-"+assertion {
				t.Errorf("wrong credential or exchange failed: %v", err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Errorf("single-use assertions exchanged %d times, want one exchange per assertion", calls.Load())
	}
}

func TestOIDCExchangeRejectsInvalidGrants(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.FormValue("subject_token") {
		case "redirect":
			http.Redirect(w, r, "/leak", http.StatusTemporaryRedirect)
		case "denied":
			http.Error(w, "private error content", http.StatusUnauthorized)
		case "missing":
			io.WriteString(w, `{"id_token":"private"}`)
		case "wrong-type":
			io.WriteString(w, `{"access_token":"private","token_type":"DPoP"}`)
		case "expired":
			io.WriteString(w, `{"access_token":"private","expires_in":900,"expires_at":1}`)
		case "echo":
			io.WriteString(w, `{"access_token":"echo"}`)
		}
		if r.URL.Path == "/leak" {
			t.Error("redirect forwarded workload assertion")
		}
	}))
	defer server.Close()
	f, err := newFederation(config.Provider{Auth: config.ProviderAuth{Mode: "oidc_exchange", TokenURL: server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	for _, assertion := range []string{"redirect", "denied", "missing", "wrong-type", "expired", "echo"} {
		req := httptest.NewRequest("POST", "/", nil)
		if err := f.apply(req, assertion); err == nil || strings.Contains(err.Error(), "private") || req.Header.Get("Authorization") != "" {
			t.Errorf("%s exchange failed open or leaked response: %v", assertion, err)
		}
	}
}

func TestOIDCExchangeVercelOIDC(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "current"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/jwks" {
			t.Error("Vercel deployment tokens must not be exchanged")
		}
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "current", Algorithm: "ES256", Use: "sig"}}})
	}))
	defer issuer.Close()
	c, err := New(config.Provider{Preset: "vercel", Auth: config.ProviderAuth{Mode: "vercel_oidc", Issuer: issuer.URL, Audience: "team", JWKSURL: issuer.URL + "/jwks"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"environment", "header", "other-team"} {
		aud := "team"
		if source == "other-team" {
			aud = "other"
		}
		signed, err := jwt.Signed(signer).Claims(jwt.Claims{Subject: source, Issuer: issuer.URL, Audience: jwt.Audience{aud}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute))}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		in := httptest.NewRequest("POST", "/", nil)
		if source == "environment" {
			t.Setenv("VERCEL_OIDC_TOKEN", signed)
		} else {
			t.Setenv("VERCEL_OIDC_TOKEN", "")
			in.Header.Set("X-Vercel-OIDC-Token", signed)
		}
		assertion, err := c.Assertion(in)
		if source == "other-team" {
			if err == nil {
				t.Error("accepted a token for another team")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		out := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		if err := c.federation.apply(out, assertion); err != nil || out.Header.Get("Authorization") != "Bearer "+signed {
			t.Errorf("failed to use current %s deployment token: %v", source, err)
		}
	}
}
