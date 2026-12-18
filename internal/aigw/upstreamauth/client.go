// Package upstreamauth applies credentials only to a newly constructed upstream request.
package upstreamauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pablocaminog/agentgw/internal/config"
)

type Client struct {
	cfg        config.ProviderAuth
	aws        *awsAuth
	google     *googleAuth
	federation *federationAuth
	transport  *http.Transport
	mu         sync.Mutex
	verifier   *oidc.IDTokenVerifier
}

func New(p config.Provider) (*Client, error) {
	c := &Client{cfg: p.Auth}
	var err error
	switch {
	case p.Mode() == "mtls":
		cert, err := tls.LoadX509KeyPair(p.Auth.CertFile, p.Auth.KeyFile)
		if err != nil {
			return nil, err
		}
		tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		if p.Auth.CAFile != "" {
			pem, err := os.ReadFile(p.Auth.CAFile)
			if err != nil {
				return nil, err
			}
			tc.RootCAs = x509.NewCertPool()
			if !tc.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("invalid upstream CA file")
			}
		}
		c.transport = http.DefaultTransport.(*http.Transport).Clone()
		c.transport.TLSClientConfig = tc
	case p.Mode() == "aws_sigv4" || p.Mode() == "oidc_exchange" && p.Preset == "bedrock":
		c.aws, err = newAWS(p)
	case p.Mode() == "gcp_adc" || p.Mode() == "oidc_exchange" && p.Type == "gemini":
		c.google, err = newGoogle(p)
	case p.Mode() == "oidc_exchange" || p.Mode() == "vercel_oidc":
		c.federation, err = newFederation(p)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) CloseIdleConnections() {
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Prepare applies credentials and returns the client for the model request.
// Token exchanges and signing failures are not model request attempts.
func (c *Client) Prepare(base *http.Client, req *http.Request, data []byte, assertion string) (*http.Client, error) {
	var err error
	switch {
	case c.aws != nil:
		err = c.aws.apply(req, data, assertion)
	case c.google != nil:
		err = c.google.apply(req, assertion)
	case c.federation != nil:
		err = c.federation.apply(req, assertion)
	case c.transport != nil:
		client := *base
		client.Transport = c.transport
		return &client, nil
	case c.cfg.Mode == "oauth_passthrough" || c.cfg.Mode == "per_user_oauth":
		req.Header.Set("Authorization", "Bearer "+assertion)
	}
	if err != nil {
		return nil, err
	}
	return base, nil
}

var errCredential = errors.New("missing or invalid upstream credential")

// Assertion never takes an implicit bearer from gateway auth. A header source
// must be explicit except for the dedicated OAuth and Vercel token headers.
func (c *Client) Assertion(r *http.Request) (string, error) {
	a := c.cfg
	if a.Mode != "oauth_passthrough" && a.Mode != "oidc_exchange" && a.Mode != "vercel_oidc" {
		return "", nil
	}
	var value string
	switch {
	case a.SubjectTokenEnv != "":
		value = os.Getenv(a.SubjectTokenEnv)
	case a.SubjectTokenFile != "":
		b, err := os.ReadFile(a.SubjectTokenFile)
		if err != nil {
			return "", errCredential
		}
		value = strings.TrimSpace(string(b))
	default:
		header := a.SubjectTokenHeader
		if header == "" {
			if a.Mode == "vercel_oidc" {
				header = "X-Vercel-OIDC-Token"
				value = os.Getenv("VERCEL_OIDC_TOKEN")
			} else {
				header = "X-Gateway-Upstream-Token"
			}
		}
		if value == "" && len(r.Header.Values(header)) == 1 {
			value = r.Header.Get(header)
		}
	}
	if value == "" || strings.HasPrefix(value, "at_") || strings.ContainsAny(value, " \r\n\t") {
		return "", errCredential
	}
	if a.Mode == "oidc_exchange" {
		return value, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	v, err := c.getVerifier(ctx)
	if err != nil {
		return "", errCredential
	}
	tok, err := v.Verify(ctx, value)
	if err != nil || tok.Subject == "" || tok.Issuer != a.Issuer || !slices.Contains(tok.Audience, a.Audience) {
		return "", errCredential
	}
	var claims struct {
		Scope     string   `json:"scope"`
		Scopes    []string `json:"scp"`
		Use       string   `json:"token_use"`
		NotBefore int64    `json:"nbf"`
	}
	if tok.Claims(&claims) != nil || claims.NotBefore > time.Now().Unix() || a.Mode == "oauth_passthrough" && claims.Use != "" && claims.Use != "access" {
		return "", errCredential
	}
	scopes := append(strings.Fields(claims.Scope), claims.Scopes...)
	for _, scope := range a.Scopes {
		if !slices.Contains(scopes, scope) {
			return "", errCredential
		}
	}
	return value, nil
}

func (c *Client) getVerifier(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verifier != nil {
		return c.verifier, nil
	}
	a := c.cfg
	if a.Audience == "" || a.Issuer == "" || a.Mode == "oauth_passthrough" && len(a.Scopes) == 0 {
		return nil, errCredential
	}
	cfg := &oidc.Config{ClientID: a.Audience, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.PS256, oidc.EdDSA}}
	if a.JWKSURL != "" {
		c.verifier = oidc.NewVerifier(a.Issuer, oidc.NewRemoteKeySet(ctx, a.JWKSURL), cfg)
	} else {
		provider, err := oidc.NewProvider(ctx, a.Issuer)
		if err != nil {
			return nil, err
		}
		c.verifier = provider.Verifier(cfg)
	}
	return c.verifier, nil
}
