package auth

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pablocaminog/agentgw/internal/config"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

type identityProvider struct {
	cfg           config.OIDC
	Label, Action string
	prefix        string
	http          *http.Client
	mu            sync.Mutex
	provider      *oidc.Provider
	keys          oidc.KeySet
}

func (s *Service) configureOIDC() error {
	list, err := s.cfg.IdentityProviders()
	if err != nil {
		return err
	}
	s.idps = make(map[string]*identityProvider, len(list))
	for _, c := range list {
		p := &identityProvider{cfg: c, Label: c.Name, Action: "oidc", http: s.http}
		if len(s.cfg.IDPs) > 0 {
			p.prefix = base64.RawURLEncoding.EncodeToString([]byte(c.Issuer)) + ":"
			p.Action = "oidc:" + c.Name
		}
		if c.JWKSURL != "" {
			p.keys = oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), s.http), c.JWKSURL)
		}
		s.idps[c.Issuer] = p
		if c.ClientID != "" {
			s.loginProviders = append(s.loginProviders, p)
		}
	}
	return nil
}

func verifierConfig(aud string) *oidc.Config {
	return &oidc.Config{ClientID: aud, SupportedSigningAlgs: []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512, oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA}}
}

// Discovery is lazy: unrelated gateway credentials must remain usable during
// an IdP outage. Only successful discovery results are cached.
func (s *identityProvider) discover(ctx context.Context) (*oidc.Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		p, err := oidc.NewProvider(oidc.ClientContext(ctx, s.http), s.cfg.Issuer)
		if err != nil {
			return nil, err
		}
		s.provider = p
	}
	return s.provider, nil
}

func (s *Service) Doctor(ctx context.Context) error {
	for _, p := range s.idps {
		if err := p.checkKeys(ctx); err != nil {
			return err
		}
	}
	return nil
}
func (s *identityProvider) checkKeys(ctx context.Context) error {
	endpoint := s.cfg.JWKSURL
	if endpoint == "" {
		p, err := s.discover(ctx)
		if err != nil {
			return err
		}
		var metadata struct {
			URI string `json:"jwks_uri"`
		}
		if err = p.Claims(&metadata); err != nil {
			return err
		}
		endpoint = metadata.URI
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS status: %s", resp.Status)
	}
	var set jose.JSONWebKeySet
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return err
	}
	for _, key := range set.Keys {
		if key.Valid() && key.IsPublic() && (key.Use == "sig" || key.Use == "") {
			return nil
		}
	}
	return errors.New("no public JWKS signing keys")
}

// Untrusted iss selects only a preconfigured verifier. Never discover a URL
// supplied in a token or try another issuer's key after a signature failure.
func (s *Service) issuerFor(raw string) *identityProvider {
	_, tail, ok := strings.Cut(raw, ".")
	if !ok {
		return nil
	}
	part, _, ok := strings.Cut(tail, ".")
	if !ok {
		return nil
	}
	data, err := base64.RawURLEncoding.DecodeString(part)
	var c struct {
		Issuer string `json:"iss"`
	}
	if err != nil || json.Unmarshal(data, &c) != nil {
		return nil
	}
	return s.idps[c.Issuer]
}
func (p *identityProvider) verify(ctx context.Context, raw, aud string) (*oidc.IDToken, error) {
	cfg := verifierConfig(aud)
	var verifier *oidc.IDTokenVerifier
	if p.keys != nil {
		verifier = oidc.NewVerifier(p.cfg.Issuer, p.keys, cfg)
	} else {
		provider, err := p.discover(ctx)
		if err != nil {
			return nil, err
		}
		verifier = provider.Verifier(cfg)
	}
	token, err := verifier.Verify(ctx, raw)
	if err != nil || token.Subject == "" || token.Issuer != p.cfg.Issuer || !slices.Contains(token.Audience, aud) {
		return nil, errUnauthorized
	}
	return token, nil
}
func (s *Service) jwtIdentity(ctx context.Context, raw string) (VerifiedIdentity, error) {
	p := s.issuerFor(raw)
	if p == nil {
		return VerifiedIdentity{}, errUnauthorized
	}
	token, err := p.verify(ctx, raw, cmp.Or(p.cfg.Audience, p.cfg.ClientID))
	if err != nil {
		return VerifiedIdentity{}, errUnauthorized
	}
	return p.claims(token)
}
func (p *identityProvider) claims(token *oidc.IDToken) (VerifiedIdentity, error) {
	var c struct {
		ID    string          `json:"jti"`
		Scope string          `json:"scope"`
		Scp   json.RawMessage `json:"scp"`
		HD    string          `json:"hd"`
		NBF   int64           `json:"nbf"`
	}
	var raw map[string]json.RawMessage
	if token.Claims(&c) != nil || token.Claims(&raw) != nil || token.Subject == "" || token.Issuer != p.cfg.Issuer || c.NBF > time.Now().Unix() || p.cfg.HostedDomain != "" && !strings.EqualFold(c.HD, p.cfg.HostedDomain) {
		return VerifiedIdentity{}, errUnauthorized
	}
	var email string
	var groups []string
	if v, ok := raw[p.cfg.EmailClaim]; ok && json.Unmarshal(v, &email) != nil {
		return VerifiedIdentity{}, errUnauthorized
	}
	if v, ok := raw[p.cfg.GroupsClaim]; ok && json.Unmarshal(v, &groups) != nil {
		return VerifiedIdentity{}, errUnauthorized
	}
	scopes := strings.Fields(c.Scope)
	if len(c.Scp) > 0 {
		var list []string
		if json.Unmarshal(c.Scp, &list) != nil {
			var value string
			if json.Unmarshal(c.Scp, &value) != nil {
				return VerifiedIdentity{}, errUnauthorized
			}
			list = strings.Fields(value)
		}
		scopes = append(scopes, list...)
	}
	if len(scopes) == 0 {
		scopes = p.cfg.Scopes
	}
	// Only locally provisioned credentials can access the control plane.
	if c.ID != "" {
		c.ID = p.prefix + c.ID
	}
	return VerifiedIdentity{Issuer: token.Issuer, Subject: p.prefix + token.Subject, Email: email, Groups: groups, TokenID: c.ID, Scopes: dataScopes(scopes), AuthMethod: "oidc_jwt"}, nil
}
