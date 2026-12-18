package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

type VerifiedIdentity struct {
	Issuer     string
	Subject    string
	Email      string
	Groups     []string
	TokenID    string
	ClientIP   string
	AuthMethod string
	Scopes     []string
}

type identityKey struct{}

type observerKey struct{}

// ObserveAuthentication reports verified principals to the outer access logger,
// including scope denials and requests that do not generate audit events.
func ObserveAuthentication(ctx context.Context, report func(subject, method string)) context.Context {
	return context.WithValue(ctx, observerKey{}, report)
}

func (id VerifiedIdentity) clone() VerifiedIdentity {
	id.Groups = slices.Clone(id.Groups)
	id.Scopes = slices.Clone(id.Scopes)
	return id
}

func WithIdentity(ctx context.Context, id VerifiedIdentity) context.Context {
	return context.WithValue(ctx, identityKey{}, id.clone())
}

func Identity(ctx context.Context) VerifiedIdentity {
	id, _ := ctx.Value(identityKey{}).(VerifiedIdentity)
	return id.clone()
}

type Service struct {
	db             *sql.DB
	cfg            config.AuthConfig
	origin         string
	vault          *Vault
	servers        map[string]config.MCPServer
	trusted        []netip.Prefix
	networks       []netip.Prefix
	http           *http.Client
	idps           map[string]*identityProvider
	loginProviders []*identityProvider
	aiOAuth        map[string]config.UpstreamOAuth
	brokerLocks    [64]sync.Mutex
}

func New(db *sql.DB, c config.Config, v *Vault) (*Service, error) {
	s := &Service{db: db, cfg: c.Auth, vault: v, servers: c.MCPPortal.Servers, origin: strings.TrimSuffix(c.Server.Origin, "/"), http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	s.aiOAuth = make(map[string]config.UpstreamOAuth)
	for name, p := range c.AIGateway.Providers {
		if p.Mode() == "per_user_oauth" {
			s.aiOAuth[name] = p.Auth.OAuth
		}
	}
	for _, cidr := range c.Auth.TrustedProxies {
		p, err := prefix(cidr)
		if err != nil {
			return nil, err
		}
		s.trusted = append(s.trusted, p)
	}
	for _, b := range c.Auth.IPKeys {
		p, err := prefix(b.Match)
		if err != nil {
			return nil, err
		}
		s.networks = append(s.networks, p)
	}
	if err := s.configureOIDC(); err != nil {
		return nil, err
	}
	if err := s.configureClients(); err != nil {
		return nil, err
	}
	return s, nil
}

func digest(secret string) []byte { d := sha256.Sum256([]byte(secret)); return d[:] }
func random(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
