package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/pablocaminog/agentgw/internal/config"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

var errLoginRequired = errors.New("upstream authorization required")

func brokerPlane(r *http.Request) string {
	if strings.HasPrefix(r.Pattern, "GET /oauth/ai/") {
		return "ai"
	}
	return "mcp"
}

func (s *Service) upstream(plane, server string) (*oauth2.Config, error) {
	var c config.UpstreamOAuth
	if plane == "ai" {
		var ok bool
		c, ok = s.aiOAuth[server]
		if !ok {
			return nil, errLoginRequired
		}
	} else {
		m, ok := s.servers[server]
		if !ok || m.AuthMode != "per_user_oauth" {
			return nil, errLoginRequired
		}
		c = m.OAuth
	}
	endpoint := oauth2.Endpoint{AuthURL: c.AuthURL, TokenURL: c.TokenURL}
	if c.ClientSecret == "" {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: c.CallbackURL, Scopes: c.Scopes, Endpoint: endpoint}, nil
}

func (s *Service) brokerAuthorize(w http.ResponseWriter, r *http.Request) {
	server := r.PathValue("server")
	plane := brokerPlane(r)
	cfg, err := s.upstream(plane, server)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f := flow{Server: server, BrokerPlane: plane, ID: Identity(r.Context()), Verifier: oauth2.GenerateVerifier()}
	state, err := s.browserFlow(w, r, "broker", f)
	if err != nil {
		failure(w, "server_error")
		return
	}
	http.Redirect(w, r, cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(f.Verifier), oauth2.AccessTypeOffline), http.StatusFound)
}

func (s *Service) brokerCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	server := r.PathValue("server")
	plane := brokerPlane(r)
	cfg, err := s.upstream(plane, server)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := s.consumeBrowser(w, r, "broker", q.Get("state"))
	if err != nil || f.BrokerPlane != plane || f.Server != server || q.Get("code") == "" {
		failure(w, "invalid_request")
		return
	}
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, s.http)
	token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		failure(w, "invalid_grant")
		return
	}
	if !strings.EqualFold(token.Type(), "Bearer") || strings.HasPrefix(token.AccessToken, "at_") {
		failure(w, "invalid_grant")
		return
	}
	owner := grantOwner(plane, f.ID.Subject)
	lock := s.brokerLock(owner, server)
	lock.Lock()
	err = s.saveToken(ctx, owner, server, token)
	lock.Unlock()
	if err != nil {
		failure(w, "server_error")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("Upstream authorized. You can return to the gateway."))
}

func (s *Service) saveToken(ctx context.Context, subject, server string, token *oauth2.Token) error {
	data, err := json.Marshal(token)
	if err != nil {
		return err
	}
	return s.vault.Put(ctx, subject, server, data)
}

// Bound the lock set and serialize refreshes so concurrent MCP calls cannot
// reuse a rotated refresh token or overwrite a newer interactive grant.
func (s *Service) brokerLock(subject, server string) *sync.Mutex {
	key := sha256.Sum256(rowID(subject, server))
	return &s.brokerLocks[int(key[0])%len(s.brokerLocks)]
}

func grantOwner(plane, subject string) string {
	if plane == "ai" {
		return "ai-oauth:" + subject
	}
	return "oauth:" + subject
}

func (s *Service) AIUpstreamToken(ctx context.Context, subject, provider string) (string, error) {
	return s.grantToken(ctx, "ai", subject, provider)
}

func (s *Service) UpstreamToken(ctx context.Context, subject, server string) (string, error) {
	return s.grantToken(ctx, "mcp", subject, server)
}

func (s *Service) grantToken(ctx context.Context, plane, subject, server string) (string, error) {
	if subject == "" {
		return "", errLoginRequired
	}
	cfg, err := s.upstream(plane, server)
	if err != nil {
		return "", err
	}
	subject = grantOwner(plane, subject)
	lock := s.brokerLock(subject, server)
	lock.Lock()
	defer lock.Unlock()
	data, err := s.vault.Get(ctx, subject, server)
	if err != nil {
		return "", err
	}
	var token oauth2.Token
	if err = json.Unmarshal(data, &token); err != nil || token.AccessToken == "" {
		return "", errLoginRequired
	}
	if token.Expiry.IsZero() || token.Expiry.After(time.Now().Add(time.Minute)) {
		return token.AccessToken, nil
	}
	if token.RefreshToken == "" {
		if token.Valid() {
			return token.AccessToken, nil
		}
		return "", errLoginRequired
	}
	// Force the oauth2 source to refresh now rather than midway through a call.
	token.Expiry = time.Unix(1, 0)
	ctx = context.WithValue(ctx, oauth2.HTTPClient, s.http)
	updated, err := cfg.TokenSource(ctx, &token).Token()
	if err != nil || !updated.Valid() || !strings.EqualFold(updated.Type(), "Bearer") || strings.HasPrefix(updated.AccessToken, "at_") {
		return "", errLoginRequired
	}
	if updated.RefreshToken == "" {
		updated.RefreshToken = token.RefreshToken
	}
	if err = s.saveToken(ctx, subject, server, updated); err != nil {
		return "", err
	}
	return updated.AccessToken, nil
}
