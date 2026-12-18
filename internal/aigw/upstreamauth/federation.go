package upstreamauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
)

const (
	exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessType    = "urn:ietf:params:oauth:token-type:access_token"
)

type federationAuth struct {
	direct, fromHeader bool
	endpoint           string
	params             map[string]string
	assertionField     string
	form               string
	clientID, secret   string
	client             http.Client
	tokens             *cache.Cache
	locks              [32]sync.Mutex
}

func newFederation(p config.Provider) (*federationAuth, error) {
	a := p.Auth
	if a.Mode == "vercel_oidc" {
		// The caller verifies this deployment JWT before every request. Vercel
		// AI Gateway accepts it directly, unlike Vercel's built-in app grants.
		return &federationAuth{direct: true}, nil
	}
	f := &federationAuth{
		fromHeader:     a.SubjectTokenHeader != "",
		assertionField: "subject_token",
		client: http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		tokens: cache.New(nil, 256), // Never persist credentials in the response cache.
	}
	params := map[string]string{
		"grant_type":         exchangeGrant,
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
	}
	switch p.Preset {
	case "openai":
		f.endpoint = "https://auth.openai.com/oauth/token"
	case "anthropic":
		f.endpoint = "https://api.anthropic.com/v1/oauth/token"
		f.assertionField = "assertion"
		params = map[string]string{"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer"}
	case "openrouter":
		f.endpoint = "https://openrouter.ai/api/v1/oauth/token"
	case "vercel":
		f.endpoint = "https://api.vercel.com/login/oauth/token"
		params["subject_token_type"] = "urn:ietf:params:oauth:token-type:id_token"
		params["requested_token_type"] = accessType
		params["client_id"] = a.ClientID
	default:
		// Explicit RFC 8693 broker for providers without a native protocol.
		params["requested_token_type"] = accessType
		if a.Audience != "" {
			params["audience"] = a.Audience
		}
		if a.ClientSecret != "" {
			if a.ClientID == "" {
				return nil, errors.New("token exchange client_secret requires client_id")
			}
			f.clientID, f.secret = url.QueryEscape(a.ClientID), url.QueryEscape(a.ClientSecret)
		} else if a.ClientID != "" {
			params["client_id"] = a.ClientID
		}
	}
	if a.TokenURL != "" {
		f.endpoint = a.TokenURL
	}
	if f.endpoint == "" {
		return nil, errors.New("token exchange requires token_url")
	}
	if len(a.Scopes) > 0 && p.Preset != "openai" && p.Preset != "anthropic" && p.Preset != "vercel" {
		params["scope"] = strings.Join(a.Scopes, " ")
	}
	for k, v := range a.ExchangeParams {
		switch k {
		case "grant_type", "subject_token_type", "requested_token_type", "subject_token", "assertion", "client_secret", "client_id", "audience", "scope":
			return nil, fmt.Errorf("reserved exchange_params field %q", k)
		}
		params[k] = v
	}
	if p.Preset == "openai" || p.Preset == "anthropic" {
		f.params = params
	} else {
		form := make(url.Values, len(params))
		for k, v := range params {
			form.Set(k, v)
		}
		f.form = form.Encode() + "&subject_token="
	}
	return f, nil
}

func (f *federationAuth) apply(req *http.Request, assertion string) error {
	token := assertion
	if !f.direct {
		var err error
		token, err = f.token(req.Context(), assertion)
		if err != nil {
			return err
		}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}

func (f *federationAuth) token(ctx context.Context, assertion string) (string, error) {
	// Some issuers (notably Anthropic) reject replay of a jti, even for
	// concurrent requests. Serialize exchange per assertion, not per user.
	digest := sha256.Sum256([]byte(assertion))
	lock := &f.locks[int(digest[0])%len(f.locks)]
	lock.Lock()
	defer lock.Unlock()
	key := string(digest[:])
	if cached, ok := f.tokens.Get(ctx, key); ok {
		return string(cached), nil
	}
	token, ttl, err := f.exchange(ctx, assertion)
	if err != nil {
		return "", err
	}
	if f.fromHeader && ttl > 0 {
		ttl = min(ttl, assertionLifetime(assertion))
	}
	if ttl > 0 {
		ttl -= min(30*time.Second, ttl/10)
		if err := f.tokens.Set(ctx, key, []byte(token), ttl); err != nil {
			return "", err
		}
	}
	return token, nil
}

// The exchange server authenticates the assertion. Its unverified exp is only
// a ceiling on cache reuse: a caller cannot replay an expired header token.
func assertionLifetime(assertion string) time.Duration {
	_, tail, _ := strings.Cut(assertion, ".")
	payload, _, _ := strings.Cut(tail, ".")
	b, err := base64.RawURLEncoding.DecodeString(payload)
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err != nil || json.Unmarshal(b, &claims) != nil {
		return 0
	}
	return time.Until(time.Unix(claims.Exp, 0))
}

func (f *federationAuth) exchange(ctx context.Context, assertion string) (string, time.Duration, error) {
	var body io.Reader
	contentType := "application/x-www-form-urlencoded"
	if f.params != nil {
		params := maps.Clone(f.params)
		params[f.assertionField] = assertion
		data, err := json.Marshal(params)
		if err != nil {
			return "", 0, err
		}
		body, contentType = bytes.NewReader(data), "application/json"
	} else {
		body = strings.NewReader(f.form + url.QueryEscape(assertion))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint, body)
	if err != nil {
		return "", 0, errors.New("invalid token exchange endpoint")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	if f.secret != "" {
		req.SetBasicAuth(f.clientID, f.secret)
	}
	start := time.Now()
	resp, err := f.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		return "", 0, errors.New("token exchange request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("token exchange HTTP %d", resp.StatusCode)
	}
	var result struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		IssuedType  string `json:"issued_token_type"`
		ExpiresIn   *int32 `json:"expires_in"`
		ExpiresAt   *int64 `json:"expires_at"`
	}
	const maxResponse = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || json.Unmarshal(data, &result) != nil ||
		result.AccessToken == "" || result.AccessToken == assertion || strings.ContainsAny(result.AccessToken, " \t\r\n") ||
		result.TokenType != "" && !strings.EqualFold(result.TokenType, "Bearer") ||
		result.IssuedType != "" && result.IssuedType != accessType {
		return "", 0, errors.New("invalid token exchange response")
	}
	var ttl time.Duration
	if result.ExpiresIn != nil {
		ttl = time.Duration(*result.ExpiresIn)*time.Second - time.Since(start)
	}
	if result.ExpiresAt != nil {
		remaining := time.Until(time.Unix(*result.ExpiresAt, 0))
		if result.ExpiresIn == nil || remaining < ttl {
			ttl = remaining
		}
	}
	if ttl <= 0 && (result.ExpiresIn != nil || result.ExpiresAt != nil) {
		return "", 0, errors.New("expired token exchange response")
	}
	return result.AccessToken, ttl, nil
}
