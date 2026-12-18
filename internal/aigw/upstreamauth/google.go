package upstreamauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/oauth2/google/externalaccount"

	"github.com/pablocaminog/agentgw/internal/config"
)

type googleAuth struct {
	file   string
	scopes []string
	wif    *externalaccount.Config
	cache  cloudCache[string]
}

func newGoogle(p config.Provider) (*googleAuth, error) {
	g := &googleAuth{file: p.Auth.CredentialsFile, scopes: p.Auth.Scopes}
	if len(g.scopes) == 0 {
		g.scopes = []string{"https://www.googleapis.com/auth/cloud-platform"}
	}
	if p.Mode() == "oidc_exchange" {
		if p.Auth.Audience == "" {
			return nil, errors.New("Google workload exchange requires an audience")
		}
		g.cache.fromHeader = p.Auth.SubjectTokenHeader != ""
		g.wif = &externalaccount.Config{
			Audience:         p.Auth.Audience,
			SubjectTokenType: "urn:ietf:params:oauth:token-type:jwt",
			TokenURL:         p.Auth.TokenURL,
			ClientID:         p.Auth.ClientID,
			ClientSecret:     p.Auth.ClientSecret,
			Scopes:           g.scopes,
		}
	}
	return g, nil
}

type googleAssertion string

func (a googleAssertion) SubjectToken(context.Context, externalaccount.SupplierOptions) (string, error) {
	return string(a), nil
}

func (g *googleAuth) source(ctx context.Context, assertion string) (oauth2.TokenSource, error) {
	if g.wif != nil {
		cfg := *g.wif
		cfg.SubjectTokenSupplier = googleAssertion(assertion)
		return externalaccount.NewTokenSource(ctx, cfg)
	}
	if g.file == "" {
		return google.DefaultTokenSource(ctx, g.scopes...)
	}
	// The file is operator-supplied, like GOOGLE_APPLICATION_CREDENTIALS.
	// Read it only on refresh so a rotated file takes effect without restart.
	data, err := os.ReadFile(g.file)
	if err != nil {
		return nil, err
	}
	var header struct {
		Type google.CredentialsType `json:"type"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, err
	}
	switch header.Type {
	case google.ServiceAccount, google.AuthorizedUser, google.ExternalAccount, google.ImpersonatedServiceAccount, google.ExternalAccountAuthorizedUser, google.GDCHServiceAccount:
	default:
		return nil, errors.New("unsupported Google credentials file type")
	}
	creds, err := google.CredentialsFromJSONWithType(ctx, data, header.Type, g.scopes...)
	if err != nil {
		return nil, err
	}
	return creds.TokenSource, nil
}

func (g *googleAuth) fetch(ctx context.Context, assertion string) (string, time.Time, error) {
	source, err := g.source(context.WithValue(ctx, oauth2.HTTPClient, cloudHTTP), assertion)
	if err != nil {
		return "", time.Time{}, errors.New("Google credentials unavailable")
	}
	token, err := source.Token()
	if err != nil || !token.Valid() || !strings.EqualFold(token.Type(), "Bearer") {
		// Google STS and OAuth errors can include the response body.
		return "", time.Time{}, errors.New("Google access token unavailable")
	}
	return token.AccessToken, token.Expiry, nil
}

func (g *googleAuth) apply(req *http.Request, assertion string) error {
	if g.wif != nil && assertion == "" {
		return errors.New("missing Google workload identity token")
	}
	token, err := g.cache.get(req.Context(), assertion, g.fetch)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}
