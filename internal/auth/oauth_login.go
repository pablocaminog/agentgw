package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

const loginLifetime = 10 * time.Minute

// The database holds only hashes of bearer codes and browser bindings. The
// authorization request, not untrusted form fields, defines what is granted.
type flow struct {
	Client, Redirect, Challenge, State string
	Scopes                             []string
	ID                                 VerifiedIdentity
	UserCode                           string
	Denied                             bool
	NextPoll, Interval                 int64
	Browser                            []byte
	Nonce, Verifier, Server            string
	BrokerPlane, Issuer                string
}

func (s *Service) saveFlow(ctx context.Context, kind string, f flow, lifetime time.Duration) (string, error) {
	key := random(32)
	data, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	var user any
	if kind == "device" {
		user = digest(f.UserCode)
	}
	now := time.Now()
	if _, err = s.db.ExecContext(ctx, `DELETE FROM oauth_codes WHERE expires_at<=?`, now.Unix()); err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO oauth_codes(code_hash,kind,user_code,data,expires_at) VALUES(?,?,?,?,?)`, digest(key), kind, user, data, now.Add(lifetime).Unix())
	return key, err
}

func (s *Service) consume(ctx context.Context, kind, code string) (flow, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, `DELETE FROM oauth_codes WHERE code_hash=? AND kind=? AND expires_at>? RETURNING data`, digest(code), kind, time.Now().Unix()).Scan(&data)
	var f flow
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	return f, err
}

func (s *Service) browserFlow(w http.ResponseWriter, r *http.Request, kind string, f flow) (string, error) {
	secret := random(32)
	f.Browser = digest(secret)
	state, err := s.saveFlow(r.Context(), kind, f, loginLifetime)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{Name: "gw_" + state, Value: secret, Path: "/oauth/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(s.origin, "https://"), MaxAge: int(loginLifetime.Seconds())})
	return state, nil
}

func (s *Service) consumeBrowser(w http.ResponseWriter, r *http.Request, kind, state string) (flow, error) {
	cookie, err := r.Cookie("gw_" + state)
	if err != nil {
		return flow{}, errUnauthorized
	}
	f, err := s.consume(r.Context(), kind, state)
	if err != nil || subtle.ConstantTimeCompare(f.Browser, digest(cookie.Value)) != 1 {
		return flow{}, errUnauthorized
	}
	http.SetCookie(w, &http.Cookie{Name: cookie.Name, Path: "/oauth/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(s.origin, "https://"), MaxAge: -1})
	return f, nil
}

func (s *Service) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, err := s.lookup(r.Context(), q.Get("client_id"))
	if err != nil || !slices.Contains(c.GrantTypes, codeGrant) || !slices.Contains(c.RedirectURIs, q.Get("redirect_uri")) {
		failure(w, "invalid_request")
		return
	}
	f := flow{Client: c.ID, State: q.Get("state"), Redirect: q.Get("redirect_uri"), Challenge: q.Get("code_challenge"), Scopes: requested(q.Get("scope"), c.Scopes)}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(f.Challenge)
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || err != nil || len(challenge) != 32 || len(f.Challenge) != 43 {
		failure(w, "invalid_request")
		return
	}
	if !allowed(f.Scopes, c.Scopes) {
		failure(w, "invalid_scope")
		return
	}
	s.login(w, r, f)
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gateway authorization</title><link rel="stylesheet" href="/oauth/login.css"></head>
<body><main><header>Agent Gateway</header>
{{if .DeviceEntry}}<h1>Connect a device</h1><p>Enter the code shown in your terminal. Only use a code from a device you control.</p>
<form method="get" action="/oauth/device"><label>Device code <input name="user_code" required autocomplete="one-time-code" autocapitalize="characters" spellcheck="false"></label><button>Continue</button></form>
{{else}}<h1>Authorize access to the gateway</h1>
<p>Client: <strong>{{.Client}}</strong></p>
{{if .Redirect}}<p>Return to: {{.Redirect}}</p>{{end}}
{{if .UserCode}}<p>Device code: <strong>{{.UserCode}}</strong>. Only continue if this matches your device.</p>{{end}}
<p>Requested access:</p><ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>
<form method="post" action="/oauth/authorize"><input type="hidden" name="request" value="{{.Request}}">
{{if .ID.Subject}}<p>Signed in as {{.ID.Subject}}</p>{{else}}
{{if .Local}}<p><label>Username <input name="username" autocomplete="username"></label></p><p><label>Password <input type="password" name="password" autocomplete="current-password"></label></p>{{end}}
{{range .Providers}}<button name="decision" value="{{.Action}}">Sign in with {{.Label}}</button>{{else}}{{if not .Local}}<p>No sign-in method is configured. Contact your gateway operator.</p>{{end}}{{end}}{{end}}
{{if or .ID.Subject .Local}}<button name="decision" value="allow">Allow</button>{{end}}
<button name="decision" value="deny">Deny</button></form>{{end}}
</main></body></html>`))

func (s *Service) login(w http.ResponseWriter, r *http.Request, f flow) {
	var state string
	if f.Client != "" {
		var err error
		state, err = s.browserFlow(w, r, "login", f)
		if err != nil {
			failure(w, "server_error")
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	loginPage.Execute(w, struct {
		flow
		Request            string
		DeviceEntry, Local bool
		Providers          []*identityProvider
	}{f, state, f.Client == "", len(s.cfg.Users) > 0, s.loginProviders})
}

func (s *Service) consent(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm
	f, err := s.consumeBrowser(w, r, "login", form.Get("request"))
	if err != nil {
		failure(w, "invalid_request")
		return
	}
	for _, p := range s.loginProviders {
		if form.Get("decision") == p.Action {
			f.Issuer = p.cfg.Issuer
			s.federate(w, r, f)
			return
		}
	}
	switch form.Get("decision") {
	case "deny":
		f.Denied = true
	case "allow":
		if f.ID.Subject == "" {
			for _, u := range s.cfg.Users {
				if u.Subject == form.Get("username") && bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(form.Get("password"))) == nil {
					f.ID = VerifiedIdentity{Subject: u.Subject, Groups: u.Groups, Email: u.Email, Scopes: u.Scopes}
					break
				}
			}
			if f.ID.Subject == "" {
				http.Error(w, "invalid credentials", http.StatusUnauthorized)
				return
			}
		}
		if !allowed(f.Scopes, f.ID.Scopes) {
			failure(w, "invalid_scope")
			return
		}
		f.ID.Scopes = f.Scopes
	default:
		failure(w, "invalid_request")
		return
	}
	if f.UserCode != "" {
		s.finishDevice(w, r, f)
		return
	}
	redirect, err := url.Parse(f.Redirect)
	if err != nil {
		failure(w, "invalid_request")
		return
	}
	q := redirect.Query()
	if f.Denied {
		q.Set("error", "access_denied")
	} else {
		code, err := s.saveFlow(r.Context(), "code", f, time.Minute)
		if err != nil {
			failure(w, "server_error")
			return
		}
		q.Set("code", code)
	}
	if f.State != "" {
		q.Set("state", f.State)
	}
	q.Set("iss", s.origin)
	redirect.RawQuery = q.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
}

func (s *Service) federation(ctx context.Context, issuer string) (*oauth2.Config, *oidc.Provider, error) {
	idp := s.idps[issuer]
	if idp == nil {
		return nil, nil, errUnauthorized
	}
	c := idp.cfg
	if c.ClientID == "" {
		return nil, nil, errUnauthorized
	}
	p, err := idp.discover(ctx)
	if err != nil {
		return nil, nil, err
	}
	if c.RedirectURL == "" {
		c.RedirectURL = s.origin + "/oauth/oidc/callback"
	}
	scopes := []string{oidc.ScopeOpenID}
	for _, scope := range c.Scopes {
		if !slices.Contains(planeScopes, scope) && scope != oidc.ScopeOpenID {
			scopes = append(scopes, scope)
		}
	}
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: p.Endpoint(), RedirectURL: c.RedirectURL, Scopes: scopes}, p, nil
}

func (s *Service) federate(w http.ResponseWriter, r *http.Request, f flow) {
	cfg, _, err := s.federation(r.Context(), f.Issuer)
	if err != nil {
		failure(w, "invalid_request")
		return
	}
	f.Nonce = random(32)
	f.Verifier = oauth2.GenerateVerifier()
	state, err := s.browserFlow(w, r, "federation", f)
	if err != nil {
		failure(w, "server_error")
		return
	}
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), http.StatusSeeOther)
}

func (s *Service) federatedCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := s.consumeBrowser(w, r, "federation", q.Get("state"))
	if err != nil || q.Get("code") == "" {
		failure(w, "invalid_request")
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.http)
	cfg, p, err := s.federation(ctx, f.Issuer)
	if err != nil {
		failure(w, "server_error")
		return
	}
	token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		failure(w, "invalid_grant")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := p.Verifier(verifierConfig(cfg.ClientID)).Verify(ctx, raw)
	if err != nil || id.Nonce != f.Nonce {
		failure(w, "invalid_grant")
		return
	}
	f.ID, err = s.idps[f.Issuer].claims(id)
	if err != nil {
		failure(w, "invalid_grant")
		return
	}
	f.Nonce = ""
	f.Verifier = ""
	s.login(w, r, f)
}

func (s *Service) deviceCode(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticateClient(r)
	if !ok {
		failure(w, "invalid_client")
		return
	}
	if !slices.Contains(c.GrantTypes, deviceGrant) {
		failure(w, "unauthorized_client")
		return
	}
	scopes := requested(r.PostForm.Get("scope"), c.Scopes)
	if !allowed(scopes, c.Scopes) {
		failure(w, "invalid_scope")
		return
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var b [8]byte
	rand.Read(b[:])
	for i, n := range b {
		b[i] = alphabet[n&31]
	}
	user := string(b[:4]) + "-" + string(b[4:])
	code, err := s.saveFlow(r.Context(), "device", flow{Client: c.ID, Scopes: scopes, UserCode: user, Interval: 5}, loginLifetime)
	if err != nil {
		failure(w, "server_error")
		return
	}
	uri := s.origin + "/oauth/device"
	respond(w, 200, object{"device_code": code, "user_code": user, "verification_uri": uri, "verification_uri_complete": uri + "?user_code=" + user, "expires_in": int(loginLifetime.Seconds()), "interval": 5})
}

func (s *Service) deviceLogin(w http.ResponseWriter, r *http.Request) {
	user := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("user_code")))
	if user == "" {
		s.login(w, r, flow{})
		return
	}
	var data []byte
	var f flow
	err := s.db.QueryRowContext(r.Context(), `SELECT data FROM oauth_codes WHERE kind='device' AND user_code=? AND expires_at>?`, digest(user), time.Now().Unix()).Scan(&data)
	if err != nil || json.Unmarshal(data, &f) != nil {
		failure(w, "invalid_request")
		return
	}
	s.login(w, r, f)
}

func (s *Service) finishDevice(w http.ResponseWriter, r *http.Request, f flow) {
	data, err := json.Marshal(f)
	if err != nil {
		failure(w, "server_error")
		return
	}
	res, err := s.db.ExecContext(r.Context(), `UPDATE oauth_codes SET data=?,user_code=NULL WHERE kind='device' AND user_code=? AND expires_at>?`, data, digest(f.UserCode), time.Now().Unix())
	if err != nil {
		failure(w, "server_error")
		return
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		failure(w, "invalid_request")
		return
	}
	if f.Denied {
		http.Error(w, "Access denied.", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("Device authorized. Return to your terminal."))
}

func (s *Service) pollDevice(ctx context.Context, code, client string) (flow, string) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return flow{}, "server_error"
	}
	defer tx.Rollback()
	var data []byte
	var expiry int64
	var f flow
	err = tx.QueryRowContext(ctx, "SELECT data,expires_at FROM oauth_codes WHERE code_hash=? AND kind='device'", digest(code)).Scan(&data, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return f, "expired_token"
	}
	if err != nil || json.Unmarshal(data, &f) != nil {
		return f, "server_error"
	}
	if f.Client != client {
		return f, "invalid_grant"
	}
	now := time.Now().Unix()
	if expiry <= now {
		return f, "expired_token"
	}
	var problem string
	if f.ID.Subject == "" && !f.Denied {
		problem = "authorization_pending"
		if f.NextPoll > now {
			problem = "slow_down"
			f.Interval += 5
		}
		f.NextPoll = now + f.Interval
		data, err = json.Marshal(f)
		if err == nil {
			_, err = tx.ExecContext(ctx, "UPDATE oauth_codes SET data=? WHERE code_hash=?", data, digest(code))
		}
	} else {
		if f.Denied {
			problem = "access_denied"
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM oauth_codes WHERE code_hash=?", digest(code))
	}
	if err != nil || tx.Commit() != nil {
		return f, "server_error"
	}
	return f, problem
}
