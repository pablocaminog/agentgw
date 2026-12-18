package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

const (
	deviceGrant  = "urn:ietf:params:oauth:grant-type:device_code"
	codeGrant    = "authorization_code"
	refreshGrant = "refresh_token"
	machineGrant = "client_credentials"
)

var planeScopes = []string{"ai", "mcp"}

func dataScopes(scopes []string) []string {
	var out []string
	for _, scope := range scopes {
		if slices.Contains(planeScopes, scope) {
			out = append(out, scope)
		}
	}
	return out
}

func allowed(scopes, granted []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, scope := range scopes {
		if !slices.Contains(granted, scope) {
			return false
		}
	}
	return true
}

func requested(value string, defaults []string) []string {
	if value == "" {
		return defaults
	}
	return strings.Fields(value)
}

type object = map[string]any

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func failure(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	switch code {
	case "invalid_client":
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
	case "server_error":
		status = http.StatusInternalServerError
	}
	respond(w, status, object{"error": code})
}

func endpoint(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if r.URL.Path != "/oauth/register" {
				if err := r.ParseForm(); err != nil {
					failure(w, "invalid_request")
					return
				}
				for _, v := range r.PostForm {
					if len(v) != 1 {
						failure(w, "invalid_request")
						return
					}
				}
			}
		}
		h(w, r)
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/{path...}", s.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.metadata)
	mux.HandleFunc("POST /oauth/register", endpoint(s.registerClient))
	mux.HandleFunc("GET /oauth/authorize", endpoint(s.authorize))
	mux.HandleFunc("POST /oauth/authorize", endpoint(s.consent))
	mux.HandleFunc("GET /oauth/oidc/callback", endpoint(s.federatedCallback))
	mux.HandleFunc("POST /oauth/device/code", endpoint(s.deviceCode))
	mux.HandleFunc("GET /oauth/device", endpoint(s.deviceLogin))
	mux.HandleFunc("GET /oauth/login.css", loginCSS)
	mux.HandleFunc("POST /oauth/token", endpoint(s.token))
	mux.HandleFunc("POST /oauth/revoke", endpoint(s.revokeGrant))
	mux.HandleFunc("POST /oauth/introspect", endpoint(s.introspect))
	mux.Handle("GET /oauth/mcp/{server}/authorize", s.Middleware("mcp", endpoint(s.brokerAuthorize)))
	mux.HandleFunc("GET /oauth/mcp/{server}/callback", endpoint(s.brokerCallback))
	mux.Handle("GET /oauth/ai/{server}/authorize", s.Middleware("ai", endpoint(s.brokerAuthorize)))
	mux.HandleFunc("GET /oauth/ai/{server}/callback", endpoint(s.brokerCallback))
}

func (s *Service) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	resource := s.origin
	if p := r.PathValue("path"); p != "" {
		resource += "/" + p
	}
	respond(w, 200, object{"resource": resource, "authorization_servers": []string{s.origin}, "scopes_supported": planeScopes, "bearer_methods_supported": []string{"header"}})
}

func (s *Service) metadata(w http.ResponseWriter, r *http.Request) {
	base := s.origin + "/oauth/"
	grants := []string{codeGrant, refreshGrant, machineGrant, deviceGrant}
	methods := []string{"none", "client_secret_basic", "client_secret_post"}
	for _, p := range s.idps {
		if len(p.cfg.Workloads) > 0 {
			grants = append(grants, jwtGrant)
			methods = append(methods, "private_key_jwt")
			break
		}
	}
	respond(w, 200, object{"issuer": s.origin, "authorization_endpoint": base + "authorize", "registration_endpoint": base + "register", "token_endpoint": base + "token", "device_authorization_endpoint": base + "device/code", "revocation_endpoint": base + "revoke", "introspection_endpoint": base + "introspect", "scopes_supported": planeScopes, "response_types_supported": []string{"code"}, "grant_types_supported": grants, "code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": methods})
}

type client struct {
	config.Client
	method     string
	secretHash []byte
}

func validRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || strings.Contains(raw, "#") {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Hostname() != ""
	case "http":
		return u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()
	default:
		return strings.Contains(u.Scheme, ".") && u.Path != ""
	}
}

func storeClient(ctx context.Context, db executor, c config.Client, method string, dynamic bool) error {
	if c.ID == "" || !allowed(c.Scopes, planeScopes) {
		return errors.New("OAuth client needs an id and data-plane scopes")
	}
	if slices.Contains(c.GrantTypes, machineGrant) && (dynamic || c.Secret == "") {
		return errors.New("machine grant requires a configured client secret")
	}
	if slices.Contains(c.GrantTypes, codeGrant) && len(c.RedirectURIs) == 0 {
		return errors.New("authorization code requires redirect URI")
	}
	for _, uri := range c.RedirectURIs {
		if !validRedirect(uri) {
			return errors.New("invalid redirect URI")
		}
	}
	var hash []byte
	if c.Secret != "" {
		hash = digest(c.Secret)
	}
	redirects, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO oauth_clients(client_id,client_secret_hash,redirect_uris,grant_types,scopes,subject,auth_method,dynamic) VALUES(?,?,?,?,?,?,?,?)`, c.ID, hash, string(redirects), strings.Join(c.GrantTypes, " "), strings.Join(c.Scopes, " "), c.Subject, method, dynamic)
	return err
}

func (s *Service) configureClients() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM oauth_clients WHERE dynamic=0"); err != nil {
		return err
	}
	for _, c := range s.cfg.Clients {
		if len(c.GrantTypes) == 0 {
			c.GrantTypes = []string{codeGrant, refreshGrant}
		}
		method := "none"
		if c.Secret != "" {
			method = "configured"
		}
		if err = storeClient(context.Background(), tx, c, method, false); err != nil {
			return err
		}
	}
	for _, p := range s.idps {
		for _, w := range p.cfg.Workloads {
			c := config.Client{ID: w.ClientID, Subject: w.Subject, GrantTypes: []string{jwtGrant}, Scopes: w.Scopes}
			if err = storeClient(context.Background(), tx, c, "workload", false); err != nil {
				return err
			}
		}
	}
	// A deleted configured client must not leave any usable grants behind.
	if _, err = tx.Exec("DELETE FROM oauth_tokens WHERE client_id NOT IN (SELECT client_id FROM oauth_clients)"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) registerClient(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Redirects []string `json:"redirect_uris"`
		Grants    []string `json:"grant_types"`
		Responses []string `json:"response_types"`
		Scope     string   `json:"scope"`
		Method    string   `json:"token_endpoint_auth_method"`
	}
	decoder := json.NewDecoder(r.Body)
	if decoder.Decode(&v) != nil || decoder.Decode(new(any)) != io.EOF {
		failure(w, "invalid_client_metadata")
		return
	}
	if len(v.Grants) == 0 {
		v.Grants = []string{codeGrant, refreshGrant}
	}
	if v.Method == "" {
		v.Method = "client_secret_basic"
	}
	c := config.Client{ID: "dcr_" + random(24), RedirectURIs: v.Redirects, GrantTypes: v.Grants, Scopes: requested(v.Scope, planeScopes)}
	if !allowed(v.Grants, []string{codeGrant, refreshGrant, deviceGrant}) || !allowed(c.Scopes, planeScopes) || (len(v.Responses) > 0 && !slices.Equal(v.Responses, []string{"code"})) {
		failure(w, "invalid_client_metadata")
		return
	}
	if slices.Contains(v.Grants, codeGrant) && len(v.Redirects) == 0 {
		failure(w, "invalid_redirect_uri")
		return
	}
	for _, uri := range v.Redirects {
		if !validRedirect(uri) {
			failure(w, "invalid_redirect_uri")
			return
		}
	}
	response := object{"client_id": c.ID, "client_id_issued_at": time.Now().Unix(), "redirect_uris": v.Redirects, "grant_types": v.Grants, "scope": strings.Join(c.Scopes, " "), "token_endpoint_auth_method": v.Method}
	if slices.Contains(v.Grants, codeGrant) {
		response["response_types"] = []string{"code"}
	}
	switch v.Method {
	case "client_secret_basic", "client_secret_post":
		c.Secret = random(32)
		response["client_secret"] = c.Secret
		response["client_secret_expires_at"] = 0
	case "none":
	default:
		failure(w, "invalid_client_metadata")
		return
	}
	if err := storeClient(r.Context(), s.db, c, v.Method, true); err != nil {
		failure(w, "server_error")
		return
	}
	respond(w, http.StatusCreated, response)
}

func (s *Service) lookup(ctx context.Context, id string) (client, error) {
	var c client
	var grants, redirects, scopes string
	err := s.db.QueryRowContext(ctx, `SELECT client_secret_hash,redirect_uris,grant_types,scopes,subject,auth_method FROM oauth_clients WHERE client_id=?`, id).Scan(&c.secretHash, &redirects, &grants, &scopes, &c.Subject, &c.method)
	if err != nil {
		return c, err
	}
	c.ID = id
	c.GrantTypes = strings.Fields(grants)
	c.Scopes = strings.Fields(scopes)
	err = json.Unmarshal([]byte(redirects), &c.RedirectURIs)
	return c, err
}

func (s *Service) authenticateClient(r *http.Request) (client, bool) {
	form := r.PostForm
	id, secret, basic := r.BasicAuth()
	if basic {
		if form.Has("client_secret") || (form.Has("client_id") && form.Get("client_id") != id) {
			return client{}, false
		}
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		if r.Header.Get("Authorization") != "" {
			return client{}, false
		}
		id = form.Get("client_id")
		secret = form.Get("client_secret")
	}
	c, err := s.lookup(r.Context(), id)
	if err != nil {
		return client{}, false
	}
	if c.method == "workload" {
		return client{}, false
	}
	if c.method == "none" {
		return c, !basic && secret == ""
	}
	if (basic && c.method == "client_secret_post") || (!basic && c.method == "client_secret_basic") {
		return client{}, false
	}
	return c, subtle.ConstantTimeCompare(c.secretHash, digest(secret)) == 1
}
