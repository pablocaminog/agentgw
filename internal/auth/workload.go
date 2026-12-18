package auth

import (
	"net/http"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

const (
	jwtGrant  = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	jwtClient = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Workload bindings are distinct from dynamically registered clients. Both
// assertion profiles require a signed token for this exact token endpoint.
func (s *Service) workloadToken(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	clientID := f.Get("client_id")
	if f.Has("client_secret") || r.Header.Get("Authorization") != "" || clientID == "" {
		failure(w, "invalid_client")
		return
	}
	raw, problem := f.Get("assertion"), "invalid_grant"
	clientAuth := f.Get("grant_type") == machineGrant
	switch {
	case clientAuth && f.Get("client_assertion_type") == jwtClient && !f.Has("assertion"):
		raw, problem = f.Get("client_assertion"), "invalid_client"
	case f.Get("grant_type") == jwtGrant && !f.Has("client_assertion") && !f.Has("client_assertion_type"):
	default:
		failure(w, "invalid_request")
		return
	}
	p := s.issuerFor(raw)
	if p == nil {
		failure(w, problem)
		return
	}
	var binding *config.Workload
	for i := range p.cfg.Workloads {
		if p.cfg.Workloads[i].ClientID == clientID {
			binding = &p.cfg.Workloads[i]
			break
		}
	}
	if binding == nil {
		failure(w, problem)
		return
	}
	ctx := r.Context()
	token, err := p.verify(ctx, raw, s.origin+"/oauth/token")
	if err != nil || token.Subject != binding.ExternalSubject || clientAuth && token.Subject != clientID {
		failure(w, problem)
		return
	}
	var c struct {
		ID  string `json:"jti"`
		NBF int64  `json:"nbf"`
		HD  string `json:"hd"`
	}
	now := time.Now().Unix()
	if token.Claims(&c) != nil || c.ID == "" || c.NBF > now || token.Expiry.Unix() <= now || p.cfg.HostedDomain != "" && p.cfg.HostedDomain != c.HD {
		failure(w, problem)
		return
	}
	scopes := requested(f.Get("scope"), binding.Scopes)
	if !allowed(scopes, binding.Scopes) || !allowed(scopes, planeScopes) {
		failure(w, "invalid_scope")
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, "server_error")
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM oauth_codes WHERE expires_at<=?`, now); err != nil {
		failure(w, "server_error")
		return
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO oauth_codes(code_hash,kind,data,expires_at) VALUES(?,'assertion',x'',?) ON CONFLICT(code_hash) DO NOTHING`, digest(token.Issuer+"\x00"+c.ID), token.Expiry.Unix())
	if err != nil {
		failure(w, "server_error")
		return
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		failure(w, problem)
		return
	}
	id := VerifiedIdentity{Issuer: token.Issuer, Subject: binding.Subject, Groups: binding.Groups, Scopes: scopes}
	response, err := mint(ctx, tx, clientID, id, random(24), 0)
	if err != nil || tx.Commit() != nil {
		failure(w, "server_error")
		return
	}
	respond(w, http.StatusOK, response)
}
