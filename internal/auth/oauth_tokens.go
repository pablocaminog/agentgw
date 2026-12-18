package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	accessLifetime  = 15 * time.Minute
	refreshLifetime = 30 * 24 * time.Hour
)

var validVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func (s *Service) token(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Get("grant_type") == jwtGrant || r.PostForm.Has("client_assertion") || r.PostForm.Has("client_assertion_type") {
		s.workloadToken(w, r)
		return
	}
	c, ok := s.authenticateClient(r)
	if !ok {
		failure(w, "invalid_client")
		return
	}
	ctx := r.Context()
	form := r.PostForm
	grant := form.Get("grant_type")
	if !slices.Contains(c.GrantTypes, grant) {
		failure(w, "unauthorized_client")
		return
	}
	var id VerifiedIdentity
	switch grant {
	case codeGrant:
		f, err := s.consume(ctx, "code", form.Get("code"))
		verifier := form.Get("code_verifier")
		if err != nil || f.Client != c.ID || f.Redirect != form.Get("redirect_uri") || !slices.Contains(c.RedirectURIs, f.Redirect) || !validVerifier.MatchString(verifier) || f.Challenge != oauth2.S256ChallengeFromVerifier(verifier) {
			failure(w, "invalid_grant")
			return
		}
		id = f.ID
	case machineGrant:
		if len(c.secretHash) == 0 {
			failure(w, "unauthorized_client")
			return
		}
		id = VerifiedIdentity{Subject: c.Subject, Scopes: requested(form.Get("scope"), c.Scopes)}
		if id.Subject == "" {
			id.Subject = c.ID
		}
	case deviceGrant:
		f, problem := s.pollDevice(ctx, form.Get("device_code"), c.ID)
		if problem != "" {
			failure(w, problem)
			return
		}
		id = f.ID
	case refreshGrant:
		s.rotate(w, r, c)
		return
	default:
		failure(w, "unsupported_grant_type")
		return
	}
	if !allowed(id.Scopes, c.Scopes) || !allowed(id.Scopes, planeScopes) {
		failure(w, "invalid_scope")
		return
	}
	var refreshUntil int64
	if grant != machineGrant && slices.Contains(c.GrantTypes, refreshGrant) {
		refreshUntil = time.Now().Add(refreshLifetime).Unix()
	}
	response, err := mint(ctx, s.db, c.ID, id, random(24), refreshUntil)
	if err != nil {
		failure(w, "server_error")
		return
	}
	respond(w, 200, response)
}

func mint(ctx context.Context, db executor, client string, id VerifiedIdentity, family string, refreshUntil int64) (object, error) {
	access := "at_" + random(32)
	id.AuthMethod = "oauth2"
	id.TokenID = "oauth_" + family
	data, err := json.Marshal(id)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expiry := now.Add(accessLifetime).Unix()
	response := object{"access_token": access, "expires_in": int(accessLifetime.Seconds()), "scope": strings.Join(id.Scopes, " "), "token_type": "Bearer"}
	var hashed []byte
	if refreshUntil > 0 {
		refresh := "rt_" + random(32)
		hashed = digest(refresh)
		response["refresh_token"] = refresh
	} else {
		refreshUntil = expiry
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE refresh_expires_at<=? AND expires_at<=?`, now.Unix(), now.Unix()); err != nil {
		return nil, err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO oauth_tokens(access_hash,refresh_hash,family,client_id,identity_json,expires_at,refresh_expires_at) VALUES(?,?,?,?,?,?,?)`, digest(access), hashed, family, client, data, expiry, refreshUntil)
	return response, err
}

func (s *Service) accessIdentity(ctx context.Context, token string) (VerifiedIdentity, error) {
	var data []byte
	var id VerifiedIdentity
	err := s.db.QueryRowContext(ctx, "SELECT identity_json FROM oauth_tokens WHERE access_hash=? AND revoked_at IS NULL AND expires_at>?", digest(token), time.Now().Unix()).Scan(&data)
	if err == nil {
		err = json.Unmarshal(data, &id)
	}
	return id, err
}

func revokeFamily(ctx context.Context, db executor, family string) error {
	_, err := db.ExecContext(ctx, "UPDATE oauth_tokens SET revoked_at=? WHERE family=? AND revoked_at IS NULL", time.Now().Unix(), family)
	return err
}

func (s *Service) rotate(w http.ResponseWriter, r *http.Request, c client) {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		failure(w, "server_error")
		return
	}
	defer tx.Rollback()
	var data []byte
	var family string
	var expiry int64
	var revoked sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT family,identity_json,refresh_expires_at,revoked_at FROM oauth_tokens WHERE refresh_hash=? AND client_id=?`, digest(r.PostForm.Get("refresh_token")), c.ID).Scan(&family, &data, &expiry, &revoked)
	if err != nil || expiry <= time.Now().Unix() {
		failure(w, "invalid_grant")
		return
	}
	if revoked.Valid {
		// Replay of a rotated token invalidates the entire chain, including the
		// newest access token. Retain the spent hashes until family expiry.
		if revokeFamily(ctx, tx, family) != nil || tx.Commit() != nil {
			failure(w, "server_error")
			return
		}
		failure(w, "invalid_grant")
		return
	}
	var id VerifiedIdentity
	if json.Unmarshal(data, &id) != nil {
		failure(w, "server_error")
		return
	}
	scopes := requested(r.PostForm.Get("scope"), id.Scopes)
	if !allowed(scopes, id.Scopes) || !allowed(scopes, c.Scopes) || !allowed(scopes, planeScopes) {
		failure(w, "invalid_scope")
		return
	}
	id.Scopes = scopes
	if revokeFamily(ctx, tx, family) != nil {
		failure(w, "server_error")
		return
	}
	response, err := mint(ctx, tx, c.ID, id, family, expiry)
	if err != nil || tx.Commit() != nil {
		failure(w, "server_error")
		return
	}
	respond(w, 200, response)
}

func (s *Service) revokeGrant(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticateClient(r)
	if !ok {
		failure(w, "invalid_client")
		return
	}
	hash := digest(r.PostForm.Get("token"))
	_, err := s.db.ExecContext(r.Context(), `UPDATE oauth_tokens SET revoked_at=? WHERE family IN
 (SELECT family FROM oauth_tokens WHERE client_id=? AND (access_hash=? OR refresh_hash=?))`, time.Now().Unix(), c.ID, hash, hash)
	if err != nil {
		failure(w, "server_error")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) introspect(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticateClient(r)
	if !ok || len(c.secretHash) == 0 {
		failure(w, "invalid_client")
		return
	}
	hash := digest(r.PostForm.Get("token"))
	var data []byte
	var expiry int64
	var id VerifiedIdentity
	err := s.db.QueryRowContext(r.Context(), `SELECT identity_json,CASE WHEN access_hash=? THEN expires_at ELSE refresh_expires_at END
 FROM oauth_tokens WHERE client_id=? AND (access_hash=? OR refresh_hash=?) AND revoked_at IS NULL`, hash, c.ID, hash, hash).Scan(&data, &expiry)
	if err != nil || expiry <= time.Now().Unix() || json.Unmarshal(data, &id) != nil {
		respond(w, 200, object{"active": false})
		return
	}
	respond(w, 200, object{"active": true, "client_id": c.ID, "sub": id.Subject, "exp": expiry, "scope": strings.Join(id.Scopes, " "), "token_type": "Bearer"})
}
