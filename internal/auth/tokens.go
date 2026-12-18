package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

var errForbidden = errors.New("credential not permitted for this request")

type TokenStore interface {
	Issue(context.Context, config.Token) (config.Token, error)
	Revoke(context.Context, string) error
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Reconcile removes dropped configuration entries but retains explicit
// revocations, even if an old configuration is subsequently restored.
func (s *Service) Reconcile(ctx context.Context, tokens []config.Token) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM tokens WHERE managed=1 AND revoked_at IS NULL"); err != nil {
		return err
	}
	for _, t := range tokens {
		if t.ID == "" || t.Secret == "" {
			return errors.New("configured token requires id and secret")
		}
		if _, err = issue(ctx, tx, t, true); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Service) Issue(ctx context.Context, t config.Token) (config.Token, error) {
	return issue(ctx, s.db, t, false)
}

func issue(ctx context.Context, db executor, t config.Token, managed bool) (config.Token, error) {
	if t.Subject == "" || len(t.Scopes) == 0 {
		return config.Token{}, errors.New("token subject and scopes required")
	}
	for _, scope := range t.Scopes {
		if scope != "ai" && scope != "mcp" && scope != "admin" {
			return config.Token{}, errors.New("unknown token scope")
		}
	}
	if t.Method == "" {
		t.Method = "api_key"
		if t.ClientID != "" {
			t.Method = "service_token"
		}
	}
	if (t.Method != "api_key" && t.Method != "service_token") || (t.Method == "service_token") != (t.ClientID != "") {
		return config.Token{}, errors.New("service credentials require a client id")
	}
	for _, cidr := range t.AllowedCIDRs {
		if _, err := prefix(cidr); err != nil {
			return config.Token{}, err
		}
	}
	if t.ID == "" {
		t.ID = "tok_" + random(16)
	}
	generated := t.Secret == ""
	if t.Secret == "" {
		prefix := "gw_"
		if slices.Equal(t.Scopes, []string{"mcp"}) {
			prefix = "mcp_"
		}
		t.Secret = prefix + random(32)
	}
	var expiry any
	if !t.ExpiresAt.IsZero() {
		expiry = t.ExpiresAt.Unix()
	}
	groups, err := json.Marshal(t.Groups)
	if err != nil {
		return config.Token{}, err
	}
	res, err := db.ExecContext(ctx, `INSERT INTO tokens(id,secret_hash,subject,email,groups_json,scopes,method,client_id,allowed_cidrs,expires_at,managed)
 VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET secret_hash=excluded.secret_hash,subject=excluded.subject,
 email=excluded.email,groups_json=excluded.groups_json,scopes=excluded.scopes,method=excluded.method,client_id=excluded.client_id,
 allowed_cidrs=excluded.allowed_cidrs,expires_at=excluded.expires_at WHERE tokens.managed=excluded.managed AND NOT ?`, t.ID, digest(t.Secret), t.Subject, t.Email, string(groups), strings.Join(t.Scopes, " "), t.Method, t.ClientID, strings.Join(t.AllowedCIDRs, " "), expiry, managed, generated)
	if err != nil {
		return config.Token{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return config.Token{}, err
	}
	if n == 0 {
		return config.Token{}, errors.New("token id already in use")
	}
	return t, nil
}

func (s *Service) Revoke(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tokens SET revoked_at=COALESCE(revoked_at,?) WHERE id=?`, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *Service) tokenIdentity(ctx context.Context, secret, clientID string, ip netip.Addr) (VerifiedIdentity, error) {
	var id VerifiedIdentity
	var scopes, groups, allowed string
	err := s.db.QueryRowContext(ctx, `SELECT id,subject,email,groups_json,scopes,method,allowed_cidrs FROM tokens
 WHERE secret_hash=? AND client_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, digest(secret), clientID, time.Now().Unix()).Scan(&id.TokenID, &id.Subject, &id.Email, &groups, &scopes, &id.AuthMethod, &allowed)
	if err != nil {
		return VerifiedIdentity{}, err
	}
	if allowed != "" {
		matched := false
		for _, cidr := range strings.Fields(allowed) {
			p, err := prefix(cidr)
			if err != nil {
				return VerifiedIdentity{}, err
			}
			if p.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return VerifiedIdentity{}, errForbidden
		}
	}
	id.Scopes = strings.Fields(scopes)
	if err = json.Unmarshal([]byte(groups), &id.Groups); err != nil {
		return VerifiedIdentity{}, err
	}
	return id, nil
}
