package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// TokenInfo intentionally has no credential, hash or email field.
type TokenInfo struct {
	ID        string     `json:"id"`
	Subject   string     `json:"subject"`
	Groups    []string   `json:"groups"`
	Scopes    []string   `json:"scopes"`
	Method    string     `json:"method"`
	Managed   bool       `json:"managed"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func (s *Service) ListTokens(ctx context.Context) ([]TokenInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,subject,groups_json,scopes,method,managed,expires_at,revoked_at FROM tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenInfo{}
	for rows.Next() {
		var t TokenInfo
		var groups, scopes string
		var expires, revoked sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Subject, &groups, &scopes, &t.Method, &t.Managed, &expires, &revoked); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(groups), &t.Groups); err != nil {
			return nil, err
		}
		if t.Groups == nil {
			t.Groups = []string{}
		}
		t.Scopes = strings.Fields(scopes)
		if expires.Valid {
			v := time.Unix(expires.Int64, 0).UTC()
			t.ExpiresAt = &v
		}
		if revoked.Valid {
			v := time.Unix(revoked.Int64, 0).UTC()
			t.RevokedAt = &v
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
