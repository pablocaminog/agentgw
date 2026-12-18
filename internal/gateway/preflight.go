package gateway

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
)

// The reserved row prevents a mistyped master key from replacing a working
// provider credential while making existing user grants unreadable.
func checkVault(ctx context.Context, v auth.VaultStore, init bool) error {
	const marker = "gateway-v1"
	raw, err := v.Get(ctx, "", "master-key")
	if errors.Is(err, sql.ErrNoRows) {
		if init {
			return v.Put(ctx, "", "master-key", []byte(marker))
		}
		return nil
	}
	if err != nil || string(raw) != marker {
		return errors.New("vault master key does not match database")
	}
	return nil
}

// Preflight performs network discovery in a disposable catalog. Running doctor
// against an edited file must not issue its tokens or approve pending tools.
func Preflight(ctx context.Context, c config.Config) (map[string]bool, error) {
	db, err := sqlite.Open(c.Storage.Path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	key, err := base64.StdEncoding.DecodeString(c.Storage.MasterKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	vault, err := auth.NewVault(db, key)
	if err != nil {
		return nil, err
	}
	c.Storage.Path = ":memory:"
	c.Telemetry = config.TelemetryConfig{}
	r, err := Open(c)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.diagnose(ctx, db, vault)
}
func (r *Runtime) diagnose(ctx context.Context, db *sql.DB, vault auth.VaultStore) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var result string
	checks := map[string]bool{"database": db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&result) == nil && result == "ok", "authentication": r.auth.Doctor(ctx) == nil, "mcp": r.Sync(ctx) == nil, "vault": checkVault(ctx, vault, false) == nil}
	r.models.DoctorPresets(ctx, checks)
	for _, ok := range checks {
		if !ok {
			return checks, errors.New("preflight checks failed")
		}
	}
	return checks, nil
}
