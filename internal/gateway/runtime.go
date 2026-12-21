// Package gateway wires two independent authorization planes to shared stores.
package gateway

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"

	"github.com/pablocaminog/agentgw/internal/admin"
	"github.com/pablocaminog/agentgw/internal/aigw"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/mcpportal"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/storage"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type Runtime struct {
	Data, Admin http.Handler
	Control     *admin.Server
	Verify      func(context.Context) (any, error)
	Stores      storage.Stores
	db          *sql.DB
	auth        *auth.Service
	models      *aigw.Handler
	portal      *mcpportal.Server
	audit       *telemetry.Recorder
}

func Open(c config.Config) (*Runtime, error) {
	db, err := sqlite.Open(c.Storage.Path)
	if err != nil {
		return nil, err
	}
	r := &Runtime{db: db}
	if err = r.setup(c); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}
func (r *Runtime) setup(c config.Config) error {
	key, err := base64.StdEncoding.DecodeString(c.Storage.MasterKey)
	if err != nil {
		return errors.New("invalid master key")
	}
	defer clear(key)
	v, err := auth.NewVault(r.db, key)
	if err != nil {
		return err
	}
	if err = checkVault(context.Background(), v, true); err != nil {
		return err
	}
	p, err := policy.New(r.db, c)
	if err != nil {
		return err
	}
	scanner, err := dlp.New(c.DLP)
	if err != nil {
		return err
	}
	s, err := auth.New(r.db, c, v)
	if err != nil {
		return err
	}
	r.auth = s
	ctx := context.Background()
	// Capture credential presence before moving BYOK material into the vault.
	settings := config.Snapshot(c)
	c.AIGateway.Providers = maps.Clone(c.AIGateway.Providers)
	for name, provider := range c.AIGateway.Providers {
		if provider.AuthMode == "byok" && provider.APIKey != "" {
			if err = v.Put(ctx, "provider", name, []byte(provider.APIKey)); err != nil {
				return err
			}
			provider.APIKey = ""
			c.AIGateway.Providers[name] = provider
		}
	}
	r.audit, err = telemetry.New(r.db, c.Telemetry)
	if err != nil {
		return err
	}
	responses := cache.New(r.db, c.Storage.CacheSize)
	models, err := aigw.New(c, v, p, scanner, r.audit, responses)
	if err != nil {
		return err
	}
	models.SetAuthService(s)
	r.models = models
	r.portal, err = mcpportal.New(r.db, c, s, p, scanner, r.audit, responses)
	if err != nil {
		return err
	}
	if err = s.Reconcile(ctx, c.Auth.Tokens); err != nil {
		return err
	}
	r.Stores = storage.Stores{Tokens: s, Vault: v, Budgets: p, Catalog: r.portal, Cache: responses, Audit: r.audit}
	data, control := http.NewServeMux(), http.NewServeMux()
	for _, mux := range []*http.ServeMux{data, control} {
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, req *http.Request) {
			if r.db.PingContext(req.Context()) != nil {
				http.Error(w, "unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
		})
	}
	s.Register(data)
	r.portal.RegisterApprovals(data)
	ai := s.Middleware("ai", models)
	mcp := s.Middleware("mcp", r.portal)
	for _, path := range []string{"/v1/", "/v1beta/", "/gw/"} {
		data.Handle(path, ai)
	}
	for _, path := range []string{"/mcp", "/portals/", "/sse", "/message"} {
		data.Handle(path, mcp)
	}
	r.Control = admin.New(s, r.portal, p, r.audit, r.Doctor, func(ctx context.Context) (any, error) {
		if r.Verify == nil {
			return nil, errors.New("acceptance runner not configured")
		}
		return r.Verify(ctx)
	})
	r.Control.SetSettings(settings)
	control.Handle("GET /admin/v1/config", s.Middleware("config:read", r.Control))
	if c.Telemetry.ConfigPortal {
		admin.MountConfigPortal(control)
	}
	protected := s.Middleware("admin", r.Control)
	control.Handle("/admin/v1/", protected)
	if c.AdminMCP.Enabled {
		control.Handle("/admin/mcp", protected)
	}
	if c.Telemetry.Dashboard {
		admin.MountDashboard(control)
	}
	r.Data = r.audit.DataMiddleware(data)
	r.Admin = telemetry.Middleware(control)
	return nil
}
func (r *Runtime) Sync(ctx context.Context) error { return r.portal.Sync(ctx) }
func (r *Runtime) Doctor(ctx context.Context) (any, error) {
	return r.diagnose(ctx, r.db, r.Stores.Vault)
}
func (r *Runtime) Close() error {
	var err error
	if r.models != nil {
		r.models.CloseIdleConnections()
	}
	if r.portal != nil {
		err = r.portal.Close()
	}
	if r.audit != nil {
		err = errors.Join(err, r.audit.Close())
	}
	return errors.Join(err, r.db.Close())
}
