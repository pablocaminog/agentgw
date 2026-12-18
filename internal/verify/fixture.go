package verify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/gateway"
)

type fixture struct {
	options Options
	close   func()
}

func configuredFixture(ctx context.Context, configure func(*config.Config)) (fixture, error) {
	opts := Options{Token: randomID(), OtherToken: randomID(), BudgetToken: randomID(), AdminToken: randomID()}
	credential := randomID()
	llm := httptest.NewServer(MockLLM())
	tools := MockMCP()
	mcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tools.ServeHTTP(w, req)
	}))
	cfg := fixtureConfig(opts, llm.URL, mcp.URL, credential)
	if configure != nil {
		configure(&cfg)
	}
	runtime, err := gateway.Open(cfg)
	if err != nil {
		llm.Close()
		mcp.Close()
		return fixture{}, err
	}
	data := httptest.NewServer(runtime.Data)
	admin := httptest.NewServer(runtime.Admin)
	opts.Target, opts.AdminURL = data.URL, admin.URL
	f := fixture{options: opts, close: func() {
		data.Close()
		admin.Close()
		runtime.Close()
		mcp.Close()
		llm.Close()
	}}
	// Sync all servers only in our own ephemeral database. Live deployments
	// must supply a synced catalog; global reconciliation is not a probe.
	api := endpoint{admin.URL, admin.Client()}
	if _, err := api.request(ctx, "POST", "/admin/v1/catalog/sync", opts.AdminToken, object{}, 200); err != nil {
		f.close()
		return fixture{}, err
	}
	return f, nil
}

func fixtureConfig(o Options, llm, mcp, credential string) config.Config {
	var key [32]byte
	rand.Read(key[:])
	disabled := true
	provider := config.Provider{Type: "openai", BaseURL: llm, AuthMode: "standard"}
	return config.Config{
		Version: "1",
		Storage: config.StorageConfig{Path: ":memory:", MasterKey: base64.StdEncoding.EncodeToString(key[:]), CacheSize: 16},
		Auth: config.AuthConfig{Tokens: []config.Token{
			{ID: "admin", Secret: o.AdminToken, Subject: "verify-admin", Scopes: []string{"admin"}},
			{ID: "user", Secret: o.Token, Subject: "verify-user", Scopes: []string{"ai", "mcp"}},
			{ID: "other", Secret: o.OtherToken, Subject: "verify-other", Scopes: []string{"mcp"}},
			{ID: "budget", Secret: o.BudgetToken, Subject: "verify-budget", Scopes: []string{"ai"}},
		}},
		DLP:       config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"acceptance": canary}, Window: 128},
		Telemetry: config.TelemetryConfig{PayloadStorage: "metadata_only"},
		AIGateway: config.AIGatewayConfig{
			Providers: map[string]config.Provider{"verify-primary": provider, "verify-backup": provider},
			Routes: map[string]config.Route{
				"verify-allowed":  {Targets: []config.Target{{Provider: "verify-primary", Model: "verify-ok"}}},
				"verify-denied":   {Targets: []config.Target{{Provider: "verify-primary", Model: "verify-forbidden"}}},
				"verify-fallback": {Targets: []config.Target{{Provider: "verify-primary", Model: "verify-fail"}, {Provider: "verify-backup", Model: "verify-ok", Priority: 1}}},
			},
			Policies: []config.AIPolicy{
				{ID: "allow", Subjects: []string{"verify-user", "verify-recovery"}, Providers: []string{"verify-primary", "verify-backup"}, Models: []string{"verify-allowed", "verify-fallback"}},
				{ID: "budget", Subjects: []string{"verify-budget"}, Providers: []string{"verify-primary"}, Models: []string{"verify-allowed"}, BudgetUSD: 0.000001, Window: time.Hour},
			},
			Pricing: map[string]config.Price{"verify-primary/verify-ok": {Input: 10, Output: 20}},
		},
		MCPPortal: config.MCPPortalConfig{
			Portals: map[string]config.Portal{"default": {Servers: []string{"verify"}, CodeMode: "disabled"}},
			Servers: map[string]config.MCPServer{"verify": {
				Transport: "streamable_http", URL: mcp + "/mcp", AuthMode: "service_token", Credential: credential, UpstreamIdentity: "verify-service", DefaultDisabled: &disabled,
				Tools: map[string]config.Tool{"verify_public": {Status: "approved", ReadOnly: true}, "verify_private": {Status: "approved", ReadOnly: true}},
			}},
			Policies: []config.MCPPolicy{
				{Subjects: []string{"verify-user"}, Portals: []string{"default"}, Servers: []string{"verify"}, Tools: []string{"verify_public", "verify_private", pending}},
				{Subjects: []string{"verify-other"}, Portals: []string{"default"}, Servers: []string{"verify"}, Tools: []string{"verify_public"}},
			},
		},
	}
}
