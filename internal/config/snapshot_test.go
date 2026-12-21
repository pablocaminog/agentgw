package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSnapshotLoadedSettings(t *testing.T) {
	master := base64.StdEncoding.EncodeToString(make([]byte, 32))
	t.Setenv("GATEWAY_MASTER_KEY", master)
	t.Setenv("OPENAI_API_KEY", "resolved-canary")
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	const doc = `version: "1"
storage: {path: gateway.db, master_key: "${GATEWAY_MASTER_KEY}"}
auth:
  tokens: [{id: worker, secret: "${OPENAI_API_KEY}", client_id: build, subject: service, scopes: ["config:read"]}]
  idps: [{preset: google_workspace, client_id: web}]
telemetry:
  config_portal: true
  sinks: [{type: http_batch, url: "https://audit.example:8443/resolved-canary", flush_interval: 250ms}]
ai_gateway:
  providers: {edge: {preset: openai}}
  models: {"edge/@cf/vendor/model": {context_window: 4096, quality: {code: 0.9}}}
  routes:
    smart: {targets: [{provider: edge, model: "@cf/vendor/model"}], cache_ttl: 2m}
  pricing: {"edge/@cf/vendor/model": {input: 0.5, output: 1.5}}
  auto: {enabled: true, profiles: {cheap: {cost: 1}}, tiers: {code: ["edge/@cf/vendor/model"]}}
  policies: [{id: build, subjects: [service], budget_usd: 20}]
mcp_portal:
  portals: {dev: {servers: [local], code_mode: offer, max_calls: 7}}
  servers:
    local:
      transport: stdio
      command: resolved-canary
      default_disabled: false
      tools: {list: {read_only: true, cache_ttl: 5s}, change: {status: blocked}}
`
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := Snapshot(c)
	assertSnapshotExcludes(t, s, master, "resolved-canary", filepath.Dir(path))
	auth := s["auth"].(view)
	token := auth["tokens"].([]view)[0]
	idp := auth["idps"].([]view)[0]
	if token["method"] != "service_token" || token["subject"] != "service" || token["scopes"].([]string)[0] != "config:read" {
		t.Error("missing effective token method, subject or configuration reader scope")
	}
	if idp["issuer_origin"] != "https://accounts.google.com" || idp["groups_claim"] != "groups" {
		t.Error("missing effective IdP defaults")
	}
	telemetry := s["telemetry"].(view)
	sink := telemetry["sinks"].([]view)[0]
	if telemetry["config_portal"] != true || sink["payload_storage"] != "metadata_only" || sink["url_origin"] != "https://audit.example:8443" || sink["flush_interval"] != "250ms" {
		t.Error("missing portal setting, inherited storage or sanitized sink settings")
	}
	ai := s["ai_gateway"].(view)
	provider := ai["providers"].(view)["edge"].(view)
	route := ai["routes"].(view)["smart"].(view)
	if provider["base_origin"] != "https://api.openai.com" || provider["api_key_configured"] != true || route["cache_ttl"] != "2m0s" || route["targets"].([]view)[0]["model"] != "@cf/vendor/model" {
		t.Error("provider preset or route not reflected")
	}
	const model = "edge/@cf/vendor/model"
	auto := ai["auto"].(view)
	profiles := auto["profiles"].(view)
	if auto["tiers"].(view)["code"].([]string)[0] != model || profiles["cheap"].(view)["cost"] != 1.0 || profiles["balanced"].(view)["cost"] != autoProfiles["balanced"].Cost {
		t.Error("missing model tier, overridden profile or built-in profile")
	}
	if ai["models"].(view)[model].(view)["context_window"] != 4096 || ai["pricing"].(view)[model].(view)["output"] != 1.5 || ai["policies"].([]view)[0]["budget_usd"] != 20.0 {
		t.Error("missing model, price or budget")
	}
	mcp := s["mcp_portal"].(view)
	portal := mcp["portals"].(view)["dev"].(view)
	tools := mcp["servers"].(view)["local"].(view)["tools"].(view)
	if portal["max_calls"] != 7 || portal["code_mode"] != "offer" || tools["list"].(view)["status"] != "approved" || tools["change"].(view)["status"] != "blocked" {
		t.Error("missing code mode, inherited tool status or explicit override")
	}
}

func TestSnapshotPrivateFields(t *testing.T) {
	const private = "private-canary"
	const email = "person@example.org"
	const issuer = "https://idp.example/private-canary?key=private-canary"
	const endpoint = "https://private-canary:private-canary@[::1]:8080/private-canary?key=private-canary#private-canary"
	qualified := base64.RawURLEncoding.EncodeToString([]byte(issuer)) + ":opaque-subject"
	params := map[string]string{"private-canary-name": private}
	oauth := UpstreamOAuth{ClientID: private, ClientSecret: private, AuthURL: endpoint, TokenURL: endpoint, CallbackURL: endpoint}
	c := Defaults()
	c.Server.CertFile, c.Server.KeyFile, c.Server.ClientCA = private, private, private
	c.Storage = StorageConfig{Path: private, MasterKey: private}
	c.Auth = AuthConfig{
		Tokens:         []Token{{ID: "build", Secret: private, Email: email, AllowedCIDRs: []string{private}}},
		Users:          []User{{Subject: email, Email: email, PasswordHash: private}},
		Clients:        []Client{{ID: "desktop", Secret: private, RedirectURIs: []string{endpoint}}},
		TrustedProxies: []string{private}, MTLS: []Binding{{Match: private}}, IPKeys: []Binding{{Match: private}},
		OIDC: OIDC{Issuer: issuer, ClientID: private, ClientSecret: private, Audience: private, JWKSURL: issuer, RedirectURL: issuer,
			Workloads: []Workload{{ClientID: "bot", ExternalSubject: private, Subject: "runner", Scopes: []string{"ai"}}}},
	}
	c.DLP = DLPConfig{Webhook: endpoint, Patterns: params}
	c.Telemetry.Sinks = []Sink{{Type: "http", Headers: params, URL: endpoint, Path: private}}
	c.AIGateway = AIGatewayConfig{
		Providers: map[string]Provider{"edge": {APIKey: private, BaseURL: endpoint, ExtraHeaders: params, AccountID: private, GatewayID: private,
			Auth: ProviderAuth{CredentialsFile: private, SubjectTokenFile: private, SubjectTokenHeader: private, SubjectTokenEnv: private,
				RoleARN: private, ClientID: private, ClientSecret: private, CertFile: private, KeyFile: private, CAFile: private,
				Audience: private, Issuer: endpoint, JWKSURL: endpoint, TokenURL: endpoint, ExchangeParams: params, OAuth: oauth}}},
		Policies: []AIPolicy{{Subjects: []string{email, qualified}, Webhook: endpoint}},
	}
	c.MCPPortal = MCPPortalConfig{
		Approvals: ApprovalConfig{Contacts: params, SMTP: SMTPConfig{Addr: private, Username: private, Password: private, From: email}},
		Servers: map[string]MCPServer{"docs": {Command: private, Args: []string{private}, EnvAllowlist: []string{private},
			Credential: private, URL: endpoint, Proxy: endpoint, OAuth: oauth, UpstreamIdentity: private,
			Approval: Approval{Mode: "third_party", Email: email},
			Tools:    map[string]Tool{"search": {Identity: IdentityRule{Subjects: []string{"staff", email}, Issuers: []string{issuer}}, CacheTTL: time.Minute}, email: {}, "other@example.org": {}}}},
		Policies: []MCPPolicy{{Expression: private, Groups: []string{email}}},
	}
	c.MCPPortal.Servers[email] = MCPServer{Transport: "stdio", Command: private}
	s := Snapshot(c)
	assertSnapshotExcludes(t, s, private, "@example.org", qualified, "opaque-subject")
	oidc := s["auth"].(view)["oidc"].(view)
	if oidc["name"] != "https://idp.example" || oidc["workloads"].([]view)[0]["subject"] != "runner" {
		t.Error("expected a sanitized issuer-derived name and local workload subject")
	}
	mcp := s["mcp_portal"].(view)
	server := mcp["servers"].(view)["docs"].(view)
	tools := server["tools"].(view)
	search := tools["search"].(view)
	if server["url_origin"] != "https://[::1]:8080" || len(tools) != 3 || search["approval"].(view)["mode"] != "third_party" || search["identity"].(view)["subjects"].([]string)[0] != "staff" {
		t.Error("lost public origin, tools, inherited approval or local selector during redaction")
	}
	if mcp["policies"].([]view)[0]["expression_configured"] != true || s["dlp"].(view)["patterns_count"] != 1 || server["args_count"] != 1 {
		t.Error("missing private setting counts or presence flags")
	}
}

func assertSnapshotExcludes(t *testing.T, s map[string]any, private ...string) {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, value := range private {
		if strings.Contains(text, value) {
			t.Error("private configuration escaped into the snapshot")
		}
	}
}
