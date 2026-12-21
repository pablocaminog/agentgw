package config

import "time"

type Config struct {
	Version   string          `yaml:"version" json:"version" jsonschema:"enum=1"`
	Server    ServerConfig    `yaml:"server,omitempty" json:"server,omitempty"`
	Storage   StorageConfig   `yaml:"storage" json:"storage"`
	Auth      AuthConfig      `yaml:"auth,omitempty" json:"auth,omitempty"`
	DLP       DLPConfig       `yaml:"dlp,omitempty" json:"dlp,omitempty"`
	Telemetry TelemetryConfig `yaml:"telemetry,omitempty" json:"telemetry,omitempty"`
	AIGateway AIGatewayConfig `yaml:"ai_gateway,omitempty" json:"ai_gateway,omitempty"`
	MCPPortal MCPPortalConfig `yaml:"mcp_portal,omitempty" json:"mcp_portal,omitempty"`
	AdminMCP  AdminMCPConfig  `yaml:"admin_mcp,omitempty" json:"admin_mcp,omitempty"`
}

type ServerConfig struct {
	Listen            string `yaml:"listen,omitempty" json:"listen,omitempty"`
	AdminListen       string `yaml:"admin_listen,omitempty" json:"admin_listen,omitempty"`
	Origin            string `yaml:"origin,omitempty" json:"origin,omitempty"`
	CertFile          string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`
	KeyFile           string `yaml:"key_file,omitempty" json:"key_file,omitempty"`
	ClientCA          string `yaml:"client_ca,omitempty" json:"client_ca,omitempty"`
	RequireClientCert bool   `yaml:"require_client_cert,omitempty" json:"require_client_cert,omitempty"`
}

type StorageConfig struct {
	Path      string `yaml:"path" json:"path"`
	MasterKey string `yaml:"master_key" json:"master_key"`
	CacheSize int    `yaml:"cache_size,omitempty" json:"cache_size,omitempty"`
}

type AdminMCPConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

type AuthConfig struct {
	Tokens         []Token   `yaml:"tokens,omitempty" json:"tokens,omitempty"`
	Users          []User    `yaml:"users,omitempty" json:"users,omitempty"`
	Clients        []Client  `yaml:"clients,omitempty" json:"clients,omitempty"`
	OIDC           OIDC      `yaml:"oidc,omitempty" json:"oidc,omitempty"`
	IDPs           []OIDC    `yaml:"idps,omitempty" json:"idps,omitempty"`
	AllowQueryKey  bool      `yaml:"allow_query_key,omitempty" json:"allow_query_key,omitempty"`
	TrustedProxies []string  `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
	IPKeys         []Binding `yaml:"ip_keys,omitempty" json:"ip_keys,omitempty"`
	MTLS           []Binding `yaml:"mtls,omitempty" json:"mtls,omitempty"`
}

type Token struct {
	ID           string    `yaml:"id" json:"id"`
	Secret       string    `yaml:"secret" json:"secret"`
	Subject      string    `yaml:"subject" json:"subject"`
	Email        string    `yaml:"email,omitempty" json:"email,omitempty"`
	ClientID     string    `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	Method       string    `yaml:"method,omitempty" json:"method,omitempty"`
	Groups       []string  `yaml:"groups,omitempty" json:"groups,omitempty"`
	Scopes       []string  `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	AllowedCIDRs []string  `yaml:"allowed_cidrs,omitempty" json:"allowed_cidrs,omitempty"`
	ExpiresAt    time.Time `yaml:"expires_at,omitempty" json:"expires_at,omitempty,omitzero"`
}

type User struct {
	Subject      string   `yaml:"subject" json:"subject"`
	Email        string   `yaml:"email,omitempty" json:"email,omitempty"`
	PasswordHash string   `yaml:"password_hash" json:"password_hash"`
	Groups       []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

type Client struct {
	ID           string   `yaml:"id" json:"id"`
	Secret       string   `yaml:"secret,omitempty" json:"secret,omitempty"`
	Subject      string   `yaml:"subject,omitempty" json:"subject,omitempty"`
	RedirectURIs []string `yaml:"redirect_uris,omitempty" json:"redirect_uris,omitempty"`
	GrantTypes   []string `yaml:"grant_types,omitempty" json:"grant_types,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

type OIDC struct {
	Name         string     `yaml:"name,omitempty" json:"name,omitempty"`
	Preset       string     `yaml:"preset,omitempty" json:"preset,omitempty" jsonschema:"enum=okta,enum=google_workspace"`
	GroupsClaim  string     `yaml:"groups_claim,omitempty" json:"groups_claim,omitempty"`
	EmailClaim   string     `yaml:"email_claim,omitempty" json:"email_claim,omitempty"`
	HostedDomain string     `yaml:"hosted_domain,omitempty" json:"hosted_domain,omitempty"`
	Workloads    []Workload `yaml:"workloads,omitempty" json:"workloads,omitempty"`
	Issuer       string     `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	Audience     string     `yaml:"audience,omitempty" json:"audience,omitempty"`
	JWKSURL      string     `yaml:"jwks_url,omitempty" json:"jwks_url,omitempty"`
	ClientID     string     `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecret string     `yaml:"client_secret,omitempty" json:"client_secret,omitempty"`
	RedirectURL  string     `yaml:"redirect_url,omitempty" json:"redirect_url,omitempty"`
	Scopes       []string   `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

type Binding struct {
	Match   string   `yaml:"match" json:"match"`
	Subject string   `yaml:"subject" json:"subject"`
	Groups  []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Scopes  []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

type DLPConfig struct {
	Enabled         bool              `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	PromptInjection bool              `yaml:"prompt_injection,omitempty" json:"prompt_injection,omitempty"`
	Action          string            `yaml:"action,omitempty" json:"action,omitempty" jsonschema:"enum=block,enum=redact,enum=flag"`
	Webhook         string            `yaml:"webhook,omitempty" json:"webhook,omitempty"`
	Patterns        map[string]string `yaml:"patterns,omitempty" json:"patterns,omitempty"`
	Window          int               `yaml:"window,omitempty" json:"window,omitempty"`
}

type TelemetryConfig struct {
	ConfigPortal   bool   `yaml:"config_portal,omitempty" json:"config_portal,omitempty"`
	Dashboard      bool   `yaml:"dashboard,omitempty" json:"dashboard,omitempty"`
	Format         string `yaml:"format,omitempty" json:"format,omitempty"`
	PayloadStorage string `yaml:"payload_storage,omitempty" json:"payload_storage,omitempty" jsonschema:"enum=none,enum=metadata_only,enum=full"`
	RetentionDays  int    `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
	Sinks          []Sink `yaml:"sinks,omitempty" json:"sinks,omitempty"`
}

type Sink struct {
	Retries        int               `yaml:"retries,omitempty" json:"retries,omitempty"`
	FlushInterval  time.Duration     `yaml:"flush_interval,omitempty" json:"flush_interval,omitempty"`
	Type           string            `yaml:"type" json:"type" jsonschema:"enum=stdout,enum=jsonl_file,enum=http,enum=http_batch,enum=otlp_http"`
	URL            string            `yaml:"url,omitempty" json:"url,omitempty"`
	Path           string            `yaml:"path,omitempty" json:"path,omitempty"`
	PayloadStorage string            `yaml:"payload_storage,omitempty" json:"payload_storage,omitempty" jsonschema:"enum=none,enum=metadata_only,enum=full"`
	MaxBytes       int64             `yaml:"max_bytes,omitempty" json:"max_bytes,omitempty"`
	BatchSize      int               `yaml:"batch_size,omitempty" json:"batch_size,omitempty"`
	Headers        map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

type AIGatewayConfig struct {
	Models    map[string]Model    `yaml:"models,omitempty" json:"models,omitempty"`
	Auto      AutoConfig          `yaml:"auto,omitempty" json:"auto,omitempty"`
	Providers map[string]Provider `yaml:"providers,omitempty" json:"providers,omitempty"`
	Routes    map[string]Route    `yaml:"routes,omitempty" json:"routes,omitempty"`
	Policies  []AIPolicy          `yaml:"policies,omitempty" json:"policies,omitempty"`
	Pricing   map[string]Price    `yaml:"pricing,omitempty" json:"pricing,omitempty"`
}

type Provider struct {
	Preset       string            `yaml:"preset,omitempty" json:"preset,omitempty" jsonschema:"enum=openai,enum=anthropic,enum=gemini,enum=xai,enum=deepseek,enum=openrouter,enum=vercel,enum=cloudflare,enum=bedrock"`
	Region       string            `yaml:"region,omitempty" json:"region,omitempty"`
	AccountID    string            `yaml:"account_id,omitempty" json:"account_id,omitempty"`
	GatewayID    string            `yaml:"gateway_id,omitempty" json:"gateway_id,omitempty"`
	ExtraHeaders map[string]string `yaml:"extra_headers,omitempty" json:"extra_headers,omitempty"`
	Auth         ProviderAuth      `yaml:"auth,omitempty" json:"auth,omitempty"`
	Type         string            `yaml:"type,omitempty" json:"type,omitempty" jsonschema:"enum=openai,enum=anthropic,enum=gemini"`
	BaseURL      string            `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	AuthMode     string            `yaml:"auth_mode,omitempty" json:"auth_mode,omitempty" jsonschema:"enum=byok,enum=standard,enum=passthrough"`
	APIKey       string            `yaml:"api_key,omitempty" json:"api_key,omitempty"`
}

type Route struct {
	Targets  []Target      `yaml:"targets" json:"targets"`
	CacheTTL time.Duration `yaml:"cache_ttl,omitempty" json:"cache_ttl,omitempty"`
	Retries  int           `yaml:"retries,omitempty" json:"retries,omitempty"`
	Gateways []string      `yaml:"gateways,omitempty" json:"gateways,omitempty"`
}

type Target struct {
	Provider string `yaml:"provider" json:"provider"`
	Model    string `yaml:"model" json:"model"`
	Priority int    `yaml:"priority,omitempty" json:"priority,omitempty"`
	Weight   int    `yaml:"weight,omitempty" json:"weight,omitempty"`
}

type Price struct {
	Input  float64 `yaml:"input,omitempty" json:"input,omitempty"`
	Output float64 `yaml:"output,omitempty" json:"output,omitempty"`
}

type AIPolicy struct {
	ID        string        `yaml:"id" json:"id"`
	Subjects  []string      `yaml:"subjects,omitempty" json:"subjects,omitempty"`
	Groups    []string      `yaml:"groups,omitempty" json:"groups,omitempty"`
	Tokens    []string      `yaml:"tokens,omitempty" json:"tokens,omitempty"`
	Providers []string      `yaml:"providers,omitempty" json:"providers,omitempty"`
	Models    []string      `yaml:"models,omitempty" json:"models,omitempty"`
	RPM       int           `yaml:"rpm,omitempty" json:"rpm,omitempty"`
	TPM       int           `yaml:"tpm,omitempty" json:"tpm,omitempty"`
	BudgetUSD float64       `yaml:"budget_usd,omitempty" json:"budget_usd,omitempty"`
	Window    time.Duration `yaml:"window,omitempty" json:"window,omitempty"`
	Alerts    []float64     `yaml:"alerts,omitempty" json:"alerts,omitempty"`
	Webhook   string        `yaml:"webhook,omitempty" json:"webhook,omitempty"`
}

type MCPPortalConfig struct {
	Approvals    ApprovalConfig       `yaml:"approvals,omitempty" json:"approvals,omitempty"`
	Portals      map[string]Portal    `yaml:"portals,omitempty" json:"portals,omitempty"`
	Servers      map[string]MCPServer `yaml:"servers,omitempty" json:"servers,omitempty"`
	Policies     []MCPPolicy          `yaml:"policies,omitempty" json:"policies,omitempty"`
	SyncInterval time.Duration        `yaml:"sync_interval,omitempty" json:"sync_interval,omitempty"`
}

type Portal struct {
	Identity IdentityRule  `yaml:"identity,omitempty" json:"identity,omitempty"`
	Servers  []string      `yaml:"servers" json:"servers"`
	CodeMode string        `yaml:"code_mode,omitempty" json:"code_mode,omitempty" jsonschema:"enum=disabled,enum=offer,enum=default,enum=required"`
	Timeout  time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	MaxCalls int           `yaml:"max_calls,omitempty" json:"max_calls,omitempty"`
}

type MCPServer struct {
	Identity         IdentityRule    `yaml:"identity,omitempty" json:"identity,omitempty"`
	Approval         Approval        `yaml:"approval,omitempty" json:"approval,omitempty"`
	Transport        string          `yaml:"transport" json:"transport" jsonschema:"enum=stdio,enum=streamable_http,enum=sse"`
	URL              string          `yaml:"url,omitempty" json:"url,omitempty"`
	Command          string          `yaml:"command,omitempty" json:"command,omitempty"`
	Prefix           string          `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	AuthMode         string          `yaml:"auth_mode,omitempty" json:"auth_mode,omitempty" jsonschema:"enum=none,enum=per_user_oauth,enum=admin_credential,enum=service_token"`
	Credential       string          `yaml:"credential,omitempty" json:"credential,omitempty"`
	UpstreamIdentity string          `yaml:"upstream_identity,omitempty" json:"upstream_identity,omitempty"`
	Proxy            string          `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	Args             []string        `yaml:"args,omitempty" json:"args,omitempty"`
	EnvAllowlist     []string        `yaml:"env_allowlist,omitempty" json:"env_allowlist,omitempty"`
	DefaultDisabled  *bool           `yaml:"default_disabled,omitempty" json:"default_disabled,omitempty"`
	RequirePerUser   bool            `yaml:"require_per_user,omitempty" json:"require_per_user,omitempty"`
	OAuth            UpstreamOAuth   `yaml:"oauth,omitempty" json:"oauth,omitempty"`
	Tools            map[string]Tool `yaml:"tools,omitempty" json:"tools,omitempty"`
}

type UpstreamOAuth struct {
	ClientID     string   `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecret string   `yaml:"client_secret,omitempty" json:"client_secret,omitempty"`
	AuthURL      string   `yaml:"auth_url,omitempty" json:"auth_url,omitempty"`
	TokenURL     string   `yaml:"token_url,omitempty" json:"token_url,omitempty"`
	CallbackURL  string   `yaml:"callback_url,omitempty" json:"callback_url,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

type Tool struct {
	Identity IdentityRule  `yaml:"identity,omitempty" json:"identity,omitempty"`
	Approval Approval      `yaml:"approval,omitempty" json:"approval,omitempty"`
	Alias    string        `yaml:"alias,omitempty" json:"alias,omitempty"`
	Status   string        `yaml:"status,omitempty" json:"status,omitempty" jsonschema:"enum=disabled,enum=approved,enum=blocked"`
	ReadOnly bool          `yaml:"read_only,omitempty" json:"read_only,omitempty"`
	CacheTTL time.Duration `yaml:"cache_ttl,omitempty" json:"cache_ttl,omitempty"`
}

type MCPPolicy struct {
	Subjects   []string `yaml:"subjects,omitempty" json:"subjects,omitempty"`
	Groups     []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Tokens     []string `yaml:"tokens,omitempty" json:"tokens,omitempty"`
	Portals    []string `yaml:"portals,omitempty" json:"portals,omitempty"`
	Servers    []string `yaml:"servers,omitempty" json:"servers,omitempty"`
	Tools      []string `yaml:"tools,omitempty" json:"tools,omitempty"`
	Expression string   `yaml:"expression,omitempty" json:"expression,omitempty"`
}
