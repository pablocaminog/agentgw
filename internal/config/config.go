package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func Defaults() Config {
	return Config{Version: "1", Server: ServerConfig{Listen: ":8080", AdminListen: "127.0.0.1:8081", Origin: "http://localhost:8080"}, Storage: StorageConfig{Path: "gateway.db", MasterKey: "${GATEWAY_MASTER_KEY}", CacheSize: 256}, DLP: DLPConfig{Action: "block", Window: 128}, Telemetry: TelemetryConfig{Format: "json", PayloadStorage: "metadata_only", RetentionDays: 30}, MCPPortal: MCPPortalConfig{SyncInterval: 5 * time.Minute}, AdminMCP: AdminMCPConfig{Enabled: true}}
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	// Decoder type errors can contain user-supplied secrets. Never forward them.
	if err = dec.Decode(&c); err != nil {
		return Config{}, errors.New("invalid configuration: check YAML syntax, duplicate keys, field names and types")
	}
	if dec.Decode(new(any)) != io.EOF {
		return Config{}, errors.New("expected one configuration document")
	}
	var doc any
	if err = yaml.Unmarshal(data, &doc); err != nil {
		return Config{}, errors.New("invalid configuration document")
	}
	if err = checkSchema(doc); err != nil {
		return Config{}, err
	}
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.Storage.Path, &c.Server.CertFile, &c.Server.KeyFile, &c.Server.ClientCA} {
		if *p != "" && *p != ":memory:" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	for name, p := range c.AIGateway.Providers {
		for _, path := range []*string{&p.Auth.CertFile, &p.Auth.KeyFile, &p.Auth.CAFile, &p.Auth.CredentialsFile, &p.Auth.SubjectTokenFile} {
			if *path != "" && !filepath.IsAbs(*path) {
				*path = filepath.Join(dir, *path)
			}
		}
		c.AIGateway.Providers[name] = p
	}
	if err = c.resolve(); err != nil {
		return Config{}, err
	}
	return c, c.Validate()
}

var envRef = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

func resolve(p *string) error {
	if key := envRef.FindStringSubmatch(*p); key != nil {
		*p = os.Getenv(key[1])
		if *p == "" {
			return fmt.Errorf("missing secret environment variable %s", key[1])
		}
	} else if strings.HasPrefix(*p, "file://") {
		u, err := url.Parse(*p)
		if err != nil || u.Host != "" || !filepath.IsAbs(u.Path) {
			return errors.New("expected absolute file secret reference")
		}
		data, err := os.ReadFile(u.Path)
		if err != nil {
			return errors.New("cannot read secret file")
		}
		*p = strings.TrimRight(string(data), "\r\n")
		if *p == "" {
			return errors.New("empty secret file")
		}
	} else if strings.HasPrefix(*p, "${") {
		return errors.New("invalid environment secret reference")
	}
	return nil
}
func (c *Config) resolve() error {
	refs := []*string{&c.Storage.MasterKey, &c.Auth.OIDC.ClientSecret, &c.MCPPortal.Approvals.SMTP.Password}
	for i := range c.Auth.IDPs {
		refs = append(refs, &c.Auth.IDPs[i].ClientSecret)
	}
	for i := range c.Auth.Tokens {
		refs = append(refs, &c.Auth.Tokens[i].Secret)
	}
	for i := range c.Auth.Clients {
		refs = append(refs, &c.Auth.Clients[i].Secret)
	}
	for i := range c.Auth.Users {
		refs = append(refs, &c.Auth.Users[i].PasswordHash)
	}
	for _, p := range refs {
		if err := resolve(p); err != nil {
			return err
		}
	}
	for k, v := range c.AIGateway.Providers {
		if err := v.applyPreset(); err != nil {
			return fmt.Errorf("provider %q: %w", k, err)
		}
		for _, value := range []*string{&v.APIKey, &v.Auth.ClientSecret, &v.Auth.OAuth.ClientSecret} {
			if err := resolve(value); err != nil {
				return err
			}
		}
		for header, value := range v.ExtraHeaders {
			if err := resolve(&value); err != nil {
				return err
			}
			v.ExtraHeaders[header] = value
		}
		c.AIGateway.Providers[k] = v
	}
	for k, v := range c.MCPPortal.Servers {
		for _, p := range []*string{&v.Credential, &v.OAuth.ClientSecret} {
			if err := resolve(p); err != nil {
				return err
			}
		}
		c.MCPPortal.Servers[k] = v
	}
	for _, s := range c.Telemetry.Sinks {
		for k, v := range s.Headers {
			if err := resolve(&v); err != nil {
				return err
			}
			s.Headers[k] = v
		}
	}
	return nil
}
func validURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && u.User == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Fragment == ""
}

// ValidTokenScope applies to gateway-managed credentials, not OAuth grants.
func ValidTokenScope(scope string) bool {
	return scope == "ai" || scope == "mcp" || scope == "admin" || scope == "config:read"
}

func (c Config) Validate() error {
	if c.Version != "1" {
		return errors.New("version must be '1'")
	}
	if b, e := base64.StdEncoding.DecodeString(c.Storage.MasterKey); e != nil || len(b) != 32 {
		return errors.New("master_key must be a base64-encoded 32-byte key")
	}
	if c.Storage.Path == "" || c.Storage.CacheSize < 0 {
		return errors.New("invalid storage settings")
	}
	s := c.Server
	host, _, err := net.SplitHostPort(s.AdminListen)
	if err != nil {
		return errors.New("invalid admin_listen")
	}
	if _, _, err := net.SplitHostPort(s.Listen); err != nil || !validURL(s.Origin) {
		return errors.New("invalid data listener or origin")
	}
	if (s.CertFile == "") != (s.KeyFile == "") || s.ClientCA != "" && s.CertFile == "" || (s.RequireClientCert || len(c.Auth.MTLS) > 0) && s.ClientCA == "" {
		return errors.New("TLS needs a certificate/key pair and mTLS needs client_ca")
	}
	admin := false
	ids := map[string]bool{}
	for _, t := range c.Auth.Tokens {
		if t.ID == "" || ids[t.ID] || t.Subject == "" || t.Secret == "" || len(t.Scopes) == 0 {
			return errors.New("tokens need unique id, secret, subject and scopes")
		}
		ids[t.ID] = true
		for _, scope := range t.Scopes {
			if !ValidTokenScope(scope) {
				return errors.New("unknown token scope")
			}
		}
		if t.Method != "" && t.Method != "api_key" && t.Method != "service_token" || t.Method == "service_token" && t.ClientID == "" || t.Method == "api_key" && t.ClientID != "" {
			return errors.New("invalid token method or client ID")
		}
		if slices.Contains(t.Scopes, "admin") {
			admin = true
		}
		for _, cidr := range t.AllowedCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return errors.New("invalid allowed_cidrs")
			}
		}
	}
	if host != "localhost" && !net.ParseIP(host).IsLoopback() && (!admin || s.CertFile == "") {
		return errors.New("public admin listener requires TLS and an admin credential")
	}
	for _, p := range c.Auth.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			return errors.New("invalid trusted proxy CIDR")
		}
	}
	for _, b := range c.Auth.IPKeys {
		if _, err := netip.ParsePrefix(b.Match); err != nil {
			return errors.New("invalid IP binding")
		}
	}
	if _, err := c.Auth.IdentityProviders(); err != nil {
		return err
	}
	if c.DLP.Window < 0 || c.DLP.Webhook != "" && !validURL(c.DLP.Webhook) {
		return errors.New("invalid DLP settings")
	}
	for _, pattern := range c.DLP.Patterns {
		if _, err := regexp.Compile(pattern); err != nil || pattern == "" {
			return errors.New("invalid DLP pattern")
		}
	}
	if c.Telemetry.RetentionDays < 0 {
		return errors.New("invalid retention_days")
	}
	for _, sink := range c.Telemetry.Sinks {
		network := sink.Type == "http" || sink.Type == "http_batch" || sink.Type == "otlp_http"
		if sink.Retries < 0 || sink.Retries > 5 || sink.FlushInterval < 0 || sink.FlushInterval > time.Minute || sink.BatchSize < 0 || sink.BatchSize > 1000 || sink.MaxBytes < 0 || sink.Type == "jsonl_file" && sink.Path == "" || network && !validURL(sink.URL) || !network && (sink.Retries != 0 || sink.FlushInterval != 0) || sink.Type == "http" && (sink.BatchSize > 1 || sink.FlushInterval != 0) {
			return errors.New("invalid telemetry sink")
		}
	}
	if err := c.AIGateway.validate(); err != nil {
		return err
	}
	if err := c.MCPPortal.validate(); err != nil {
		return err
	}
	return c.MCPPortal.ValidateApprovals(c.Server.Origin)
}
func (a AIGatewayConfig) validate() error {
	if err := a.validateAuto(); err != nil {
		return err
	}
	for k, p := range a.Providers {
		if err := p.validateHeaders(); err != nil {
			return fmt.Errorf("provider %q: %w", k, err)
		}
		if err := p.validateProviderAuth(); err != nil {
			return fmt.Errorf("provider %q: %w", k, err)
		}
		if p.Type != "openai" && p.Type != "anthropic" && p.Type != "gemini" {
			return fmt.Errorf("provider %q requires a supported type or preset", k)
		}
		if k == "" || !validURL(p.BaseURL) || p.AuthMode == "byok" && p.APIKey == "" {
			return fmt.Errorf("provider %q needs base_url and a key for BYOK", k)
		}
	}
	ids := map[string]bool{}
	for _, p := range a.Policies {
		if p.ID == "" || ids[p.ID] || p.RPM < 0 || p.TPM < 0 || p.BudgetUSD < 0 || p.Window < 0 || p.Webhook != "" && !validURL(p.Webhook) {
			return errors.New("invalid AI policy or duplicate id")
		}
		ids[p.ID] = true
		for _, f := range p.Alerts {
			if f <= 0 || f > 1 {
				return errors.New("alert thresholds must be fractions in (0,1]")
			}
		}
		for _, name := range p.Providers {
			if _, ok := a.Providers[name]; !ok {
				return fmt.Errorf("unknown policy provider %q", name)
			}
		}
	}
	for _, price := range a.Pricing {
		if price.Input < 0 || price.Output < 0 {
			return errors.New("invalid pricing")
		}
	}
	for key := range a.Models {
		provider, model, _ := strings.Cut(key, "/")
		if err := a.Providers[provider].validateModel(model); err != nil {
			return err
		}
	}
	for alias, r := range a.Routes {
		if alias == "" || len(r.Targets) == 0 || r.CacheTTL < 0 || r.Retries < 0 || r.Retries > 10 {
			return errors.New("invalid route")
		}
		for _, t := range r.Targets {
			if err := a.Providers[t.Provider].validateModel(t.Model); err != nil {
				return err
			}
			if _, ok := a.Providers[t.Provider]; !ok || t.Model == "" || t.Weight < 0 {
				return fmt.Errorf("invalid target in route %q", alias)
			}
			// Routes shared by identities can have different eligible subsets. No target may be unreachable for every policy.
			allowed := len(a.Policies) == 0
			for _, p := range a.Policies {
				if len(p.Providers) == 0 || slices.Contains(p.Providers, t.Provider) {
					allowed = true
					break
				}
			}
			if !allowed {
				return fmt.Errorf("route %q target %q not in allowed providers", alias, t.Provider)
			}
		}
	}
	return nil
}
func (m MCPPortalConfig) validate() error {
	if m.SyncInterval < 0 {
		return errors.New("invalid sync_interval")
	}
	for id, p := range m.Portals {
		if id == "" || p.Timeout < 0 || p.MaxCalls < 0 {
			return errors.New("invalid portal")
		}
		for _, name := range p.Servers {
			if _, ok := m.Servers[name]; !ok {
				return fmt.Errorf("unknown MCP server %q", name)
			}
		}
	}
	for id, s := range m.Servers {
		if id == "" || s.Transport == "stdio" && s.Command == "" || s.Transport != "stdio" && !validURL(s.URL) || s.Proxy != "" && !validURL(s.Proxy) {
			return fmt.Errorf("invalid MCP server %q", id)
		}
		if s.RequirePerUser && s.AuthMode != "per_user_oauth" {
			return errors.New("per-user server cannot use shared credentials")
		}
		if s.Transport == "stdio" && s.AuthMode != "" && s.AuthMode != "none" {
			return errors.New("stdio does not use HTTP credentials")
		}
		if s.AuthMode == "per_user_oauth" {
			o := s.OAuth
			if o.ClientID == "" || !validURL(o.AuthURL) || !validURL(o.TokenURL) || !validURL(o.CallbackURL) || s.Credential != "" {
				return errors.New("per_user_oauth needs client_id, auth_url, token_url and callback_url without shared credentials")
			}
		}
		if (s.AuthMode == "service_token" || s.AuthMode == "admin_credential") && s.Credential == "" {
			return errors.New("missing MCP credential")
		}
		for _, t := range s.Tools {
			if t.CacheTTL < 0 || t.CacheTTL > 0 && !t.ReadOnly {
				return errors.New("only read-only tools can be cached")
			}
		}
	}
	return nil
}
