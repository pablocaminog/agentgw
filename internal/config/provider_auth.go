package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ProviderAuth is distinct from inbound gateway authentication. Secrets are
// resolved before validating; workload assertions are read at request time.
type ProviderAuth struct {
	Mode               string            `yaml:"mode" json:"mode" jsonschema:"enum=api_key,enum=passthrough,enum=oauth_passthrough,enum=per_user_oauth,enum=oidc_exchange,enum=aws_sigv4,enum=gcp_adc,enum=vercel_oidc,enum=mtls"`
	Region             string            `yaml:"region,omitempty" json:"region,omitempty"`
	RoleARN            string            `yaml:"role_arn,omitempty" json:"role_arn,omitempty"`
	CredentialsFile    string            `yaml:"credentials_file,omitempty" json:"credentials_file,omitempty"`
	Audience           string            `yaml:"audience,omitempty" json:"audience,omitempty"`
	Issuer             string            `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	JWKSURL            string            `yaml:"jwks_url,omitempty" json:"jwks_url,omitempty"`
	TokenURL           string            `yaml:"token_url,omitempty" json:"token_url,omitempty"`
	ClientID           string            `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecret       string            `yaml:"client_secret,omitempty" json:"client_secret,omitempty"`
	SubjectTokenEnv    string            `yaml:"subject_token_env,omitempty" json:"subject_token_env,omitempty"`
	SubjectTokenFile   string            `yaml:"subject_token_file,omitempty" json:"subject_token_file,omitempty"`
	SubjectTokenHeader string            `yaml:"subject_token_header,omitempty" json:"subject_token_header,omitempty"`
	CertFile           string            `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`
	KeyFile            string            `yaml:"key_file,omitempty" json:"key_file,omitempty"`
	CAFile             string            `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`
	Scopes             []string          `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	OAuth              UpstreamOAuth     `yaml:"oauth,omitempty" json:"oauth,omitempty"`
	ExchangeParams     map[string]string `yaml:"exchange_params,omitempty" json:"exchange_params,omitempty"`
}

func (p Provider) Mode() string {
	if p.Auth.Mode != "" {
		return p.Auth.Mode
	}
	if p.AuthMode != "" {
		return p.AuthMode
	}
	return "standard"
}
func (p Provider) validateModel(model string) error {
	if p.Preset == "cloudflare" && strings.HasPrefix(model, "@cf/") && p.GatewayID == "" {
		return errors.New("Cloudflare Workers AI requires gateway_id")
	}
	return nil
}
func secureEndpoint(raw string) bool {
	if !validURL(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	return u.Scheme == "https" || u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()
}
func (p Provider) validateProviderAuth() error {
	a := p.Auth
	if a.Mode == "" {
		return nil
	}
	if p.AuthMode != "" {
		return errors.New("choose auth.mode or auth_mode, not both")
	}
	if a.Mode != "api_key" && p.APIKey != "" {
		return errors.New("api_key conflicts with provider auth mode")
	}
	if a.Mode != "api_key" && a.Mode != "passthrough" && !secureEndpoint(p.BaseURL) {
		return errors.New("upstream authentication requires HTTPS or loopback")
	}
	for _, u := range []string{a.JWKSURL, a.TokenURL, a.Issuer} {
		if u != "" && !secureEndpoint(u) {
			return errors.New("authentication URLs require HTTPS or loopback")
		}
	}
	count := 0
	for _, s := range []string{a.SubjectTokenEnv, a.SubjectTokenFile, a.SubjectTokenHeader} {
		if s != "" {
			count++
		}
	}
	if count > 1 {
		return errors.New("choose a single subject token source")
	}
	if count > 0 && a.Mode != "oidc_exchange" && a.Mode != "vercel_oidc" && a.Mode != "oauth_passthrough" {
		return errors.New("this mode does not use subject tokens")
	}
	if a.Mode == "oauth_passthrough" && (a.SubjectTokenEnv != "" || a.SubjectTokenFile != "") {
		return errors.New("oauth_passthrough requires a request header source")
	}
	if a.ClientSecret != "" && a.ClientID == "" {
		return errors.New("client_secret requires client_id")
	}
	if a.SubjectTokenHeader != "" && (!strings.HasPrefix(strings.ToLower(a.SubjectTokenHeader), "x-") || strings.EqualFold(a.SubjectTokenHeader, "X-Api-Key") || strings.EqualFold(a.SubjectTokenHeader, "X-Goog-Api-Key")) {
		return errors.New("use a separate X- header for workload assertions")
	}
	switch a.Mode {
	case "api_key":
		if p.APIKey == "" {
			return errors.New("api_key mode requires api_key or preset environment key")
		}
	case "passthrough":
	case "mtls":
		if a.CertFile == "" || a.KeyFile == "" || !strings.HasPrefix(p.BaseURL, "https://") {
			return errors.New("mtls requires HTTPS, cert_file and key_file")
		}
	case "per_user_oauth":
		o := a.OAuth
		if o.ClientID == "" || !secureEndpoint(o.AuthURL) || !secureEndpoint(o.TokenURL) || !secureEndpoint(o.CallbackURL) {
			return errors.New("per_user_oauth requires oauth.client_id and authorization, token and callback URLs")
		}
	case "vercel_oidc", "oauth_passthrough":
		if a.Issuer == "" || a.Audience == "" {
			return errors.New("signed token forwarding requires issuer and audience")
		}
		if a.Mode == "oauth_passthrough" && len(a.Scopes) == 0 {
			return errors.New("oauth_passthrough requires scopes")
		}
		for _, s := range a.Scopes {
			if len(strings.Fields(s)) != 1 || strings.TrimSpace(s) != s {
				return errors.New("invalid OAuth scope")
			}
		}
	case "aws_sigv4":
		if p.Region == "" && a.Region == "" {
			return errors.New("aws_sigv4 requires region")
		}
	case "gcp_adc":
	case "oidc_exchange":
		if count != 1 {
			return errors.New("oidc_exchange requires one subject token source")
		}
		var fields []string
		switch {
		case p.Preset == "bedrock":
			if a.RoleARN == "" || a.Region == "" && p.Region == "" {
				return errors.New("Bedrock exchange requires role_arn and region")
			}
		case p.Type == "gemini":
			if a.Audience == "" {
				return errors.New("Google WIF requires audience")
			}
		case p.Preset == "openai":
			fields = []string{"identity_provider_id", "service_account_id"}
		case p.Preset == "anthropic":
			fields = []string{"federation_rule_id", "organization_id"}
		case p.Preset == "openrouter":
			if a.ExchangeParams["resource"] == "" {
				fields = []string{"federation_policy_id"}
			}
		case p.Preset == "vercel":
			if a.ClientID == "" {
				return errors.New("Vercel exchange requires client_id")
			}
			fields = []string{"team_id_or_slug"}
		default:
			if a.TokenURL == "" {
				return errors.New("oidc_exchange requires token_url")
			}
		}
		for _, field := range fields {
			if a.ExchangeParams[field] == "" {
				return fmt.Errorf("missing exchange_params.%s", field)
			}
		}
	default:
		return errors.New("unsupported provider authentication mode")
	}
	return nil
}
