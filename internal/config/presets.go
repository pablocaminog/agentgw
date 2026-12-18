package config

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
)

type providerPreset struct {
	kind, baseURL, keyEnv string
	headers               map[string]string
}

var providerPresets = map[string]providerPreset{
	"openai":     {"openai", "https://api.openai.com/v1", "OPENAI_API_KEY", nil},
	"anthropic":  {"anthropic", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY", map[string]string{"Anthropic-Version": "2023-06-01"}},
	"gemini":     {"gemini", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY", nil},
	"xai":        {"openai", "https://api.x.ai/v1", "XAI_API_KEY", nil},
	"deepseek":   {"openai", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY", nil},
	"openrouter": {"openai", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", map[string]string{"X-Openrouter-Title": "Agent Gateway"}},
	"vercel":     {"openai", "https://ai-gateway.vercel.sh/v1", "AI_GATEWAY_API_KEY", nil},
	"cloudflare": {"openai", "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1", "CLOUDFLARE_API_TOKEN", map[string]string{"Cf-Aig-Gateway-Id": "{gateway_id}"}},
	"bedrock":    {"openai", "https://bedrock-runtime.{region}.amazonaws.com/openai/v1", "AWS_BEARER_TOKEN_BEDROCK", nil},
}

// Presets returns the default API key environment variable for each preset.
func Presets() map[string]string {
	keys := make(map[string]string, len(providerPresets))
	for name, preset := range providerPresets {
		keys[name] = preset.keyEnv
	}
	return keys
}

// ResolvePreset expands provider defaults without reading secrets. This lets the
// CLI validate a provider block without writing credentials back to disk.
func ResolvePreset(p Provider) (Provider, error) {
	if p.Preset == "" {
		return p, nil
	}
	d, ok := providerPresets[p.Preset]
	if !ok {
		return Provider{}, fmt.Errorf("unknown provider preset %q", p.Preset)
	}
	if p.Type == "" {
		p.Type = d.kind
	}
	if p.BaseURL == "" {
		p.BaseURL = d.baseURL
	}
	if p.Region == "" {
		p.Region = p.Auth.Region
	}
	var err error
	if p.BaseURL, err = p.expandTemplate(p.BaseURL); err != nil {
		return Provider{}, err
	}
	if p.APIKey == "" {
		switch p.Mode() {
		case "standard", "api_key", "byok":
			p.APIKey = "${" + d.keyEnv + "}"
		}
	}
	if len(d.headers)+len(p.ExtraHeaders) > 0 {
		headers := make(map[string]string, len(d.headers)+len(p.ExtraHeaders))
		for name, value := range p.ExtraHeaders {
			name = http.CanonicalHeaderKey(name)
			if _, exists := headers[name]; exists {
				return Provider{}, fmt.Errorf("duplicate extra_headers field %q", name)
			}
			// A reference is a single opaque value, never a template.
			if !strings.HasPrefix(value, "${") && !strings.HasPrefix(value, "file://") {
				if value, err = p.expandTemplate(value); err != nil {
					return Provider{}, err
				}
			}
			headers[name] = value
		}
		for name, value := range d.headers {
			if _, explicit := headers[name]; explicit || name == "Cf-Aig-Gateway-Id" && p.GatewayID == "" {
				continue
			}
			if headers[name], err = p.expandTemplate(value); err != nil {
				return Provider{}, err
			}
		}
		p.ExtraHeaders = headers
	}
	return p, nil
}

var (
	regionID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	presetID = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

func (p Provider) expandTemplate(s string) (string, error) {
	for _, field := range [...]struct {
		name, value string
		valid       *regexp.Regexp
	}{
		{"region", p.Region, regionID},
		{"account_id", p.AccountID, presetID},
		{"gateway_id", p.GatewayID, presetID},
	} {
		placeholder := "{" + field.name + "}"
		if !strings.Contains(s, placeholder) {
			continue
		}
		if field.value == "" {
			return "", fmt.Errorf("preset %s requires %s", p.Preset, field.name)
		}
		if !field.valid.MatchString(field.value) {
			return "", fmt.Errorf("invalid %s for preset %s", field.name, p.Preset)
		}
		s = strings.ReplaceAll(s, placeholder, field.value)
	}
	return s, nil
}

func (p *Provider) applyPreset() error {
	resolved, err := ResolvePreset(*p)
	if err != nil {
		return err
	}
	// Only implicit references are optional at load time. Explicit ${ENV}
	// references still pass through normal, mandatory secret resolution.
	if p.APIKey == "" && resolved.APIKey != "" && os.Getenv(providerPresets[p.Preset].keyEnv) == "" {
		resolved.APIKey = ""
	}
	*p = resolved
	return nil
}

var (
	headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	badHeader  = regexp.MustCompile(`[\x00-\x08\x0a-\x1f\x7f]`)
)

func (p Provider) validateHeaders() error {
	seen := make(map[string]bool, len(p.ExtraHeaders))
	for name, value := range p.ExtraHeaders {
		if !headerName.MatchString(name) || badHeader.MatchString(value) {
			return errors.New("invalid extra_headers name or value")
		}
		name = http.CanonicalHeaderKey(name)
		if strings.EqualFold(name, p.Auth.SubjectTokenHeader) || strings.HasPrefix(name, "Cf-Access-") {
			return fmt.Errorf("extra_headers cannot override %s", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate extra_headers field %q", name)
		}
		seen[name] = true
		switch name {
		case "Host", "Content-Length", "Connection", "Proxy-Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
			"Authorization", "Proxy-Authorization", "Proxy-Authenticate", "Www-Authenticate", "Cookie", "Api-Key", "X-Api-Key", "X-Goog-Api-Key",
			"Cf-Aig-Authorization", "X-Gateway-Upstream-Key", "X-Gateway-Upstream-Token", "X-Service-Client-Id", "X-Service-Client-Secret",
			"X-Amz-Security-Token", "X-Vercel-Oidc-Token":
			return fmt.Errorf("extra_headers cannot override %s", name)
		}
	}
	return nil
}
