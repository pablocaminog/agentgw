package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Model describes a concrete provider/model, not an alias. Capabilities are opt-in.
type Model struct {
	Capabilities  []string           `yaml:"capabilities,omitempty" json:"capabilities,omitempty"`
	ContextWindow int                `yaml:"context_window" json:"context_window" jsonschema:"minimum=1"`
	Local         bool               `yaml:"local,omitempty" json:"local,omitempty"`
	Quality       map[string]float64 `yaml:"quality,omitempty" json:"quality,omitempty"`
}

type AutoConfig struct {
	Enabled           bool                   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	DefaultProfile    string                 `yaml:"default_profile,omitempty" json:"default_profile,omitempty"`
	Profiles          map[string]AutoProfile `yaml:"profiles,omitempty" json:"profiles,omitempty"`
	Tiers             map[string][]string    `yaml:"tiers,omitempty" json:"tiers,omitempty"`
	BudgetDowngradeAt float64                `yaml:"budget_downgrade_at,omitempty" json:"budget_downgrade_at,omitempty"`
	Health            AutoHealth             `yaml:"health,omitempty" json:"health,omitempty"`
	Classifier        AutoClassifier         `yaml:"classifier,omitempty" json:"classifier,omitempty"`
	Retries           int                    `yaml:"retries,omitempty" json:"retries,omitempty"`
	CacheTTL          time.Duration          `yaml:"cache_ttl,omitempty" json:"cache_ttl,omitempty"`
}

type AutoProfile struct {
	Cost       float64 `yaml:"cost,omitempty" json:"cost,omitempty"`
	Latency    float64 `yaml:"latency,omitempty" json:"latency,omitempty"`
	Quality    float64 `yaml:"quality,omitempty" json:"quality,omitempty"`
	Error      float64 `yaml:"error,omitempty" json:"error,omitempty"`
	LocalFirst float64 `yaml:"local_first,omitempty" json:"local_first,omitempty"`
}

type AutoHealth struct {
	ErrorThreshold int           `yaml:"error_threshold,omitempty" json:"error_threshold,omitempty"`
	Cooldown       time.Duration `yaml:"cooldown,omitempty" json:"cooldown,omitempty"`
}

type AutoClassifier struct {
	Enabled  bool          `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Provider string        `yaml:"provider,omitempty" json:"provider,omitempty"`
	Model    string        `yaml:"model,omitempty" json:"model,omitempty"`
	Timeout  time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

var autoProfiles = map[string]AutoProfile{
	"balanced": {Cost: .4, Latency: .3, Quality: .3, Error: .2},
	"cheap":    {Cost: .8, Latency: .1, Quality: .1, Error: .2},
	"fast":     {Cost: .2, Latency: .7, Quality: .1, Error: .2},
	"best":     {Cost: .1, Latency: .1, Quality: .8, Error: .2},
	"local":    {Cost: .2, Latency: .2, Quality: .2, Error: .2, LocalFirst: 1},
}

// Profile returns a private copy: budget pressure must never mutate shared weights.
func (a AutoConfig) Profile(name string) AutoProfile {
	if p, ok := a.Profiles[name]; ok {
		return p
	}
	return autoProfiles[name]
}

func IsAutoTier(name string) bool {
	switch name {
	case "extract", "code", "vision", "simple", "reasoning", "long_context", "general":
		return true
	}
	return false
}

func (a AIGatewayConfig) validateAuto() error {
	for key, model := range a.Models {
		provider, name, _ := strings.Cut(key, "/")
		if _, ok := a.Providers[provider]; !ok || name == "" || len(name) > 1024 || strings.ContainsAny(name, "?#\\") || strings.IndexFunc(name, func(r rune) bool { return r < 0x21 || r == 0x7f }) >= 0 {
			return fmt.Errorf("invalid provider/model key in ai_gateway.models: %q", key)
		}
		for segment := range strings.SplitSeq(name, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return fmt.Errorf("invalid model path %q", key)
			}
		}
		if model.ContextWindow <= 0 {
			return fmt.Errorf("model %q requires a positive context_window", key)
		}
		for _, capability := range model.Capabilities {
			switch capability {
			case "vision", "audio", "tools", "json_schema", "stream":
			default:
				return fmt.Errorf("unknown capability %q for model %q", capability, key)
			}
		}
		for tier, quality := range model.Quality {
			if !IsAutoTier(tier) || !(quality >= 0 && quality <= 1) {
				return fmt.Errorf("model %q requires quality in [0,1] for a known tier", key)
			}
		}
	}
	c := a.Auto
	if c.Enabled {
		if len(a.Models) == 0 {
			return errors.New("auto routing requires ai_gateway.models")
		}
		for alias := range a.Routes {
			if alias == "auto" || strings.HasPrefix(alias, "auto:") {
				return fmt.Errorf("route %q conflicts with reserved auto aliases", alias)
			}
		}
	}
	if _, ok := autoProfiles[c.DefaultProfile]; !ok && c.DefaultProfile != "" {
		return errors.New("invalid auto.default_profile")
	}
	for name, p := range c.Profiles {
		_, known := autoProfiles[name]
		sum := p.Cost + p.Latency + p.Quality + p.Error + p.LocalFirst
		if !known || min(p.Cost, p.Latency, p.Quality, p.Error, p.LocalFirst) < 0 || !(sum > 0 && sum < math.MaxFloat64) {
			return fmt.Errorf("invalid auto profile %q: expected a known profile with nonnegative, nonzero weights", name)
		}
	}
	for tier, keys := range c.Tiers {
		if !IsAutoTier(tier) || len(keys) == 0 {
			return fmt.Errorf("invalid or empty auto tier %q", tier)
		}
		for i, key := range keys {
			if _, ok := a.Models[key]; !ok || slices.Contains(keys[:i], key) {
				return fmt.Errorf("unknown or duplicate model %q in auto tier %q", key, tier)
			}
		}
	}
	if !(c.BudgetDowngradeAt >= 0 && c.BudgetDowngradeAt <= 1) || c.Retries < 0 || c.Retries > 10 || c.CacheTTL < 0 || c.Health.ErrorThreshold < 0 || c.Health.Cooldown < 0 {
		return errors.New("invalid auto budget, retry, cache or health settings")
	}
	cl := c.Classifier
	if cl.Timeout < 0 || cl.Timeout > 100*time.Millisecond {
		return errors.New("auto.classifier.timeout cannot exceed 100ms or be negative")
	}
	if cl.Enabled {
		if _, ok := a.LocalClassifierProvider(); !ok {
			return errors.New("auto.classifier requires a local catalog model on a loopback OpenAI-compatible provider with standard auth")
		}
	}
	return nil
}

// LocalClassifierProvider enforces the same prompt boundary for YAML and
// programmatically assembled gateways. A local label alone is not sufficient.
func (a AIGatewayConfig) LocalClassifierProvider() (Provider, bool) {
	cl := a.Auto.Classifier
	p := a.Providers[cl.Provider]
	u, err := url.Parse(p.BaseURL)
	return p, err == nil && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()) &&
		p.Type == "openai" && p.Mode() == "standard" && a.Models[cl.Provider+"/"+cl.Model].Local
}
