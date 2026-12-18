package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestModelCatalog(t *testing.T) {
	const doc = `version: "1"
storage: {master_key: '${TEST_MASTER_KEY}', path: ':memory:'}
ai_gateway:
  providers:
    cloud: {type: openai, base_url: 'https://example.org'}
    local: {type: openai, base_url: 'http://127.0.0.1:11434/v1'}
  models:
    cloud/team/model: {context_window: 65536, capabilities: [audio, vision, tools, stream, json_schema], quality: {code: 0.9}}
    local/model:7b: {context_window: 8192, local: true}
  auto:
    enabled: true
    default_profile: cheap
    profiles: {cheap: {cost: 1}}
    tiers: {code: [cloud/team/model, local/model:7b]}
    classifier: {enabled: true, provider: local, model: 'model:7b', timeout: 50ms}
    health: {error_threshold: 2, cooldown: 1m}
`
	t.Setenv("TEST_MASTER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.AIGateway.Auto; p.Profile(p.DefaultProfile).Cost != 1 || p.Classifier.Timeout != 50*time.Millisecond || c.AIGateway.Models[p.Tiers["code"][0]].Quality["code"] != .9 {
		t.Fatalf("catalog lost during load: %+v", c.AIGateway)
	}
	for name, change := range map[string]func(*AIGatewayConfig){
		"unknown provider": func(a *AIGatewayConfig) { a.Models["other/model"] = Model{ContextWindow: 1} },
		"no model":         func(a *AIGatewayConfig) { a.Models["cloud/"] = Model{ContextWindow: 1} },
		"no window":        func(a *AIGatewayConfig) { a.Models["cloud/new"] = Model{} },
		"unknown capability": func(a *AIGatewayConfig) {
			a.Models["cloud/new"] = Model{ContextWindow: 2048, Capabilities: []string{"toolz"}}
		},
		"bad quality": func(a *AIGatewayConfig) {
			a.Models["cloud/new"] = Model{ContextWindow: 2048, Quality: map[string]float64{"general": 1.1}}
		},
		"no catalog": func(a *AIGatewayConfig) { a.Models = nil },
		"bad tier":   func(a *AIGatewayConfig) { a.Auto.Tiers["general"] = []string{"cloud/missing"} },
		"reserved route": func(a *AIGatewayConfig) {
			a.Routes = map[string]Route{"auto:cheap": {Targets: []Target{{Provider: "cloud", Model: "other"}}}}
		},
		"weights":             func(a *AIGatewayConfig) { a.Auto.Profiles["best"] = AutoProfile{Quality: -1} },
		"unbounded timeout":   func(a *AIGatewayConfig) { a.Auto.Classifier.Timeout = time.Second },
		"nonlocal classifier": func(a *AIGatewayConfig) { a.Providers["local"] = a.Providers["cloud"] },
	} {
		t.Run(name, func(t *testing.T) {
			copy, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			change(&copy.AIGateway)
			if err := copy.Validate(); err == nil {
				t.Fatal("invalid catalog accepted")
			}
		})
	}
}
