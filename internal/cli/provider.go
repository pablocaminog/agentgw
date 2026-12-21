package cli

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

type providerInfo struct {
	Preset   string `json:"preset"`
	KeyEnv   string `json:"key_env"`
	Detected bool   `json:"detected"`
	Name     string `json:"name,omitempty"`
	Route    string `json:"route,omitempty"`
}

func (o *options) provider() *cobra.Command {
	cmd := &cobra.Command{Use: "provider", Short: "Discover and configure AI provider presets"}
	cmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List presets, default key variables and whether they are set", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			presets := config.Presets()
			list := make([]providerInfo, 0, len(presets))
			for _, name := range slices.Sorted(maps.Keys(presets)) {
				key := presets[name]
				list = append(list, providerInfo{Preset: name, KeyEnv: key, Detected: os.Getenv(key) != ""})
			}
			return o.print(map[string][]providerInfo{"presets": list})
		},
	})

	var p config.Provider
	var name, keyEnv, route, model string
	add := &cobra.Command{
		Use: "add <preset>", Short: "Add a provider and optionally a single-model route to an existing config", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p.Preset = args[0]
			key, ok := config.Presets()[p.Preset]
			if !ok {
				return errors.New("unknown preset; use gateway provider list")
			}
			if !cmd.Flags().Changed("name") {
				name = p.Preset
			}
			if strings.TrimSpace(name) == "" || strings.Contains(name, "/") {
				return errors.New("provider name must be nonempty and cannot contain /")
			}
			if cmd.Flags().Changed("route") || cmd.Flags().Changed("model") {
				if strings.TrimSpace(route) == "" || strings.TrimSpace(model) == "" {
					return errors.New("a route requires both --route ALIAS and --model MODEL")
				}
			}
			if cmd.Flags().Changed("key-env") {
				if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(keyEnv) || os.Getenv(keyEnv) == "" {
					return errors.New("--key-env expects the name of a populated environment variable, not a key")
				}
				key = keyEnv
				p.APIKey = "${" + key + "}"
			}
			// Check template requirements, but persist only explicit fields.
			if _, err := config.ResolvePreset(p); err != nil {
				return err
			}
			if err := addProvider(o.path, name, p, route, model); err != nil {
				return err
			}
			return o.print(providerInfo{Preset: p.Preset, KeyEnv: key, Detected: os.Getenv(key) != "", Name: name, Route: route})
		},
	}
	add.Flags().StringVar(&name, "name", "", "provider name (defaults to the preset)")
	add.Flags().StringVar(&p.Region, "region", "", "AWS region for Bedrock")
	add.Flags().StringVar(&p.AccountID, "account-id", "", "Cloudflare account ID")
	add.Flags().StringVar(&p.GatewayID, "gateway-id", "", "Cloudflare gateway ID (required for @cf/ models)")
	add.Flags().StringVar(&keyEnv, "key-env", "", "use an explicit key environment variable (must be set)")
	add.Flags().StringVar(&route, "route", "", "add this route alias without changing policy")
	add.Flags().StringVar(&model, "model", "", "upstream model ID for --route")
	cmd.AddCommand(add)
	return cmd
}

func addProvider(path, name string, p config.Provider, route, model string) error {
	_, err := editConfig(path, true, func(root *yaml.Node) error {
		if err := insertEntry(root, "providers", name, p); err != nil {
			return err
		}
		if route != "" {
			r := config.Route{Targets: []config.Target{{Provider: name, Model: model}}}
			return insertEntry(root, "routes", route, r)
		}
		return nil
	})
	return err
}

func insertEntry(root *yaml.Node, section, name string, value any) error {
	path := [...]string{"ai_gateway", section, name}
	for i, key := range path {
		if root.Kind != yaml.MappingNode {
			return errors.New("expected mappings in ai_gateway configuration")
		}
		j := mappingIndex(root, key)
		if j < 0 {
			j = len(root.Content)
			root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
		} else if i == len(path)-1 {
			return fmt.Errorf("ai_gateway.%s already contains this name", section)
		}
		root = root.Content[j+1]
	}
	return root.Encode(value)
}
