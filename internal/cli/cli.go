// Package cli contains the deterministic, stream-oriented gateway commands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/gateway"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/telemetry"
	"github.com/pablocaminog/agentgw/internal/verify"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type options struct {
	path, output string
	in           io.Reader
	out, stderr  io.Writer
}

func (o *options) load() (config.Config, error) {
	c, err := config.Load(o.path)
	if err != nil {
		return c, err
	}
	for i, p := range c.MCPPortal.Policies {
		if err = policy.ValidateExpression(p.Expression); err != nil {
			return c, fmt.Errorf("invalid CEL predicate in MCP policy %d", i)
		}
	}
	return c, nil
}
func (o *options) print(v any) error { return json.NewEncoder(o.out).Encode(v) }
func (o *options) report(v any, err error) error {
	if err != nil {
		return &reportError{v, err}
	}
	return o.print(v)
}

type reportError struct {
	result any
	error
}

// Release builds set version with -ldflags -X. Local builds stay identifiable.
var version = "dev"

func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) int {
	o := &options{in: in, out: out, stderr: stderr}
	root := &cobra.Command{Use: "gateway", Short: "AI inference and MCP governance gateway", SilenceUsage: true, SilenceErrors: true, PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
		if o.output != "json" && !(cmd.Name() == "logs" && o.output == "table") {
			return errors.New("use --output json (or table for logs)")
		}
		return nil
	}}
	root.Version = version
	root.SetArgs(args)
	root.SetOut(out)
	root.SetErr(stderr)
	root.SetIn(in)
	root.CompletionOptions.DisableDefaultCmd = true
	root.PersistentFlags().StringVar(&o.path, "config", "gateway.yaml", "YAML or JSON configuration")
	root.PersistentFlags().StringVar(&o.output, "output", "json", "output format: json, or table for logs")
	add := func(name, help string, run func(context.Context) error) *cobra.Command {
		cmd := &cobra.Command{Use: name, Short: help, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return run(cmd.Context()) }}
		root.AddCommand(cmd)
		return cmd
	}
	var dir string
	var existing bool
	initCmd := add("init", "Create a private starter config and credentials", func(context.Context) error {
		if existing {
			path := filepath.Join(dir, "gateway.yaml")
			if _, err := os.Stat(path); err == nil {
				if _, err = config.Load(path); err != nil {
					return err
				}
				return o.print(map[string]string{"config": path})
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		files, err := initFiles(dir)
		if err != nil {
			return err
		}
		return o.print(files)
	})
	initCmd.Flags().StringVar(&dir, "dir", ".", "deployment directory")
	initCmd.Flags().BoolVar(&existing, "if-missing", false, "reuse an existing valid configuration without changing credentials")
	add("validate", "Check the schema, secrets and policy rules", func(context.Context) error {
		if _, err := o.load(); err != nil {
			return err
		}
		return o.print(map[string]bool{"valid": true})
	})
	for _, cmd := range []struct{ name, help string }{{"serve", "Serve the data and admin planes"}, {"apply", "Reconcile configuration and signal the running gateway"}, {"doctor", "Check database integrity, authentication and upstream discovery"}, {"admin-mcp", "Serve administrative MCP over trusted local stdio"}} {
		add(cmd.name, cmd.help, func(ctx context.Context) error { return o.runtime(ctx, cmd.name) })
	}
	root.AddCommand(o.logs(), o.provider(), o.route(), o.adminCommands(), o.configCommands())
	add("commands", "List CLI commands and flags as JSON without loading credentials", func(context.Context) error {
		return o.print(map[string]any{"version": version, "commands": commandIndex(root)})
	})
	var traffic verify.TrafficOptions
	simulate := add("simulate", "Send a checked mix of concurrent requests to a disposable local gateway", func(ctx context.Context) error {
		// Avoid emitting one access log per simulated request. Keep operational warnings.
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
		defer slog.SetDefault(previous)
		report, err := verify.Simulate(ctx, traffic)
		if err != nil && !report.Canceled && len(report.Scenarios) == 0 {
			if ctx.Err() != nil {
				return errors.New("traffic simulation interrupted during setup")
			}
			return err
		}
		return o.report(report, err)
	})
	simulate.Flags().IntVar(&traffic.Requests, "requests", 160, "total measured requests (1-10000)")
	simulate.Flags().IntVar(&traffic.Concurrency, "concurrency", 8, "maximum simultaneous requests (1-64)")
	simulate.Flags().IntVar(&traffic.RPS, "rps", 0, "target aggregate requests per second (0 unpaced, up to 10000)")
	var self bool
	var target, adminURL string
	verifyCmd := add("verify", "Run acceptance against isolated mocks or a dedicated fixture deployment", func(ctx context.Context) error {
		if self == (target != "") {
			return errors.New("choose exactly one of --self-test or --target")
		}
		var opts verify.Options
		if !self {
			opts = verify.Options{Target: target, AdminURL: adminURL, AdminToken: os.Getenv("GATEWAY_ADMIN_TOKEN"), Token: os.Getenv("GATEWAY_TEST_TOKEN"), OtherToken: os.Getenv("GATEWAY_OTHER_TOKEN"), BudgetToken: os.Getenv("GATEWAY_BUDGET_TOKEN")}
		}
		report, err := verify.Run(ctx, opts)
		if err != nil && len(report.Checks) == 0 {
			return err
		}
		return o.report(report, err)
	})
	verifyCmd.Flags().BoolVar(&self, "self-test", false, "use isolated local servers")
	verifyCmd.Flags().StringVar(&target, "target", "", "live fixture data URL (mutates test catalog and issues short-lived tokens)")
	verifyCmd.Flags().StringVar(&adminURL, "admin-url", "", "live fixture admin URL")
	var url string
	add("healthcheck", "Probe a running gateway", func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return err
		}
		client := http.Client{Timeout: 3 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New("gateway unhealthy")
		}
		return o.print(map[string]bool{"ok": true})
	}).Flags().StringVar(&url, "url", "http://127.0.0.1:8080/healthz", "health endpoint")
	if err := root.ExecuteContext(ctx); err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return 0
		}
		var report *reportError
		if errors.As(err, &report) {
			o.print(report.result)
		} else {
			json.NewEncoder(stderr).Encode(map[string]any{"error": map[string]string{"code": "command_failed", "message": err.Error()}})
		}
		return 1
	}
	return 0
}

// Never emit default flag values; deployment-specific defaults can come from the environment.
func commandIndex(root *cobra.Command) []map[string]any {
	var commands []map[string]any
	for _, c := range root.Commands() {
		if !c.IsAvailableCommand() {
			continue
		}
		if c.Runnable() {
			flags := map[string]any{}
			add := func(f *pflag.Flag) {
				if !f.Hidden && f.Name != "help" {
					flags[f.Name] = map[string]any{"type": f.Value.Type(), "help": f.Usage, "required": len(f.Annotations[cobra.BashCompOneRequiredFlag]) > 0}
				}
			}
			c.LocalFlags().VisitAll(add)
			c.InheritedFlags().VisitAll(add)
			commands = append(commands, map[string]any{"command": c.CommandPath(), "usage": c.UseLine(), "help": c.Short, "flags": flags})
		}
		commands = append(commands, commandIndex(c)...)
	}
	return commands
}

func (o *options) runtime(ctx context.Context, name string) error {
	c, err := o.load()
	if err != nil {
		return err
	}
	if name == "doctor" {
		report, err := gateway.Preflight(ctx, c)
		if report == nil {
			return err
		}
		return o.report(report, err)
	}
	for {
		if name == "admin-mcp" && !c.AdminMCP.Enabled {
			return errors.New("admin MCP disabled")
		}
		if name == "serve" {
			slog.SetDefault(telemetry.NewLogger(o.stderr, c.Telemetry.Format))
		}
		r, err := gateway.Open(c)
		if err != nil {
			return err
		}
		r.Verify = func(ctx context.Context) (any, error) { return verify.Run(ctx, verify.Options{}) }
		if name != "serve" {
			defer r.Close()
		}
		switch name {
		case "admin-mcp":
			ctx = auth.WithIdentity(ctx, auth.VerifiedIdentity{Subject: "local-operator", AuthMethod: "stdio", Scopes: []string{"admin"}})
			return r.Control.Stdio(ctx, o.in, o.out)
		case "apply":
			ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			if err = r.Apply(ctx, c); err != nil {
				return err
			}
			return o.print(map[string]bool{"applied": true})
		case "serve":
			syncCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = r.Sync(syncCtx)
			cancel()
			if err != nil {
				slog.Warn("initial MCP discovery failed", "error", err)
			}
			next, err := r.Serve(ctx, c, o.load)
			err = errors.Join(err, r.Close())
			if err != nil || next == nil {
				return err
			}
			c = *next
		}
	}
}
