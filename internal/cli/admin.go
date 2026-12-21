package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/sdk"
	"github.com/spf13/cobra"
)

func (o *options) adminCommands() *cobra.Command {
	root := &cobra.Command{Use: "admin", Short: "Manage a running gateway over its private admin listener"}
	var origin, file string
	root.PersistentFlags().StringVar(&origin, "admin-url", os.Getenv("GATEWAY_ADMIN_URL"), "Admin origin; defaults to "+sdk.DefaultURL)
	root.PersistentFlags().StringVar(&file, "token-file", os.Getenv("GATEWAY_ADMIN_TOKEN_FILE"), "Private bearer token file; otherwise read GATEWAY_ADMIN_TOKEN")
	connect := func() (*sdk.Client, error) {
		token := os.Getenv("GATEWAY_ADMIN_TOKEN")
		if file != "" {
			b, err := os.ReadFile(file)
			if err != nil {
				return nil, errors.New("cannot read token file")
			}
			token = strings.TrimSpace(string(b))
		}
		return sdk.New(origin, token, nil)
	}
	type action func(*sdk.Client, context.Context, []string) (any, error)
	add := func(parent *cobra.Command, use, summary string, args cobra.PositionalArgs, do action) *cobra.Command {
		cmd := &cobra.Command{Use: use, Short: summary, Args: args, RunE: func(cmd *cobra.Command, args []string) error {
			c, err := connect()
			if err != nil {
				return err
			}
			out, err := do(c, cmd.Context(), args)
			if err != nil {
				return err
			}
			return o.print(out)
		}}
		parent.AddCommand(cmd)
		return cmd
	}
	simple := func(parent *cobra.Command, name, summary string, fn func(*sdk.Client, context.Context) (json.RawMessage, error)) {
		add(parent, name, summary, cobra.NoArgs, func(c *sdk.Client, ctx context.Context, _ []string) (any, error) { return fn(c, ctx) })
	}
	input := func(parent *cobra.Command, name, summary string, fn func(*sdk.Client, context.Context, json.RawMessage) (json.RawMessage, error)) {
		var source string
		cmd := add(parent, name, summary, cobra.NoArgs, func(c *sdk.Client, ctx context.Context, _ []string) (any, error) {
			var data json.RawMessage
			var err error
			if source == "" {
				data = json.RawMessage(`{}`)
			} else if data, err = o.readAdminInput(source); err != nil {
				return nil, err
			}
			return fn(c, ctx, data)
		})
		cmd.Flags().StringVar(&source, "input", "", "JSON request file or - for stdin (1 MiB max)")
		if name != "analytics" {
			cmd.MarkFlagRequired("input")
		}
	}
	add(root, "config [section]", "Show the redacted running configuration or a section (ai_gateway, mcp_portal, catalog, auth, dlp, telemetry, server, storage, admin_mcp, version)", cobra.MaximumNArgs(1), func(c *sdk.Client, ctx context.Context, args []string) (any, error) {
		return c.Config(ctx, strings.Join(args, ""))
	})
	simple(root, "health", "Check admin health", (*sdk.Client).Health)
	simple(root, "discover", "List available Admin MCP tools with their JSON schemas", (*sdk.Client).Discover)
	simple(root, "doctor", "Run preflight on the server via Admin MCP; contacts upstreams", (*sdk.Client).Doctor)
	simple(root, "verify", "Run the server's isolated self-test via Admin MCP", (*sdk.Client).Verify)
	add(root, "metrics", "Get Prometheus metrics as a JSON string field", cobra.NoArgs, func(c *sdk.Client, ctx context.Context, _ []string) (any, error) {
		text, err := c.Metrics(ctx)
		return map[string]string{"prometheus": text}, err
	})
	input(root, "simulate", "Evaluate an AI or MCP policy without execution", (*sdk.Client).Simulate)
	input(root, "analytics", "Summarize metadata and delivery health (default: last 24 hours)", (*sdk.Client).Analytics)
	catalog := &cobra.Command{Use: "catalog", Short: "Discover and curate MCP tools, prompts and resources"}
	tokens := &cobra.Command{Use: "tokens", Short: "Manage gateway API keys and service credentials"}
	root.AddCommand(catalog, tokens)
	simple(catalog, "list", "List catalog entries including untrusted upstream schemas", (*sdk.Client).Catalog)
	simple(catalog, "sync", "Refresh configured MCP servers", (*sdk.Client).Sync)
	input(catalog, "status", "Set the status of a reviewed entry (portal, server, kind, name, status)", (*sdk.Client).SetStatus)
	simple(tokens, "list", "List token metadata, including revocations and expiry", (*sdk.Client).Tokens)
	add(tokens, "revoke ID", "Revoke one token by ID", cobra.ExactArgs(1), func(c *sdk.Client, ctx context.Context, args []string) (any, error) { return c.Revoke(ctx, args[0]) })
	var src, dest string
	issue := add(tokens, "issue", "Issue a token; save its secret only to a new private file", cobra.NoArgs, func(c *sdk.Client, ctx context.Context, _ []string) (any, error) {
		req, err := o.readAdminInput(src)
		if err != nil {
			return nil, err
		}
		return issueToFile(ctx, c, req, dest)
	})
	issue.Flags().StringVar(&src, "input", "", "JSON file or - with subject and scopes; never supply a secret")
	issue.Flags().StringVar(&dest, "secret-out", "", "New file for the one-time secret (mode 0600)")
	issue.MarkFlagRequired("input")
	issue.MarkFlagRequired("secret-out")
	filters := map[string]*string{}
	audit := add(root, "audit", "Read recent metadata-only audit events", cobra.NoArgs, func(c *sdk.Client, ctx context.Context, _ []string) (any, error) {
		q := url.Values{}
		for key, v := range filters {
			if *v != "" {
				q.Set(key, *v)
			}
		}
		return c.Audit(ctx, q)
	})
	for _, key := range []string{"plane", "identity", "trace_id", "status", "since", "limit", "after_id"} {
		filters[key] = audit.Flags().String(strings.ReplaceAll(key, "_", "-"), "", "Filter by "+key+" (since uses RFC3339)")
	}
	return root
}

func (o *options) readAdminInput(src string) (json.RawMessage, error) {
	r := o.in
	if src != "-" {
		file, err := os.Open(src)
		if err != nil {
			return nil, errors.New("cannot open JSON input")
		}
		defer file.Close()
		r = file
	}
	if r == nil {
		return nil, errors.New("JSON input is required")
	}
	data, err := io.ReadAll(io.LimitReader(r, sdk.MaxInput+1))
	if err != nil || len(data) > sdk.MaxInput || !json.Valid(data) || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return nil, errors.New("expected one JSON object up to 1 MiB")
	}
	return data, nil
}

func issueToFile(ctx context.Context, c *sdk.Client, req json.RawMessage, path string) (any, error) {
	if path == "" || path == "-" {
		return nil, errors.New("--secret-out requires a new private file")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.New("cannot create new secret file; existing files are never overwritten")
	}
	id, secret, err := c.Issue(ctx, req)
	if err != nil {
		file.Close()
		os.Remove(path)
		return nil, err
	}
	_, writeErr := io.WriteString(file, secret+"\n")
	if errors.Join(writeErr, file.Sync(), file.Close()) != nil {
		os.Remove(path)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := c.Revoke(cleanup, id); err != nil {
			return nil, fmt.Errorf("secret storage failed; manually revoke token ID %q", id)
		}
		return nil, errors.New("secret storage failed; token revoked")
	}
	return map[string]string{"id": id, "secret_file": path}, nil
}
