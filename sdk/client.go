// Package sdk is the Agent Gateway management client. It needs only the
// admin origin and a bearer token, not the gateway database or configuration.
// Methods returning json.RawMessage preserve the wire format in api/openapi.yaml.
package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultURL = "http://127.0.0.1:8081"
const MaxInput = 1 << 20
const maxResponse = 32 << 20

// Client supports concurrent requests. Do not log credentials or client internals.
type Client struct {
	origin, token string
	http          http.Client
}

// New creates a client that never follows redirects or falls back to plaintext
// away from loopback. Pass nil for transport to use the default TLS roots.
func New(origin, token string, transport http.RoundTripper) (*Client, error) {
	if origin == "" {
		origin = DefaultURL
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("admin URL must be an HTTPS or loopback HTTP origin")
	}
	if token == "" || strings.ContainsAny(token, " \r\t\n") {
		return nil, errors.New("a valid admin or configuration reader token is required")
	}
	return &Client{origin: u.Scheme + "://" + u.Host, token: token, http: http.Client{Transport: transport, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// HTTPError includes only the status; upstream response bodies may contain secrets.
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string {
	return fmt.Sprintf("gateway returned HTTP %d: %s", e.Status, http.StatusText(e.Status))
}

func (c *Client) request(ctx context.Context, method, path string, input json.RawMessage) ([]byte, error) {
	if input != nil && (len(input) > MaxInput || !json.Valid(input)) {
		return nil, errors.New("expected valid JSON of at most 1 MiB")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+"/admin/"+path, bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("invalid management request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cannot reach gateway; check the admin URL, network and TLS settings")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &HTTPError{resp.StatusCode}
	}
	if resp.StatusCode == http.StatusNoContent {
		return []byte(`{"ok":true}`), nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return nil, errors.New("unreadable gateway response or larger than 32 MiB")
	}
	if path != "v1/metrics" && !json.Valid(raw) {
		return nil, errors.New("invalid gateway JSON response")
	}
	return raw, nil
}

// Config reads either the full redacted snapshot or a top-level section, including catalog.
func (c *Client) Config(ctx context.Context, section string) (json.RawMessage, error) {
	path := "v1/config"
	if section != "" {
		path += "?section=" + url.QueryEscape(section)
	}
	return c.request(ctx, "GET", path, nil)
}
func (c *Client) Health(ctx context.Context) (json.RawMessage, error) {
	return c.request(ctx, "GET", "v1/health", nil)
}
func (c *Client) Metrics(ctx context.Context) (string, error) {
	b, err := c.request(ctx, "GET", "v1/metrics", nil)
	return string(b), err
}
func (c *Client) Catalog(ctx context.Context) (json.RawMessage, error) {
	return c.request(ctx, "GET", "v1/catalog", nil)
}
func (c *Client) Sync(ctx context.Context) (json.RawMessage, error) {
	return c.request(ctx, "POST", "v1/catalog/sync", nil)
}
func (c *Client) SetStatus(ctx context.Context, entry json.RawMessage) (json.RawMessage, error) {
	return c.request(ctx, "POST", "v1/catalog/status", entry)
}
func (c *Client) Tokens(ctx context.Context) (json.RawMessage, error) {
	return c.request(ctx, "GET", "v1/tokens", nil)
}
func (c *Client) Revoke(ctx context.Context, id string) (json.RawMessage, error) {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "/") {
		return nil, errors.New("invalid token ID")
	}
	return c.request(ctx, "DELETE", "v1/tokens/"+url.PathEscape(id), nil)
}

// Issue returns the assigned ID and one-time secret separately. Store the secret
// securely; it cannot be retrieved again. Never automatically retry issuance.
func (c *Client) Issue(ctx context.Context, request json.RawMessage) (id, secret string, err error) {
	raw, err := c.request(ctx, "POST", "v1/tokens", request)
	if err != nil {
		return "", "", err
	}
	var out struct{ ID, Secret string }
	if json.Unmarshal(raw, &out) != nil || out.ID == "" || out.Secret == "" {
		return "", "", errors.New("incomplete issuance response; check token inventory before retrying")
	}
	return out.ID, out.Secret, nil
}
func (c *Client) Simulate(ctx context.Context, request json.RawMessage) (json.RawMessage, error) {
	return c.request(ctx, "POST", "v1/simulate", request)
}
func (c *Client) Analytics(ctx context.Context, query json.RawMessage) (json.RawMessage, error) {
	return c.request(ctx, "POST", "v1/analytics", query)
}
func (c *Client) Audit(ctx context.Context, filters url.Values) (json.RawMessage, error) {
	return c.request(ctx, "GET", "v1/audit?"+filters.Encode(), nil)
}

func (c *Client) mcp(ctx context.Context, method, name string) (json.RawMessage, error) {
	req := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if name != "" {
		req["params"] = map[string]any{"name": name, "arguments": struct{}{}}
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	raw, err := c.request(ctx, "POST", "mcp", data)
	if err != nil {
		return nil, err
	}
	var reply struct {
		Version string `json:"jsonrpc"`
		ID      int
		Result  json.RawMessage
		Error   json.RawMessage
	}
	if json.Unmarshal(raw, &reply) != nil || reply.Version != "2.0" || reply.ID != 1 || reply.Error != nil || len(reply.Result) == 0 {
		return nil, errors.New("invalid Admin MCP response or unavailable operation")
	}
	if name == "" {
		return reply.Result, nil
	}
	var result struct {
		IsError bool
		Content []struct{ Text string }
	}
	if json.Unmarshal(reply.Result, &result) != nil || result.IsError || len(result.Content) != 1 || !json.Valid([]byte(result.Content[0].Text)) {
		return nil, errors.New("Admin MCP operation failed")
	}
	return json.RawMessage(result.Content[0].Text), nil
}

// Discover returns the running Admin MCP server's tools and argument schemas.
func (c *Client) Discover(ctx context.Context) (json.RawMessage, error) {
	return c.mcp(ctx, "tools/list", "")
}

// Doctor runs remote preflight, including discovery of configured MCP servers.
func (c *Client) Doctor(ctx context.Context) (json.RawMessage, error) {
	return c.mcp(ctx, "tools/call", "gateway_doctor")
}

// Verify runs isolated self-tests on the remote gateway, not a live fixture test.
func (c *Client) Verify(ctx context.Context) (json.RawMessage, error) {
	return c.mcp(ctx, "tools/call", "gateway_verify")
}
