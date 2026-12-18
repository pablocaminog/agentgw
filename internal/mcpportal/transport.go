package mcpportal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/pablocaminog/agentgw/internal/config"
)

const (
	protocol   = "2025-11-25"
	maxMessage = 8 << 20
)

func supportedVersion(v string) bool {
	switch v {
	case "2024-11-05", "2025-03-26", "2025-06-18", protocol:
		return true
	}
	return false
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return e.Message }

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// A connection has one borrower at a time. HTTP sessions never span callers;
// initialized stdio children can be returned to their server's pool.
type wire interface {
	exchange(context.Context, request) (json.RawMessage, error)
	release(bool)
}
type connection struct {
	wire
	next         int
	version      string
	capabilities map[string]json.RawMessage
}

type transport interface {
	connect(context.Context, string) (*connection, error)
	close()
}

func newTransport(s config.MCPServer) (transport, error) {
	if s.RequirePerUser && s.AuthMode != "per_user_oauth" {
		return nil, errors.New("per-user OAuth required")
	}
	switch s.AuthMode {
	case "", "none", "per_user_oauth":
	case "service_token", "admin_credential":
		if s.Credential == "" {
			return nil, errors.New("missing upstream credential")
		}
	default:
		return nil, errors.New("unknown upstream auth mode")
	}
	switch s.Transport {
	case "stdio":
		if s.AuthMode != "" && s.AuthMode != "none" {
			return nil, errors.New("stdio does not support HTTP credentials")
		}
		return newProcessPool(s), nil
	case "streamable_http", "sse", "":
		return newHTTPTransport(s)
	default:
		return nil, errors.New("unsupported upstream transport")
	}
}

func (c *connection) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	c.next++
	return c.exchange(ctx, request{JSONRPC: "2.0", ID: json.RawMessage(strconv.Itoa(c.next)), Method: method, Params: body})
}

func (c *connection) initialize(ctx context.Context) error {
	raw, err := c.call(ctx, "initialize", map[string]any{"protocolVersion": protocol, "capabilities": struct{}{}, "clientInfo": map[string]string{"name": "agentgw", "version": "1"}})
	if err != nil {
		return err
	}
	var init struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
	}
	if json.Unmarshal(raw, &init) != nil || !supportedVersion(init.ProtocolVersion) {
		return errors.New("unsupported MCP protocol version")
	}
	c.version, c.capabilities = init.ProtocolVersion, init.Capabilities
	_, err = c.exchange(ctx, request{JSONRPC: "2.0", Method: "notifications/initialized"})
	return err
}

// Notifications interleaved with the response have no request ID.
func decodeReply(data []byte, id json.RawMessage) (json.RawMessage, error) {
	var reply response
	if err := json.Unmarshal(data, &reply); err != nil || reply.JSONRPC != "2.0" {
		return nil, errors.New("invalid MCP response")
	}
	if reply.ID == nil {
		return nil, nil
	}
	if string(reply.ID) != string(id) {
		return nil, errors.New("unexpected MCP response ID")
	}
	if reply.Error != nil {
		return nil, reply.Error
	}
	if len(reply.Result) == 0 || reply.Result[0] != '{' {
		return nil, fmt.Errorf("missing result for MCP request %s", id)
	}
	return reply.Result, nil
}
