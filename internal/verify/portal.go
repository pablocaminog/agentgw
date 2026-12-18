package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pablocaminog/agentgw/internal/mcpportal"
)

const pending = "verify_pending"

type rpcResult struct {
	JSONRPC string              `json:"jsonrpc"`
	ID      int                 `json:"id"`
	Error   *struct{ Code int } `json:"error"`
	Result  *struct {
		Tools   []struct{ Name string }       `json:"tools"`
		Content []struct{ Type, Text string } `json:"content"`
		IsError bool                          `json:"isError"`
	} `json:"result"`
}

func (r runner) rpc(ctx context.Context, token, method string, params object) (rpcResult, string, error) {
	res, err := r.data.request(ctx, "POST", "/mcp", token, object{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, 200)
	if err != nil {
		return rpcResult{}, "", err
	}
	var reply rpcResult
	if json.Unmarshal(res.body, &reply) != nil || reply.ID != 1 || reply.JSONRPC != "2.0" || (reply.Error == nil) == (reply.Result == nil) {
		return rpcResult{}, "", errors.New("invalid JSON-RPC response")
	}
	return reply, res.trace, nil
}

func (r runner) discovery(ctx context.Context, token string, private, approved bool) error {
	reply, _, err := r.rpc(ctx, token, "tools/list", object{})
	if err != nil {
		return err
	}
	if reply.Error != nil {
		return fmt.Errorf("tools/list returned JSON-RPC error %d", reply.Error.Code)
	}
	var publicFound, privateFound, pendingFound bool
	for _, tool := range reply.Result.Tools {
		switch tool.Name {
		case "verify_public":
			publicFound = true
		case "verify_private":
			privateFound = true
		case pending:
			pendingFound = true
		}
	}
	if !publicFound || privateFound != private || pendingFound != approved {
		return errors.New("discovered tools do not match this caller's policy and catalog approvals")
	}
	return nil
}

type callResult struct {
	trace, text string
	code        int
}

func (r runner) call(ctx context.Context, token, tool string) (callResult, error) {
	reply, trace, err := r.rpc(ctx, token, "tools/call", object{"name": tool, "arguments": object{}})
	if err != nil {
		return callResult{}, err
	}
	if reply.Error != nil {
		return callResult{trace: trace, code: reply.Error.Code}, nil
	}
	if reply.Result.IsError || len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" {
		return callResult{}, errors.New("expected one successful MCP text result")
	}
	return callResult{trace: trace, text: reply.Result.Content[0].Text}, nil
}

func (r runner) caller(ctx context.Context, token, subject string, private bool) error {
	if err := r.discovery(ctx, token, private, false); err != nil {
		return err
	}
	result, err := r.call(ctx, token, "verify_public")
	if err != nil {
		return err
	}
	if result.code != 0 || result.text != answer {
		return errors.New("public tool call did not reach the fixture")
	}
	e, err := r.audit(ctx, result.trace, "mcp_portal", subject)
	if err != nil {
		return err
	}
	if e.ActualProviderOrServer != "verify" || e.UpstreamAuthMode != "service_token" || e.UpstreamIdentity != "verify-service" {
		return errors.New("incorrect upstream server, credential mode or identity")
	}
	return nil
}

func (r runner) accessAdmin(ctx context.Context, report *Report) {
	report.add("access_admin", "primary_discovery_invocation_and_attribution", r.caller(ctx, r.opts.Token, "verify-user", true))
	report.add("access_admin", "secondary_discovery_invocation_and_attribution", r.caller(ctx, r.opts.OtherToken, "verify-other", false))
	call, err := r.call(ctx, r.opts.OtherToken, "verify_private")
	if err == nil && call.code != -32003 {
		err = errors.New("direct call did not return the policy denial error")
	}
	report.add("access_admin", "unauthorized_direct_call", err)
	report.add("access_admin", "hidden_until_approval", r.approval(ctx))
}

func (r runner) checkCatalog(ctx context.Context) error {
	res, err := r.admin.request(ctx, "GET", "/admin/v1/catalog", r.opts.AdminToken, nil, 200)
	if err != nil {
		return err
	}
	var entries []mcpportal.Entry
	if json.Unmarshal(res.body, &entries) != nil {
		return errors.New("invalid catalog")
	}
	for _, e := range entries {
		if e.Portal == "default" && e.Server == "verify" && e.Kind == "tools" && e.Name == pending && e.Status == "disabled" && (e.Alias == "" || e.Alias == pending) {
			return nil
		}
	}
	return errors.New("disabled acceptance fixture tool not found; refusing to modify deployment")
}

func (r runner) setPending(ctx context.Context, status string) error {
	entry := mcpportal.Entry{Portal: "default", Server: "verify", Kind: "tools", Name: pending, Status: status}
	_, err := r.admin.request(ctx, "POST", "/admin/v1/catalog/status", r.opts.AdminToken, entry, 200)
	return err
}

func (r runner) approval(ctx context.Context) (err error) {
	if err = r.checkCatalog(ctx); err != nil {
		return err
	}
	if err = r.discovery(ctx, r.opts.Token, true, false); err != nil {
		return err
	}
	// An interrupted POST can still have committed. Restore even when the
	// response was lost, without reusing a canceled caller context.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if restore := r.setPending(cleanup, "disabled"); restore != nil {
			err = errors.Join(err, fmt.Errorf("restore disabled fixture tool: %w", restore))
		} else if restore = r.checkCatalog(cleanup); restore != nil {
			err = errors.Join(err, restore)
		}
	}()
	if err = r.setPending(ctx, "approved"); err != nil {
		return err
	}
	return r.discovery(ctx, r.opts.Token, true, true)
}
