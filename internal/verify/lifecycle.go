package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func (r runner) lifecycle(ctx context.Context, report *Report) {
	err := r.checkCatalog(ctx)
	if err == nil {
		err = r.exerciseToken(ctx, false)
	}
	report.add("platform_owner", "immediate_revocation", err)
	if err == nil {
		err = r.exerciseToken(ctx, true)
	} else {
		err = errors.New("refusing recovery issuance without confirmed revocation")
	}
	report.add("platform_owner", "scoped_recovery", err)
}

func (r runner) exerciseToken(ctx context.Context, recovery bool) error {
	// Never select an ID from the live deployment for deletion. A short expiry
	// also bounds exposure if the POST commits but its response is lost.
	spec := config.Token{
		ID: "verify-" + randomID(), Subject: "verify-recovery", Scopes: []string{"ai"},
		ExpiresAt: time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second),
	}
	res, err := r.admin.request(ctx, "POST", "/admin/v1/tokens", r.opts.AdminToken, spec, 201)
	if err != nil {
		return err
	}
	var issued config.Token
	if json.Unmarshal(res.body, &issued) != nil || issued.ID != spec.ID || issued.Secret == "" || issued.Secret == r.opts.AdminToken || issued.Secret == r.opts.Token || issued.Secret == r.opts.OtherToken || issued.Secret == r.opts.BudgetToken {
		return errors.New("could not establish fresh token ownership; refusing revocation")
	}
	err = r.checkScope(ctx, spec, issued, recovery)
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, revokeErr := r.admin.request(cleanup, "DELETE", "/admin/v1/tokens/"+spec.ID, r.opts.AdminToken, nil, 204)
	if revokeErr != nil {
		return errors.Join(err, fmt.Errorf("revoke freshly issued token: %w", revokeErr))
	}
	if err != nil {
		return err
	}
	_, err = r.chat(ctx, issued.Secret, "verify-allowed", false, 401, 403)
	return err
}

func (r runner) checkScope(ctx context.Context, spec, issued config.Token, recovery bool) error {
	if issued.Subject != spec.Subject || !slices.Equal(issued.Scopes, spec.Scopes) || len(issued.Groups) != 0 || !issued.ExpiresAt.Equal(spec.ExpiresAt) {
		return errors.New("issued token does not match requested identity, scopes or expiry")
	}
	if _, err := r.completion(ctx, issued.Secret, "verify-allowed"); err != nil {
		return err
	}
	if !recovery {
		return nil
	}
	if _, err := r.chat(ctx, issued.Secret, "verify-denied", false, 403); err != nil {
		return err
	}
	if _, err := r.data.request(ctx, "POST", "/mcp", issued.Secret, object{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": object{}}, 401, 403); err != nil {
		return err
	}
	_, err := r.admin.request(ctx, "GET", "/admin/v1/catalog", issued.Secret, nil, 401, 403)
	return err
}
