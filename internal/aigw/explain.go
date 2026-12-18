package aigw

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

func (h *Handler) isAuto(name string) bool {
	return h.ai.Auto.Enabled && (name == "auto" || strings.HasPrefix(name, "auto:"))
}

// Explain avoids normal startup: no provider clients, catalog discovery, grant
// reconciliation, webhooks or reservations. The local DLP rules still apply.
func Explain(ctx context.Context, db *sql.DB, c config.Config, id auth.VerifiedIdentity, model, path, strategy string, data []byte) (*Decision, error) {
	q, ok := endpoint(path)
	if !ok || q.models || q.api == providers.Model {
		return nil, errors.New("expected a supported inference endpoint")
	}
	h := &Handler{ai: c.AIGateway}
	if !h.isAuto(model) {
		return nil, errors.New("explain requires an enabled auto profile")
	}
	body, err := decode(data)
	if err != nil {
		return nil, errors.New("expected one JSON request object")
	}
	if q.api.Provider() != "gemini" {
		body["model"] = model
	}
	q.model = model
	if err := q.parseBody(body); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-AGW-Auto-Strategy", strategy)
	c.DLP.Webhook = ""
	h.dlp, err = dlp.New(c.DLP)
	if err != nil {
		return nil, err
	}
	x := inference{Handler: h, r: req, q: q}
	if err := providers.Inspect(q.body, x.scan); err != nil {
		return nil, errors.New("dlp_blocked")
	}
	x.input = (len(encode(q.body)) + 3) / 4
	limit, err := q.maxOutput()
	if err != nil {
		return nil, err
	}
	h.policy, err = policy.New(db, c)
	if err != nil {
		return nil, err
	}
	a, err := telemetry.New(db, config.TelemetryConfig{})
	if err != nil {
		return nil, err
	}
	defer a.Close()
	cfg := c.AIGateway.Auto.Health
	h.health = newHealth(a, cfg.ErrorThreshold, cfg.Cooldown)
	_, _, decision := x.autoRoute(id, limit, true)
	return decision, nil
}
