package aigw

import (
	"context"
	"fmt"
	"net/http"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/config"
)

// DoctorPresets records the resolved provider protocol and credential mode.
// Only probe static keys: doctor has no user identity and must not initiate
// token exchanges, sign in, or send inference requests to test connectivity.
func (h *Handler) DoctorPresets(ctx context.Context, checks map[string]bool) {
	for name, p := range h.ai.Providers {
		if p.Preset == "" {
			continue
		}
		label := fmt.Sprintf("provider:%s preset:%s type:%s auth:%s", name, p.Preset, p.Type, p.Mode())
		switch p.Mode() {
		case "standard", "api_key", "byok":
			status, ok := h.probeModels(ctx, name, p)
			checks[label+" models:"+status] = ok
		default:
			checks[label+" models:skipped"] = true
		}
	}
}

func (h *Handler) probeModels(ctx context.Context, name string, p config.Provider) (string, bool) {
	r := (&http.Request{Method: http.MethodGet}).WithContext(ctx)
	key, err := h.credential(ctx, r, name, p)
	if err != nil || key == "" {
		return "missing-key", false
	}
	req, err := upstream(r, p, providers.Chat, "", false, key, nil)
	if err != nil {
		return "invalid-request", false
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return "unreachable", false
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return "unsupported", true
	}
	return fmt.Sprint(resp.StatusCode), resp.StatusCode >= 200 && resp.StatusCode < 300
}
