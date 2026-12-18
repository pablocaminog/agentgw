package aigw

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/config"
)

func cost(p config.Price, input, output int) float64 {
	return (float64(input)*p.Input + float64(output)*p.Output) / 1e6
}
func (x *inference) charge(u providers.Usage, outputBytes int) {
	// Some compatible providers omit usage, especially in streaming mode.
	// Do not silently treat such completions as free.
	if u.Input == 0 && u.Output == 0 {
		u.Input = x.input
		u.Output = (outputBytes + 3) / 4
		x.e.UsageSource = "estimated"
	} else {
		x.e.UsageSource = "reported"
	}
	x.e.CachedTokens = u.Cached
	x.e.ReasoningTokens = u.Reasoning
	x.e.TokensIn = u.Input
	x.e.TokensOut = u.Output
	x.e.CostUSD = cost(x.ai.Pricing[x.e.ActualProviderOrServer+"/"+x.e.ActualModel], u.Input, u.Output)
}
func (x *inference) respond(resp *http.Response, api providers.API, k responseKey) {
	if x.q.stream || strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		x.stream(resp, api)
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		x.fail(502, "invalid_upstream_response")
		return
	}
	b, err := decode(data)
	if err != nil {
		x.fail(502, "invalid_upstream_response")
		return
	}
	var usage providers.Usage
	usage.Observe(b)
	outputBytes := len(data)
	if x.q.api == providers.Embeddings || x.q.api == providers.Embed || x.q.api == providers.BatchEmbed {
		outputBytes = 0
	}
	x.charge(usage, outputBytes)
	if err := providers.Inspect(b, x.scan); err != nil {
		x.fail(403, "dlp_blocked")
		return
	}
	out, err := providers.Translate(api, x.q.api, x.e.ActualModel, b, usage)
	if err != nil {
		x.fail(502, "invalid_upstream_response")
		return
	}
	data = encode(out)
	if out["error"] != nil || api == providers.Responses && out["status"] == "failed" {
		x.e.ErrorCode = "upstream_error"
	} else if resp.StatusCode == 200 && !strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") {
		if err := x.store(x.r.Context(), k, data); err != nil {
			slog.WarnContext(x.r.Context(), "response cache write failed")
		}
	}
	x.json(resp.StatusCode, data)
}
func (x *inference) stream(resp *http.Response, api providers.API) {
	x.e.Stream = true
	x.e.CacheStatus = "BYPASS"
	ctx := x.r.Context()
	controller := http.NewResponseController(x.w)
	emit := func(event string, b []byte) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if x.e.Status == 0 {
			x.e.Status = 200
			x.headers()
			x.w.Header().Set("Content-Type", "text/event-stream")
			x.w.Header().Set("Cache-Control", "no-store")
			x.w.Header().Set("X-Accel-Buffering", "no")
			x.w.WriteHeader(200)
		}
		if event != "" {
			if strings.ContainsAny(event, "\r\n") {
				return errors.New("invalid SSE event name")
			}
			if _, err := fmt.Fprintf(x.w, "event: %s\n", event); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(x.w, "data: %s\n\n", b); err != nil {
			return err
		}
		return controller.Flush()
	}
	result, err := providers.Relay(ctx, resp.Body, api, x.q.api, x.e.ActualModel, x.dlp, x.start, emit)
	x.e.TTFTMs = result.TTFTMs
	for _, name := range result.Findings {
		if !slices.Contains(x.e.DLPFindings, name) {
			x.e.DLPFindings = append(x.e.DLPFindings, name)
		}
	}
	x.charge(result.Usage, result.OutputBytes)
	if err != nil {
		status, code := 502, "upstream_stream_error"
		if errors.Is(err, providers.ErrBlocked) {
			status, code = 403, "dlp_blocked"
		}
		if ctx.Err() != nil {
			x.e.Status, x.e.ErrorCode = 499, "request_cancelled"
			return
		}
		if x.e.Status == 0 {
			x.fail(status, code)
			return
		}
		// HTTP is committed: terminate with an error, never a success marker
		// or a second provider's deltas. Audit the logical failure separately.
		x.e.Status, x.e.ErrorCode = status, code
		_ = emit("error", encode(map[string]any{"type": "error", "error": map[string]string{"type": code, "message": code}}))
	}
}
