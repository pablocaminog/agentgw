package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/pablocaminog/agentgw/internal/telemetry"
)

const (
	canary   = "GW_VERIFY_CANARY_3847"
	answer   = "verify-ok"
	redacted = answer + " [REDACTED]"
)

type object = map[string]any

func chatBody(model string, stream bool) object {
	return object{
		"model": model, "stream": stream, "max_tokens": 32,
		"messages": []object{{"role": "user", "content": "acceptance check"}},
	}
}

func (r runner) chat(ctx context.Context, token, model string, stream bool, want ...int) (response, error) {
	return r.data.request(ctx, "POST", "/v1/chat/completions", token, chatBody(model, stream), want...)
}

func (r runner) completion(ctx context.Context, token, model string) (response, error) {
	res, err := r.chat(ctx, token, model, false, 200)
	if err != nil {
		return response{}, err
	}
	return res, checkCompletion(res)
}

func checkCompletion(res response) error {
	var result struct {
		Choices []struct{ Message struct{ Content string } }
	}
	if json.Unmarshal(res.body, &result) != nil || len(result.Choices) != 1 || result.Choices[0].Message.Content != answer {
		return errors.New("invalid chat completion")
	}
	return nil
}

func (r runner) appOwner(ctx context.Context, report *Report) {
	_, err := r.completion(ctx, r.opts.Token, "verify-allowed")
	report.add("app_owner", "allowed_model", err)
	_, err = r.chat(ctx, r.opts.Token, "verify-denied", false, 403)
	report.add("app_owner", "denied_model", err)
	report.add("app_owner", "budget_exhausted", r.limitCheck(r.opts.BudgetToken, "verify-allowed", "budget_exhausted")(ctx))
	report.add("app_owner", "approved_fallback", r.fallback(ctx))
}

func (r runner) limitCheck(token, model, reason string) func(context.Context) error {
	return func(ctx context.Context) error {
		res, err := r.chat(ctx, token, model, false, 429)
		if err != nil {
			return err
		}
		retry, err := strconv.Atoi(res.header.Get("Retry-After"))
		if err != nil || retry <= 0 || res.header.Get("X-Gateway-Limit-Reason") != reason {
			return errors.New("expected " + reason + " with positive Retry-After")
		}
		return nil
	}
}

func (r runner) fallbackResponse(ctx context.Context) error {
	res, err := r.completion(ctx, r.opts.Token, "verify-fallback")
	if err != nil {
		return err
	}
	if res.header.Get("X-Gateway-Provider") != "verify-backup" || res.header.Get("X-Gateway-Fallback-Chain") != "verify-primary/verify-fail,verify-backup/verify-ok" {
		return errors.New("unexpected fallback provider or chain")
	}
	return nil
}

func (r runner) fallback(ctx context.Context) error {
	res, err := r.completion(ctx, r.opts.Token, "verify-fallback")
	if err != nil {
		return err
	}
	e, err := r.audit(ctx, res.trace, "ai_gateway", "verify-user")
	if err != nil {
		return err
	}
	if res.header.Get("X-Gateway-Provider") != "verify-backup" || e.ActualProviderOrServer != "verify-backup" || e.ActualModel != "verify-ok" || !slices.Equal(e.FallbackChain, []string{"verify-primary/verify-fail", "verify-backup/verify-ok"}) {
		return errors.New("header or audit did not show the approved fallback after primary failure")
	}
	return nil
}

func (r runner) securityOps(ctx context.Context, report *Report) {
	stream, err := r.chat(ctx, r.opts.Token, "verify-allowed", true, 200)
	if err == nil {
		err = checkStream(stream)
	}
	report.add("security_ops", "stream_redaction", err)
	model, err := r.inspected(ctx, stream.trace, "ai_gateway")
	report.add("security_ops", "model_audit_and_payload_policy", err)
	var timingErr error
	if model.TTFTMs <= 0 {
		timingErr = errors.New("missing streaming time to first token")
	}
	report.add("security_ops", "streaming_ttft", timingErr)
	report.Checks[len(report.Checks)-1].TTFTMs = model.TTFTMs

	tool, err := r.call(ctx, r.opts.Token, "verify_private")
	if err == nil && (tool.text != redacted || tool.code != 0) {
		err = errors.New("tool result did not redact the canary")
	}
	report.add("security_ops", "tool_redaction", err)
	_, err = r.inspected(ctx, tool.trace, "mcp_portal")
	report.add("security_ops", "tool_audit_and_payload_policy", err)
}

func (r runner) inspected(ctx context.Context, trace, plane string) (telemetry.Event, error) {
	if trace == "" {
		return telemetry.Event{}, errors.New("no completed request to audit")
	}
	e, err := r.audit(ctx, trace, plane, "verify-user")
	if err != nil {
		return telemetry.Event{}, err
	}
	if e.PayloadMode != "metadata_only" || len(e.Payload) != 0 {
		return e, errors.New("expected metadata_only with no retained payload")
	}
	if len(e.DLPFindings) == 0 {
		return e, errors.New("audit did not record a DLP finding")
	}
	return e, nil
}

// Reassemble the deltas: looking for the complete canary in the wire bytes
// alone would miss a leak split across two otherwise valid JSON frames.
func checkStream(res response) error {
	if !strings.HasPrefix(res.header.Get("Content-Type"), "text/event-stream") {
		return errors.New("expected a streaming SSE response")
	}
	var content strings.Builder
	done := false
	for line := range bytes.Lines(res.body) {
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			continue
		}
		data = bytes.TrimSpace(data)
		if bytes.Equal(data, []byte("[DONE]")) {
			done = true
			continue
		}
		var chunk struct {
			Choices []struct{ Delta struct{ Content string } }
		}
		if done || json.Unmarshal(data, &chunk) != nil {
			return errors.New("malformed SSE chat completion")
		}
		for _, choice := range chunk.Choices {
			content.WriteString(choice.Delta.Content)
		}
	}
	if !done || content.String() != redacted {
		return errors.New("stream did not finish with a redacted canary")
	}
	return nil
}
