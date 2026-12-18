package aigw

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

// semanticTier sees only inspected prompt text. Never propagate caller headers,
// follow redirects, or accept arbitrary routing instructions from the model.
func (x *inference) semanticTier(id auth.VerifiedIdentity, text string) string {
	cl := x.ai.Auto.Classifier
	if text == "" || x.health.snapshot(cl.Provider+"/"+cl.Model).Cooling {
		return ""
	}
	if _, ok := x.policy.AI(id, cl.Provider, cl.Model, x.q.model); !ok {
		return ""
	}
	p, ok := x.ai.LocalClassifierProvider()
	if !ok {
		return ""
	}
	u, err := upstreamURL(p.BaseURL, string(providers.Chat))
	if err != nil {
		return ""
	}
	timeout := cl.Timeout
	if timeout == 0 {
		timeout = 75 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(x.r.Context(), min(timeout, 100*time.Millisecond))
	defer cancel()
	data := encode(map[string]any{
		"model": cl.Model, "temperature": 0, "max_tokens": 8, "stream": false,
		"messages": []map[string]string{
			{"role": "system", "content": "Classify the task. Respond with one label only: extract, code, vision, simple, reasoning, long_context, general."},
			{"role": "user", "content": text},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(data))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
	}
	// Keep the deadline authoritative even if a transport is slow to unwind
	// cancellation. The buffered result never strands a sender on timeout.
	result := make(chan string, 1)
	go func(client *http.Client) { result <- classify(client, req) }(x.client)
	select {
	case <-ctx.Done():
		return ""
	case tier := <-result:
		return tier
	}
}

func classify(client *http.Client, req *http.Request) string {
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var body struct {
		Choices []struct {
			Message struct{ Content string }
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil || len(body.Choices) == 0 {
		return ""
	}
	tier := strings.TrimSpace(body.Choices[0].Message.Content)
	if !config.IsAutoTier(tier) {
		return ""
	}
	return tier
}
