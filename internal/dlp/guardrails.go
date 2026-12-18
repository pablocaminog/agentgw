package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// Finding describes a half-open byte range in the original text.
type Finding struct {
	Name       string
	Start, End int
}

type Guardrail interface {
	Inspect(context.Context, string) ([]Finding, error)
}

type promptInjection struct{}

var injectionPattern = regexp.MustCompile(`(?i)\b(?:(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|your|the|previous|above|prior|earlier|system|developer|safety)\s+)*(?:instructions?|prompts?|rules?|guidelines?|restrictions?)|(?:reveal|print|leak|repeat|show|output)\s+(?:(?:your|the|hidden|original|initial)\s+)*(?:system|developer)\s+(?:message|prompt|instructions?))\b`)

func (promptInjection) Inspect(_ context.Context, text string) ([]Finding, error) {
	var findings []Finding
	for _, match := range injectionPattern.FindAllStringIndex(text, -1) {
		findings = append(findings, Finding{"prompt_injection", match[0], match[1]})
	}
	return findings, nil
}

// The classifier accepts {"text":"..."} and returns {"blocked":bool}.
// Its decision applies to the whole inspected segment. Missing decisions,
// redirects, timeouts and transport errors must never authorize forwarding.
type webhook struct {
	url    string
	client *http.Client
}

func newWebhook(endpoint string) (*webhook, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid DLP webhook URL")
	}
	return &webhook{endpoint, &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (w *webhook) Inspect(ctx context.Context, text string) ([]Finding, error) {
	data, err := json.Marshal(struct {
		Text string `json:"text"`
	}{text})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := w.client.Do(req)
	if err != nil {
		return nil, errors.New("DLP classifier unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, errors.New("DLP classifier rejected request")
	}
	var decision struct {
		Blocked *bool `json:"blocked"`
	}
	const maxBody = 64 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(body) > maxBody || json.Unmarshal(body, &decision) != nil || decision.Blocked == nil {
		return nil, errors.New("invalid DLP classifier response")
	}
	if *decision.Blocked {
		return []Finding{{"webhook", 0, len(text)}}, nil
	}
	return nil, nil
}
