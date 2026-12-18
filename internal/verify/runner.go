// Package verify runs the production acceptance checklist over HTTP. With zero
// Options it starts an isolated gateway, SQLite database and loopback upstreams.
//
// For a live run, use a dedicated acceptance deployment. Supply both base URLs
// and four distinct bearer tokens: AdminToken (admin), Token (verify-user with
// ai and mcp), OtherToken (verify-other with mcp), BudgetToken (verify-budget
// with ai and an exhausted USD budget). Use the following fixture contract:
//
//   - verify-user and verify-recovery can call verify-allowed and verify-fallback
//     but not verify-denied. Chat completions return "verify-ok". The fallback
//     route first fails on verify-primary/verify-fail, then succeeds on
//     verify-backup/verify-ok. Streaming verify-allowed emits "verify-ok " then
//     the split literal GW_VERIFY_CANARY_3847 after a measurable first-token delay.
//   - The default portal (Code Mode off) has a pre-synced verify server with
//     service_token identity verify-service. Both MCP users can list and call
//     verify_public; only verify-user can use verify_private and verify_pending.
//     All tools are read-only and accept {}. Public returns "verify-ok" and
//     private returns "verify-ok GW_VERIFY_CANARY_3847". The newly discovered
//     verify_pending must be disabled. Do not run concurrent catalog writers.
//   - Redact the literal canary on both planes and store metadata_only audit
//     events. Honor X-Trace-Id. Disable caching for these routes and tools.
//
// Live runs make real, potentially billable calls. They temporarily approve only
// the disabled fixture tool, restore it, and issue and revoke short-lived ai-only
// tokens for verify-recovery. They never sync the live catalog or revoke supplied
// credentials. Setup and teardown of the deployment are the operator's responsibility.
package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/telemetry"
)

// Options selects either the isolated self-test (zero value) or live fixtures.
type Options struct {
	Target, AdminURL                           string
	AdminToken, Token, OtherToken, BudgetToken string
}

type Report struct {
	Passed bool    `json:"passed"`
	Checks []Check `json:"checks"`
}

type Check struct {
	Section string `json:"section"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Error   string `json:"error,omitempty"`
	TTFTMs  int64  `json:"ttft_ms,omitempty"`
}

func (report *Report) add(section, name string, err error) {
	check := Check{Section: section, Name: name, Passed: err == nil}
	if err != nil {
		check.Error = err.Error()
		report.Passed = false
	}
	report.Checks = append(report.Checks, check)
}

// Run returns the per-item report even if one or more checks fail. Setup errors
// return an empty report. Neither credentials nor response bodies enter a report.
func Run(ctx context.Context, opts Options) (Report, error) {
	selfTest := opts == (Options{})
	if selfTest {
		fixture, err := configuredFixture(ctx, autoConfig)
		if err != nil {
			return Report{}, fmt.Errorf("start acceptance fixture: %w", err)
		}
		defer fixture.close()
		opts = fixture.options
	}
	if err := validate(opts); err != nil {
		return Report{}, err
	}
	r := newRunner(opts)
	report := Report{Passed: true}
	r.appOwner(ctx, &report)
	if selfTest {
		for _, check := range r.autoScenarios(true) {
			report.add("app_owner", check.name, check.run(ctx))
		}
	}
	r.accessAdmin(ctx, &report)
	r.securityOps(ctx, &report)
	r.lifecycle(ctx, &report)
	if !report.Passed {
		return report, errors.New("acceptance checks failed")
	}
	return report, nil
}

func validate(o Options) error {
	for _, base := range []string{o.Target, o.AdminURL} {
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return errors.New("live verification requires target and admin HTTP(S) base URLs without credentials, query or fragment")
		}
	}
	seen := make(map[string]bool)
	for _, token := range []string{o.AdminToken, o.Token, o.OtherToken, o.BudgetToken} {
		if strings.TrimSpace(token) == "" || seen[token] {
			return errors.New("live verification requires distinct admin, user, other-user and exhausted-budget tokens")
		}
		seen[token] = true
	}
	return nil
}

type runner struct {
	opts        Options
	data, admin endpoint
}

func newRunner(opts Options) runner {
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return runner{opts: opts, data: endpoint{strings.TrimRight(opts.Target, "/"), client}, admin: endpoint{strings.TrimRight(opts.AdminURL, "/"), client}}
}

type endpoint struct {
	base   string
	client *http.Client
}

type response struct {
	header http.Header
	body   []byte
	trace  string
}

func randomID() string {
	var buf [16]byte
	rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

func (e endpoint) request(ctx context.Context, method, path, token string, body any, want ...int) (response, error) {
	return e.requestWithHeaders(ctx, method, path, token, body, nil, want...)
}

func (e endpoint) requestWithHeaders(ctx context.Context, method, path, token string, body any, headers map[string]string, want ...int) (response, error) {
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return response{}, err
		}
		payload = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.base+path, payload)
	if err != nil {
		return response{}, errors.New("invalid request URL")
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	trace := randomID()
	req.Header.Set("X-Trace-Id", trace)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json, text/event-stream")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := e.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return response{}, ctx.Err()
		}
		return response{}, fmt.Errorf("%s %s: transport failure", method, path)
	}
	defer res.Body.Close()
	const maxBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return response{}, errors.New("unreadable or oversized response")
	}
	for _, code := range want {
		if res.StatusCode == code {
			return response{res.Header, data, trace}, nil
		}
	}
	return response{}, fmt.Errorf("%s %s: HTTP %d, expected %v", method, path, res.StatusCode, want)
}

func (r runner) audit(ctx context.Context, trace, plane, subject string) (telemetry.Event, error) {
	res, err := r.admin.request(ctx, "GET", "/admin/v1/audit?trace_id="+trace, r.opts.AdminToken, nil, 200)
	if err != nil {
		return telemetry.Event{}, err
	}
	var events []telemetry.Event
	if json.Unmarshal(res.body, &events) != nil {
		return telemetry.Event{}, errors.New("invalid audit result")
	}
	for _, event := range events {
		if event.TraceID == trace && event.Plane == plane && event.Identity == subject && event.Status == 200 {
			return event, nil
		}
	}
	return telemetry.Event{}, errors.New("no successful audit event for this trace, plane and subject")
}
