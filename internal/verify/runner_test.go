package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestSelfTest(t *testing.T) {
	report, err := Run(t.Context(), Options{})
	if err != nil || !report.Passed {
		t.Fatalf("self-test: %v; checks: %+v", err, report.Checks)
	}
	sections := map[string]bool{}
	var ttft int64
	for _, c := range report.Checks {
		if !c.Passed {
			t.Errorf("%s/%s failed: %s", c.Section, c.Name, c.Error)
		}
		sections[c.Section] = true
		if c.Name == "streaming_ttft" {
			ttft = c.TTFTMs
		}
	}
	for _, name := range []string{"app_owner", "access_admin", "security_ops", "platform_owner"} {
		if !sections[name] {
			t.Errorf("missing %s results", name)
		}
	}
	if ttft <= 0 {
		t.Errorf("streaming TTFT not recorded: %d", ttft)
	}
}

func liveFixture(t *testing.T) runner {
	t.Helper()
	// Live verification must not depend on the opt-in auto catalog.
	f, err := configuredFixture(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	return runner{opts: f.options, data: endpoint{f.options.Target, http.DefaultClient}, admin: endpoint{f.options.AdminURL, http.DefaultClient}}
}

func TestTarget(t *testing.T) {
	r := liveFixture(t)
	ctx := t.Context()
	// Forward to a running gateway, except for one realistic deployment
	// misconfiguration: requests hit a rate limit instead of the spend cap.
	target, err := url.Parse(r.opts.Target)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ModifyResponse = func(res *http.Response) error {
		if res.StatusCode == 429 {
			res.Header.Set("X-Gateway-Limit-Reason", "rate_limited")
		}
		return nil
	}
	front := httptest.NewServer(proxy)
	t.Cleanup(front.Close)
	opts := r.opts
	opts.Target = front.URL
	report, err := Run(ctx, opts)
	if err == nil || report.Passed {
		t.Fatal("a rate limit was accepted as a spend cap")
	}
	var failures []string
	for _, check := range report.Checks {
		if !check.Passed {
			failures = append(failures, check.Name)
		}
	}
	if len(failures) != 1 || failures[0] != "budget_exhausted" {
		t.Fatalf("expected only spend cap failure, got %+v", report.Checks)
	}
	if err := r.checkCatalog(ctx); err != nil {
		t.Fatalf("catalog not restored: %v", err)
	}
	// Reuse the original credentials and deployment. No acceptance action
	// should leave a live fixture unusable for the next run.
	report, err = Run(ctx, r.opts)
	if err != nil || !report.Passed {
		t.Fatalf("repeat verification: %v; %+v", err, report.Checks)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{opts.AdminToken, opts.Token, opts.OtherToken, opts.BudgetToken} {
		if strings.Contains(string(encoded), secret) {
			t.Error("report disclosed a supplied credential")
		}
	}
}

func TestTargetRestoresApprovalAfterCancellation(t *testing.T) {
	r := liveFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admin, err := url.Parse(r.opts.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(admin)
	var interrupted atomic.Bool
	proxy.ModifyResponse = func(res *http.Response) error {
		if res.Request.URL.Path == "/admin/v1/catalog/status" && res.StatusCode == 200 && interrupted.CompareAndSwap(false, true) {
			cancel()
		}
		return nil
	}
	front := httptest.NewServer(proxy)
	t.Cleanup(front.Close)
	throughProxy := r
	throughProxy.admin = endpoint{front.URL, front.Client()}
	if err := throughProxy.approval(ctx); err == nil || !interrupted.Load() {
		t.Fatalf("expected interruption after approved status committed, got %v", err)
	}
	if err := r.checkCatalog(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestTargetRefusesNonFixtureCatalog(t *testing.T) {
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "GET" || req.URL.Path != "/admin/v1/catalog" {
			t.Errorf("unexpected mutation %s %s", req.Method, req.URL.Path)
			w.WriteHeader(403)
			return
		}
		writeJSON(w, 200, []object{{"portal": "default", "server": "production", "kind": "tools", "name": pending, "status": "disabled"}})
	}))
	t.Cleanup(admin.Close)
	r := runner{admin: endpoint{admin.URL, admin.Client()}}
	if err := r.approval(t.Context()); err == nil {
		t.Error("accepted a different server's tool")
	}
	report := Report{Passed: true}
	r.lifecycle(t.Context(), &report)
	if report.Passed {
		t.Error("issued tokens without an acceptance fixture")
	}
}

func TestTargetRefusesForeignTokenRevocation(t *testing.T) {
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" || req.URL.Path != "/admin/v1/tokens" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(403)
			return
		}
		writeJSON(w, 201, config.Token{ID: "existing", Secret: randomID()})
	}))
	t.Cleanup(admin.Close)
	r := runner{admin: endpoint{admin.URL, admin.Client()}}
	if err := r.exerciseToken(t.Context(), false); err == nil {
		t.Fatal("trusted an unrelated token ID")
	}
}

func TestTargetRefusesPartialOptions(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		w.WriteHeader(500)
	}))
	t.Cleanup(server.Close)
	for _, o := range []Options{
		{Target: server.URL},
		{AdminURL: server.URL, AdminToken: randomID()},
		{Target: server.URL, AdminURL: server.URL, AdminToken: "admin", Token: "same", OtherToken: "same", BudgetToken: "budget"},
	} {
		if _, err := Run(t.Context(), o); err == nil {
			t.Fatal("incomplete live verification silently succeeded")
		}
	}
	if requests.Load() != 0 {
		t.Error("partial options reached a live deployment")
	}
}
