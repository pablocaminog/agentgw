package approval

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

const testOrigin = "https://gateway.example"

type reviewMail struct {
	mu        sync.Mutex
	to, links []string
	err       error
}

func (m *reviewMail) Send(_ context.Context, to, link string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.to = append(m.to, to)
	m.links = append(m.links, link)
	return m.err
}

func reviewFixture(t *testing.T, audit *telemetry.Recorder) (*Manager, *reviewMail, *http.ServeMux, context.Context, Action) {
	mail := new(reviewMail)
	manager := New(testOrigin+"/", config.ApprovalConfig{
		TTL: time.Minute, Contacts: map[string]string{"alice": "alice@example.org", "bob": "bob@example.org"},
	}, mail, audit)
	mux := http.NewServeMux()
	manager.Register(mux)
	ctx := auth.WithIdentity(t.Context(), auth.VerifiedIdentity{
		Subject: "alice", Email: "untrusted@example.org", Issuer: "issuer-a", TokenID: "key-1", AuthMethod: "token",
		Groups: []string{"staff", "operators"}, Scopes: []string{"mcp"},
	})
	action := Action{Portal: "ops", Server: "tickets", Kind: "tools", Name: "add_note", Alias: "write", SchemaHash: "hash-1",
		Arguments: map[string]any{"id": 42, "note": map[string]any{"text": "private <script>"}},
	}
	return manager, mail, mux, ctx, action
}

func openReview(t *testing.T, mux *http.ServeMux, link string) url.Values {
	t.Helper()
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, link+"&decision=approve", nil))
	body := w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "<script>") {
		t.Fatalf("unsafe or inaccessible review: %d", w.Code)
	}
	for _, expected := range []string{"alice", "issuer-a", "ops", "tickets", "tool", "add_note", "write", "hash-1", "private", "42"} {
		if !strings.Contains(body, expected) {
			t.Fatalf("review missing %q", expected)
		}
	}
	form := make(url.Values)
	for _, match := range regexp.MustCompile(`name="(token|csrf)" value="([^"]+)"`).FindAllStringSubmatch(body, -1) {
		form.Set(match[1], match[2])
	}
	if form.Get("token") == "" || form.Get("csrf") == "" {
		t.Fatal("missing review form credentials")
	}
	return form
}

func postReview(mux *http.ServeMux, form url.Values, origin string) int {
	r := httptest.NewRequest(http.MethodPost, testOrigin+"/approvals/review", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w.Code
}

func TestActionReview(t *testing.T) {
	self := config.Approval{Mode: "self"}
	independent := config.Approval{Mode: "third_party", Email: "reviewer@example.org"}
	t.Run("immutable proposal and exact retry", func(t *testing.T) {
		m, mail, mux, ctx, action := reviewFixture(t, nil)
		first := m.Check(ctx, self, action)
		if first.State != "pending" || first.ID == "" || !slices.Equal(mail.to, []string{"alice@example.org"}) {
			t.Fatalf("expected pending self review, got %+v, %v", first, mail.to)
		}
		action.Arguments["note"].(map[string]any)["text"] = "changed"
		form := openReview(t, mux, mail.links[0])
		form.Set("decision", "approve")
		if code := postReview(mux, form, testOrigin); code != 200 {
			t.Fatalf("approve: %d", code)
		}
		if got := m.Check(ctx, self, action); got.State != "pending" || got.ID == first.ID {
			t.Fatalf("granted changed arguments: %+v", got)
		}
		action.Arguments = map[string]any{"note": map[string]any{"text": "private <script>"}, "id": 42}
		for _, change := range []func(*Action){
			func(a *Action) { a.Portal = "other" }, func(a *Action) { a.Server = "other" },
			func(a *Action) { a.Kind = "other" }, func(a *Action) { a.Name = "other" },
			func(a *Action) { a.Alias = "other" }, func(a *Action) { a.SchemaHash = "hash-2" },
		} {
			other := action
			change(&other)
			if got := m.Check(ctx, self, other); got.State != "pending" || got.ID == first.ID {
				t.Fatalf("granted different action: %+v", got)
			}
		}
		for _, change := range []func(*auth.VerifiedIdentity){
			func(id *auth.VerifiedIdentity) { id.Subject = "bob" }, func(id *auth.VerifiedIdentity) { id.Issuer = "issuer-b" },
			func(id *auth.VerifiedIdentity) { id.TokenID = "key-2" }, func(id *auth.VerifiedIdentity) { id.AuthMethod = "jwt" },
			func(id *auth.VerifiedIdentity) { id.Scopes = []string{"mcp", "extra"} },
		} {
			other := auth.Identity(ctx)
			change(&other)
			if got := m.Check(auth.WithIdentity(ctx, other), self, action); got.State != "pending" || got.ID == first.ID {
				t.Fatalf("granted different identity: %+v", got)
			}
		}
		if got := m.Check(ctx, independent, action); got.State != "pending" || got.ID == first.ID {
			t.Fatalf("granted different reviewer: %+v", got)
		}
		if got := m.Check(ctx, self, action); got.State != "approved" || got.ID != first.ID {
			t.Fatalf("exact retry was not granted: %+v", got)
		}
		if got := m.Check(ctx, self, action); got.State != "pending" || got.ID == first.ID {
			t.Fatalf("grant reused: %+v", got)
		}
	})

	t.Run("explicit denial and minimal audit", func(t *testing.T) {
		db, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		audit, err := telemetry.New(db, config.TelemetryConfig{PayloadStorage: "full"})
		if err != nil {
			t.Fatal(err)
		}
		defer audit.Close()
		m, mail, mux, ctx, action := reviewFixture(t, audit)
		first := m.Check(ctx, independent, action)
		if !slices.Equal(mail.to, []string{independent.Email}) || strings.Contains(mail.links[0], "private") || strings.Contains(mail.links[0], first.ID) {
			t.Fatal("review mail did not isolate the independent capability")
		}
		form := openReview(t, mux, mail.links[0])
		form.Set("decision", "approve")
		for _, origin := range []string{"", "null", "https://foreign.example"} {
			if code := postReview(mux, form, origin); code != 403 {
				t.Fatalf("untrusted origin: %d", code)
			}
		}
		csrf := form.Get("csrf")
		form.Set("csrf", "wrong")
		if code := postReview(mux, form, testOrigin); code != 403 {
			t.Fatalf("forged CSRF: %d", code)
		}
		form.Set("csrf", csrf)
		form.Add("decision", "deny")
		if code := postReview(mux, form, testOrigin); code != 400 {
			t.Fatalf("ambiguous decision: %d", code)
		}
		if retry := m.Check(ctx, independent, action); retry != first || retry.State != "pending" || len(mail.links) != 1 {
			t.Fatalf("GET or invalid POST made a decision: %+v", retry)
		}
		form.Set("decision", "deny")
		if code := postReview(mux, form, testOrigin); code != 200 {
			t.Fatalf("deny: %d", code)
		}
		form.Set("decision", "approve")
		if code := postReview(mux, form, testOrigin); code != 410 {
			t.Fatalf("link replay: %d", code)
		}
		if got := m.Check(ctx, independent, action); got.State != "denied" || got.ID != first.ID || len(mail.links) != 1 {
			t.Fatalf("denial lost: %+v", got)
		}
		events, err := audit.Query(ctx, telemetry.Filter{Plane: "mcp_portal"})
		if err != nil || len(events) != 1 {
			t.Fatalf("audit count: %d, %v", len(events), err)
		}
		e := events[0]
		if e.Operation != "approval/decision" || e.ApprovalID != first.ID || e.ApprovalMode != "third_party" || e.ApprovalState != "denied" || e.Identity != "alice" || e.Issuer != "issuer-a" || e.ActualProviderOrServer != "tickets" || e.Tool != "add_note" {
			t.Fatal("decision not associated with the original caller")
		}
		encoded, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, sensitive := range []string{"private", "@example.org", form.Get("token"), csrf} {
			if strings.Contains(string(encoded), sensitive) {
				t.Fatal("sensitive review data leaked to audit")
			}
		}
	})

	t.Run("single use under contention", func(t *testing.T) {
		m, mail, mux, ctx, action := reviewFixture(t, nil)
		const n = 16
		var wg sync.WaitGroup
		var results [n]Result
		concurrentCheck := func() {
			for i := range n {
				wg.Go(func() { results[i] = m.Check(ctx, self, action) })
			}
			wg.Wait()
		}
		concurrentCheck()
		if len(mail.links) != 1 {
			t.Fatalf("sent %d links", len(mail.links))
		}
		for _, r := range results {
			if r != results[0] || r.State != "pending" {
				t.Fatalf("unexpected request: %+v", r)
			}
		}
		form := openReview(t, mux, mail.links[0])
		form.Set("decision", "approve")
		var codes [n]int
		for i := range n {
			wg.Go(func() { codes[i] = postReview(mux, form, testOrigin) })
		}
		wg.Wait()
		wins := 0
		for _, code := range codes {
			switch code {
			case 200:
				wins++
			case 410:
			default:
				t.Fatalf("unexpected review status: %d", code)
			}
		}
		if wins != 1 {
			t.Fatalf("accepted %d decisions", wins)
		}
		concurrentCheck()
		grants := 0
		for _, r := range results {
			if r.State == "approved" {
				grants++
			}
		}
		if grants != 1 || len(mail.links) != 2 {
			t.Fatalf("%d grants, %d links", grants, len(mail.links))
		}
	})

	t.Run("expired links and grants", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m, mail, mux, ctx, action := reviewFixture(t, nil)
			m.Check(ctx, self, action)
			form := openReview(t, mux, mail.links[0])
			form.Set("decision", "approve")
			time.Sleep(time.Minute)
			if code := postReview(mux, form, testOrigin); code != 410 {
				t.Fatalf("expired link: %d", code)
			}
			pending := m.Check(ctx, self, action)
			form = openReview(t, mux, mail.links[1])
			form.Set("decision", "approve")
			if code := postReview(mux, form, testOrigin); code != 200 {
				t.Fatalf("approve: %d", code)
			}
			time.Sleep(time.Minute)
			if got := m.Check(ctx, self, action); got.State != "pending" || got.ID == pending.ID {
				t.Fatalf("expired grant: %+v", got)
			}
		})
	})

	t.Run("no delivery or reviewer bypass", func(t *testing.T) {
		m, mail, mux, ctx, action := reviewFixture(t, nil)
		if got := m.Check(ctx, config.Approval{Mode: "auto"}, action); got.State != "auto" {
			t.Fatal(got)
		}
		if got := m.Check(ctx, config.Approval{Mode: "third_party", Email: "ALICE@example.org"}, action); got.State != "unavailable" {
			t.Fatal(got)
		}
		unknown := auth.WithIdentity(ctx, auth.VerifiedIdentity{Subject: "unknown", Email: "unknown@example.org"})
		for _, rule := range []config.Approval{self, independent} {
			if got := m.Check(unknown, rule, action); got.State != "unavailable" {
				t.Fatal(got)
			}
		}
		if len(mail.links) != 0 {
			t.Fatal("mailed an untrusted reviewer")
		}
		mail.err = errors.New("delivery failed")
		if got := m.Check(ctx, self, action); got.State != "unavailable" {
			t.Fatal(got)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, mail.links[0], nil))
		if w.Code != 410 || strings.Contains(w.Body.String(), "private") {
			t.Fatal("partial delivery exposed review")
		}
		mail.err = nil
		if got := m.Check(ctx, self, action); got.State != "pending" || len(mail.links) != 2 || mail.links[0] == mail.links[1] {
			t.Fatal("delivery retry not isolated")
		}
	})

	t.Run("capacity never evicts a live review", func(t *testing.T) {
		m, mail, mux, ctx, action := reviewFixture(t, nil)
		m.Check(ctx, self, action)
		other := action
		for i := 1; i < maxRequests; i++ {
			other.Name = strconv.Itoa(i)
			if got := m.Check(ctx, self, other); got.State != "pending" {
				t.Fatal(got)
			}
		}
		other.Name = "overflow"
		if got := m.Check(ctx, self, other); got.State != "unavailable" || len(mail.links) != maxRequests {
			t.Fatal("overflow accepted")
		}
		form := openReview(t, mux, mail.links[0])
		form.Set("decision", "approve")
		if code := postReview(mux, form, testOrigin); code != 200 {
			t.Fatalf("approve: %d", code)
		}
		if got := m.Check(ctx, self, action); got.State != "approved" {
			t.Fatal(got)
		}
		if got := m.Check(ctx, self, other); got.State != "pending" {
			t.Fatal("capacity not released")
		}
	})
}
