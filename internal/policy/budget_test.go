package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
)

func budgetEngine(t *testing.T) (*Engine, func(time.Duration)) {
	t.Helper()
	db, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e, err := New(db, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 45, 0, time.UTC)
	e.now = func() time.Time { return now }
	return e, func(delta time.Duration) { now = now.Add(delta) }
}

func TestBudgetUsage(t *testing.T) {
	e, advance := budgetEngine(t)
	ctx := t.Context()
	p := config.AIPolicy{ID: "shared", BudgetUSD: 1, RPM: 2, Window: time.Minute}
	check := func(p config.AIPolicy, want float64) {
		t.Helper()
		used, err := e.BudgetUsage(ctx, p)
		if err != nil || used != want {
			t.Fatalf("%s budget usage: got $%v, %v; want $%v", p.ID, used, err, want)
		}
	}
	check(p, 0)
	a, err := e.Reserve(ctx, p, auth.VerifiedIdentity{Subject: "alice"}, 1, 0.7)
	if err != nil {
		t.Fatal(err)
	}
	check(p, 0.7)
	check(config.AIPolicy{ID: "other", BudgetUSD: 1, Window: p.Window}, 0)
	// Reads must not consume the second admission or change either reservation.
	b, err := e.Reserve(ctx, p, auth.VerifiedIdentity{Subject: "bob"}, 1, 0.3)
	if err != nil {
		t.Fatal(err)
	}
	check(p, 1)
	if err := a.Finish(ctx, 1, 0.12); err != nil {
		t.Fatal(err)
	}
	check(p, 0.42)
	advance(15 * time.Second)
	check(p, 0)
	if err := b.Finish(ctx, 1, 0.2); err != nil {
		t.Fatal(err)
	}
	check(p, 0)
}

func TestBudgetAndRateLimit(t *testing.T) {
	id := auth.VerifiedIdentity{Subject: "alice"}
	reserve := func(t *testing.T, e *Engine, p config.AIPolicy, tokens int, usd float64) *Reservation {
		t.Helper()
		r, err := e.Reserve(t.Context(), p, id, tokens, usd)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	deny := func(t *testing.T, e *Engine, p config.AIPolicy, tokens int, usd float64, reason string, retry int) {
		t.Helper()
		_, err := e.Reserve(t.Context(), p, id, tokens, usd)
		var limit *LimitError
		if !errors.As(err, &limit) || limit.Reason != reason || limit.RetryAfter != retry {
			t.Fatalf("got %#v, want %s with retry %d", err, reason, retry)
		}
	}
	t.Run("rolling RPM retains failures across minute boundary", func(t *testing.T) {
		e, advance := budgetEngine(t)
		p := config.AIPolicy{ID: "rate", RPM: 1, BudgetUSD: 1, Window: time.Minute}
		r := reserve(t, e, p, 30, 1)
		if err := r.Finish(t.Context(), 0, 0); err != nil {
			t.Fatal(err)
		}
		advance(20*time.Second + 100*time.Millisecond)
		deny(t, e, p, 30, 1, "rate_limited", 40)
		advance(40 * time.Second)
		reserve(t, e, p, 30, 1)
	})
	t.Run("TPM reconciles estimates and computes expiry", func(t *testing.T) {
		e, advance := budgetEngine(t)
		p := config.AIPolicy{ID: "tokens", TPM: 10}
		r := reserve(t, e, p, 10, 0)
		deny(t, e, p, 1, 0, "rate_limited", 60)
		if err := r.Finish(t.Context(), 3, 0); err != nil {
			t.Fatal(err)
		}
		advance(10 * time.Second)
		reserve(t, e, p, 7, 0)
		advance(20 * time.Second)
		deny(t, e, p, 3, 0, "rate_limited", 30)
		deny(t, e, p, 4, 0, "rate_limited", 40)
		advance(30 * time.Second)
		reserve(t, e, p, 3, 0)
	})
	t.Run("dollars independent of rate and settled once", func(t *testing.T) {
		e, advance := budgetEngine(t)
		p := config.AIPolicy{ID: "dollars", RPM: 2, BudgetUSD: 0.3, Window: time.Minute}
		r := reserve(t, e, p, 1, 0.3)
		deny(t, e, p, 1, 0.01, "budget_exhausted", 15)
		for range 2 {
			if err := r.Finish(t.Context(), 1, 0.1); err != nil {
				t.Fatal(err)
			}
		}
		r = reserve(t, e, p, 1, 0.2)
		advance(time.Minute)
		if err := r.Finish(t.Context(), 1, 0.25); err != nil {
			t.Fatal(err)
		}
		reserve(t, e, p, 1, 0.3)
	})
	t.Run("concurrent reservations share one policy cap", func(t *testing.T) {
		e, _ := budgetEngine(t)
		p := config.AIPolicy{ID: "team", BudgetUSD: 1}
		const callers = 20
		results := make(chan error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() {
				_, err := e.Reserve(t.Context(), p, auth.VerifiedIdentity{Subject: fmt.Sprint(i)}, 1, 0.1)
				results <- err
			})
		}
		wg.Wait()
		close(results)
		allowed := 0
		for err := range results {
			if err == nil {
				allowed++
				continue
			}
			var limit *LimitError
			if !errors.As(err, &limit) || limit.Reason != "budget_exhausted" {
				t.Fatal(err)
			}
		}
		if allowed != 10 {
			t.Fatalf("reserved %d tenths against $1", allowed)
		}
		p.ID = "another"
		reserve(t, e, p, 1, 1)
	})
	t.Run("alerts use actual spend and reset per window", func(t *testing.T) {
		e, advance := budgetEngine(t)
		events := make(chan budgetAlert, 10)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var event budgetAlert
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("unexpected webhook %s %s", r.Method, r.Header.Get("Content-Type"))
			}
			if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
				t.Error(err)
			}
			events <- event
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()
		p := config.AIPolicy{ID: "alerts", BudgetUSD: 1, Window: time.Minute, Alerts: []float64{0.8, 0.8, 0.95}, Webhook: server.URL}
		for window := range 2 {
			for _, charge := range []struct{ estimate, actual float64 }{{1, 0.75}, {0.05, 0.05}, {0.05, 0.05}, {0.1, 0.1}} {
				r := reserve(t, e, p, 1, charge.estimate)
				if err := r.Finish(t.Context(), 1, charge.actual); err != nil {
					t.Fatal(err)
				}
			}
			want := map[float64]float64{0.8: 0.8, 0.95: 0.95}
			for len(want) > 0 {
				select {
				case event := <-events:
					spent, ok := want[event.Threshold]
					if !ok || event.WindowStart.Minute() != window || event.PolicyID != p.ID || event.SpentUSD != spent || event.BudgetUSD != 1 {
						t.Fatalf("unexpected or duplicate alert: %+v", event)
					}
					delete(want, event.Threshold)
				case <-time.After(2 * time.Second):
					t.Fatalf("missing alerts: %v", want)
				}
			}
			advance(time.Minute)
		}
	})
}
