package aigw

import (
	"sync"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

func TestHealthTracker(t *testing.T) {
	const key = "vendor/chat"
	now := time.Unix(100, 0)
	h := newHealth(nil, 2, time.Minute)
	h.now = func() time.Time { return now }
	h.observe(key, 100*time.Millisecond, 300*time.Millisecond, false)
	h.observe(key, 200*time.Millisecond, 500*time.Millisecond, false)
	h.observe(key, 0, 0, true)
	if got := h.snapshot(key); got.TTFT != 120*time.Millisecond || got.Latency != 340*time.Millisecond || got.ErrorRate != 0.2 || got.Cooling {
		t.Fatalf("missing timings changed the EWMA or a single failure tripped cooldown: %+v", got)
	}
	h.observe(key, 0, time.Second, false)
	h.observe(key, 0, 0, true)
	if got := h.snapshot(key); got.Cooling || got.TTFT != 120*time.Millisecond || got.Latency != 472*time.Millisecond {
		t.Fatalf("non-streaming success did not reset the failure streak: %+v", got)
	}
	h.observe(key, 0, 0, true)
	now = now.Add(time.Minute - time.Nanosecond)
	if !h.snapshot(key).Cooling || h.snapshot("other/chat") != (healthSample{}) || h.snapshot("vendor/other") != (healthSample{}) {
		t.Fatal("cooldown did not isolate the failing provider/model")
	}
	now = now.Add(time.Nanosecond)
	if h.snapshot(key).Cooling {
		t.Fatal("cooldown did not expire")
	}
	h.observe(key, 0, 0, true)
	if !h.snapshot(key).Cooling {
		t.Fatal("failed probe did not reopen cooldown")
	}
	before := h.snapshot(key).ErrorRate
	h.observe(key, time.Millisecond, time.Second, false)
	if got := h.snapshot(key); got.Cooling || got.ErrorRate >= before || got.ErrorRate <= 0 {
		t.Fatalf("successful recovery lost error history or failed to clear cooldown: %+v", got)
	}
}

func TestHealthTrackerAuditReplay(t *testing.T) {
	a := testHandler(t, config.AIGatewayConfig{}).audit
	now := time.Unix(1000, 0).UTC()
	for _, event := range []telemetry.Event{
		{Time: now.Add(-2 * time.Minute), ActualModel: "expired", Status: 503},
		{ActualModel: "chat", Status: 200, TTFTMs: 100, DurationMs: 200},
		{ActualModel: "chat", Status: 200, TTFTMs: 50, DurationMs: 100},
		{ActualModel: "chat", Status: 429},
		{ActualModel: "chat", Status: 200, CacheStatus: "HIT", DurationMs: 1},
		{ActualModel: "chat", Status: 499, DurationMs: 10},
		{ActualModel: "chat", RequestedTarget: "models/chat", Status: 200, DurationMs: 3},
		{ActualModel: "backup", Status: 200, DurationMs: 800, FallbackChain: []string{"p/first", "p/second", "p/backup"}},
		{ActualModel: "backup", Status: 200, DurationMs: 40},
	} {
		event.Plane = "ai_gateway"
		event.ActualProviderOrServer = "p"
		if event.Time.IsZero() {
			event.Time = now.Add(-time.Second)
		}
		a.Record(t.Context(), event)
	}
	a.Record(t.Context(), telemetry.Event{Plane: "mcp_portal", ActualProviderOrServer: "p", ActualModel: "chat", Time: now, Status: 200, DurationMs: 1})
	h := newHealth(a, 1, time.Minute)
	h.now = func() time.Time { return now }
	if got := h.snapshot("p/chat"); !got.Cooling || got.ErrorRate != 0.2 || got.TTFT != 90*time.Millisecond || got.Latency != 180*time.Millisecond {
		t.Fatalf("incorrect replay order, status or timing: %+v", got)
	}
	if got := h.snapshot("p/expired"); got.Cooling || got.ErrorRate != 1 {
		t.Fatalf("restart should preserve errors without renewing cooldown: %+v", got)
	}
	if !h.snapshot("p/first").Cooling || !h.snapshot("p/second").Cooling {
		t.Fatal("successful fallback hid upstream failures")
	}
	if got := h.snapshot("p/backup"); got.Cooling || got.ErrorRate != 0 || got.Latency != 40*time.Millisecond {
		t.Fatalf("attributed fallback failures or end-to-end duration to the backup: %+v", got)
	}
}

func TestHealthTrackerConcurrent(t *testing.T) {
	h := newHealth(nil, 20, time.Minute)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			h.observe("p/m", 0, time.Second, true)
			if h.snapshot("p/m").ErrorRate != 1 {
				t.Error("lost failures during concurrent reads")
			}
		})
	}
	wg.Wait()
	if !h.snapshot("p/m").Cooling {
		t.Fatal("lost concurrent attempts before cooldown")
	}
}
