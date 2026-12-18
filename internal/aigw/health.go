package aigw

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type healthSample struct {
	TTFT, Latency time.Duration
	ErrorRate     float64
	Cooling       bool
}

type modelHealth struct {
	ttft, latency time.Duration
	errorRate     float64
	failures      int
	until         time.Time
}

type healthTracker struct {
	mu        sync.RWMutex
	models    map[string]modelHealth
	threshold int
	cooldown  time.Duration
	now       func() time.Time
}

func newHealth(a *telemetry.Recorder, threshold int, cooldown time.Duration) *healthTracker {
	if threshold == 0 {
		threshold = 3
	}
	if cooldown == 0 {
		cooldown = 30 * time.Second
	}
	h := &healthTracker{models: make(map[string]modelHealth), threshold: threshold, cooldown: cooldown, now: time.Now}
	if a == nil {
		return h
	}
	// Replay a bounded window in completion order without loading request bodies.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	events, err := a.Query(ctx, telemetry.Filter{Plane: "ai_gateway", Limit: 1000, WithoutPayload: true})
	if err != nil {
		slog.Warn("seeding model health from audit history", "error", err)
		return h
	}
	for i := range events {
		e := &events[i]
		if e.ActualProviderOrServer == "" || e.ActualModel == "" || e.RequestedTarget == "models" || strings.HasPrefix(e.RequestedTarget, "models/") {
			continue
		}
		// Only the final attempt has a recorded status. Every preceding target
		// failed, even if the final response came from cache.
		for j := 1; j < len(e.FallbackChain); j++ {
			h.update(e.FallbackChain[j-1], 0, 0, true, e.Time)
		}
		failed := retryable(e.Status)
		if e.CacheStatus == "HIT" || !failed && e.Status/100 != 2 {
			continue
		}
		// A fallback's end-to-end timings include unrelated failed attempts.
		var ttft, latency time.Duration
		if len(e.FallbackChain) <= 1 {
			ttft = time.Duration(e.TTFTMs) * time.Millisecond
			latency = time.Duration(e.DurationMs) * time.Millisecond
		}
		h.update(e.ActualProviderOrServer+"/"+e.ActualModel, ttft, latency, failed, e.Time)
	}
	return h
}

func (h *healthTracker) observe(key string, ttft, duration time.Duration, failed bool) {
	h.mu.Lock()
	h.update(key, ttft, duration, failed, h.now())
	h.mu.Unlock()
}

// Give each new measurement 20% weight. Missing timings, e.g. TTFT for a
// non-streaming response, are not zero-duration measurements.
const healthWindow = 5

func smoothDuration(prev, sample time.Duration) time.Duration {
	if sample <= 0 {
		return prev
	}
	if prev == 0 {
		return sample
	}
	return prev + (sample-prev)/healthWindow
}

// Called during construction or with the write lock held. Replay uses the
// original completion time so a restart never renews an expired cooldown.
func (h *healthTracker) update(key string, ttft, duration time.Duration, failed bool, at time.Time) {
	m, known := h.models[key]
	m.ttft = smoothDuration(m.ttft, ttft)
	m.latency = smoothDuration(m.latency, duration)
	var failure float64
	if failed {
		failure = 1
		m.failures++
		if m.failures >= h.threshold {
			m.until = at.Add(h.cooldown)
		}
	} else {
		m.failures = 0
		m.until = time.Time{}
	}
	if known {
		m.errorRate += (failure - m.errorRate) / healthWindow
	} else {
		m.errorRate = failure
	}
	h.models[key] = m
}

func (h *healthTracker) snapshot(key string) healthSample {
	h.mu.RLock()
	m := h.models[key]
	h.mu.RUnlock()
	return healthSample{TTFT: m.ttft, Latency: m.latency, ErrorRate: m.errorRate, Cooling: !m.until.IsZero() && h.now().Before(m.until)}
}
