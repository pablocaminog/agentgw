package verify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMixedTraffic(t *testing.T) {
	mix := (runner{}).workload()
	opts := TrafficOptions{Requests: 2*len(mix) + 1, Concurrency: 5}
	report, err := Simulate(t.Context(), opts)
	if err != nil || !report.Passed || report.Failed != 0 || report.Completed != opts.Requests || len(report.Scenarios) != len(mix) {
		t.Fatalf("%v: %+v", err, report)
	}
	if report.Throughput <= 0 || report.Latency.P50 <= 0 || report.Latency.P50 > report.Latency.P95 || report.Latency.P95 > report.Latency.P99 {
		t.Fatalf("invalid timings %+v", report)
	}
	for i, row := range report.Scenarios {
		want := 2
		if i == 0 {
			want++
		}
		if row.Requests != want || row.Failed != 0 {
			t.Errorf("uneven replay: %+v", row)
		}
	}
}

func TestTrafficDetectsIncorrectRPCDenial(t *testing.T) {
	// An HTTP 200 containing a successful restricted result must fail the run.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, object{"jsonrpc": "2.0", "id": 1, "result": object{"content": []object{{"type": "text", "text": "private fixture data"}}}})
	}))
	defer server.Close()
	r := newRunner(Options{Target: server.URL})
	cases := []scenario{{"denied", r.toolCheck("restricted", "verify_private", "", -32003)}, {"allowed", r.toolCheck("ok", "verify_private", "private fixture data", 0)}}
	report, err := runTraffic(t.Context(), TrafficOptions{Requests: 7, Concurrency: 2}, cases)
	if err == nil || report.Passed || report.Failed != 4 || report.Completed != 7 || report.Scenarios[0].FirstError == "" || report.Scenarios[1].Failed != 0 {
		t.Fatalf("missed unauthorized results: %+v", report)
	}
}

func TestTrafficAggregatePacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cases := []scenario{{"immediate", func(context.Context) error { return nil }}}
		report, err := runTraffic(t.Context(), TrafficOptions{Requests: 5, Concurrency: 3, RPS: 4}, cases)
		if err != nil || report.ElapsedMS != 1000 || report.Completed != 5 {
			t.Fatalf("expected one initial request and four paced starts: %v %+v", err, report)
		}
	})
}

func TestTrafficCancellationStopsDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	cases := []scenario{{"cancel", func(context.Context) error { calls.Add(1); cancel(); return nil }}}
	report, err := runTraffic(ctx, TrafficOptions{Requests: 10, Concurrency: 3, RPS: 1}, cases)
	if !errors.Is(err, context.Canceled) || report.Passed || !report.Canceled || report.Completed != 1 || calls.Load() != 1 {
		t.Fatalf("incomplete run reported incorrectly: %v %+v", err, report)
	}
}

func TestTrafficBounds(t *testing.T) {
	for _, opts := range []TrafficOptions{{0, 1, 0}, {10001, 1, 0}, {1, 0, 0}, {1, 65, 0}, {1, 1, -1}, {1, 1, 10001}} {
		if _, err := Simulate(t.Context(), opts); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
}

func TestTrafficLatencyRanks(t *testing.T) {
	samples := make([]time.Duration, 100)
	for i := range samples {
		samples[i] = time.Duration(100-i) * time.Millisecond
	}
	if got := latency(samples); got != (Latency{P50: 50, P95: 95, P99: 99}) {
		t.Fatalf("incorrect percentiles: %+v", got)
	}
}
