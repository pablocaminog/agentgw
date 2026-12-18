package verify

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// TrafficOptions deliberately has no destination or credentials. Unlike live
// acceptance, concurrent simulation only runs against a disposable fixture.
type TrafficOptions struct {
	Requests    int `json:"requests"`
	Concurrency int `json:"concurrency"`
	RPS         int `json:"rps"`
}

type TrafficReport struct {
	Passed     bool             `json:"passed"`
	Options    TrafficOptions   `json:"options"`
	Completed  int              `json:"completed"`
	Failed     int              `json:"failed"`
	Canceled   bool             `json:"canceled,omitempty"`
	ElapsedMS  float64          `json:"elapsed_ms"`
	Throughput float64          `json:"requests_per_second"`
	Latency    Latency          `json:"latency_ms"`
	Scenarios  []ScenarioReport `json:"scenarios"`
}

type ScenarioReport struct {
	Name       string  `json:"name"`
	Requests   int     `json:"requests"`
	Failed     int     `json:"failed"`
	FirstError string  `json:"first_error,omitempty"`
	Latency    Latency `json:"latency_ms"`
}

type Latency struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
}

// Use nearest ranks, including for small samples. The input belongs to the report builder.
func latency(samples []time.Duration) Latency {
	if len(samples) == 0 {
		return Latency{}
	}
	slices.Sort(samples)
	percentile := func(p int) float64 { return float64(samples[(len(samples)*p-1)/100]) / float64(time.Millisecond) }
	return Latency{P50: percentile(50), P95: percentile(95), P99: percentile(99)}
}

type scenario struct {
	name string
	run  func(context.Context) error
}

// Simulate validates the cold cache before measuring a deterministic workload.
// Each scenario sends exactly one client request, even if the gateway retries.
func Simulate(ctx context.Context, opts TrafficOptions) (TrafficReport, error) {
	switch {
	case opts.Requests < 1 || opts.Requests > 10000:
		return TrafficReport{}, errors.New("--requests must be 1..10000")
	case opts.Concurrency < 1 || opts.Concurrency > 64:
		return TrafficReport{}, errors.New("--concurrency must be 1..64")
	case opts.RPS < 0 || opts.RPS > 10000:
		return TrafficReport{}, errors.New("--rps must be 0..10000")
	}
	f, err := configuredFixture(ctx, trafficConfig)
	if err != nil {
		return TrafficReport{}, fmt.Errorf("start traffic fixture: %w", err)
	}
	defer f.close()
	r := newRunner(f.options)
	if err := r.cacheCheck(ctx, "MISS"); err != nil {
		return TrafficReport{}, fmt.Errorf("cache warm-up: %w", err)
	}
	return runTraffic(ctx, opts, r.workload())
}

func runTraffic(ctx context.Context, opts TrafficOptions, mix []scenario) (TrafficReport, error) {
	type sample struct {
		duration time.Duration
		err      error
	}
	// Each worker writes a distinct slot. Aggregate only after joining, so no
	// locks or percentile calculations are on the request path.
	results := make([]sample, opts.Requests)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(opts.Requests, opts.Concurrency) {
		wg.Go(func() {
			for i := range jobs {
				start := time.Now()
				err := mix[i%len(mix)].run(ctx)
				results[i] = sample{time.Since(start), err}
			}
		})
	}
	var ticks <-chan time.Time
	if opts.RPS > 0 {
		ticker := time.NewTicker(time.Second / time.Duration(opts.RPS))
		defer ticker.Stop()
		ticks = ticker.C
	}
	start := time.Now()
	n := 0
send:
	for n < opts.Requests && ctx.Err() == nil {
		if n > 0 && ticks != nil {
			select {
			case <-ticks:
			case <-ctx.Done():
				break send
			}
		}
		select {
		case jobs <- n:
			n++
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(start)
	report := TrafficReport{Options: opts, Completed: n, ElapsedMS: float64(elapsed) / float64(time.Millisecond), Canceled: ctx.Err() != nil}
	if elapsed > 0 {
		report.Throughput = float64(n) / elapsed.Seconds()
	}
	durations := make([]time.Duration, 0, n)
	for i, s := range mix[:min(n, len(mix))] {
		row := ScenarioReport{Name: s.name}
		first := len(durations)
		for j := i; j < n; j += len(mix) {
			row.Requests++
			durations = append(durations, results[j].duration)
			if err := results[j].err; err != nil {
				row.Failed++
				if row.FirstError == "" {
					row.FirstError = err.Error()
				}
			}
		}
		row.Latency = latency(durations[first:])
		report.Failed += row.Failed
		report.Scenarios = append(report.Scenarios, row)
	}
	report.Latency = latency(durations)
	if report.Canceled {
		return report, ctx.Err()
	}
	if report.Failed != 0 {
		return report, fmt.Errorf("%d requests did not match expected outcomes", report.Failed)
	}
	report.Passed = true
	return report, nil
}
