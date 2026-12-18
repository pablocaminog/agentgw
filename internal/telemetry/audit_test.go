package telemetry

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
)

func recorder(t *testing.T, c config.TelemetryConfig) *Recorder {
	t.Helper()
	db, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r, err := New(db, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func TestPayloadStorage(t *testing.T) {
	for _, mode := range []string{"none", "metadata_only", "full"} {
		t.Run(mode, func(t *testing.T) {
			r := recorder(t, config.TelemetryConfig{PayloadStorage: mode})
			payload := json.RawMessage(`{"prompt":"private data","id":9007199254740993,"nested":[{"api_key":"secret-key"}],"message":"Bearer secret-here"}`)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			r.Record(ctx, Event{TraceID: "trace", Plane: "mcp_portal", UpstreamIdentity: "alice", UpstreamAuthMode: "per_user_oauth", Payload: payload, PayloadMode: "full", ActualModel: "demo", FallbackChain: []string{"first", "second"}, DLPFindings: []string{"email"}, Status: 200, TTFTMs: 20, TokensIn: 27, TokensOut: 3, CostUSD: 0.015})
			events, err := r.Query(t.Context(), Filter{TraceID: "trace"})
			if err != nil || len(events) != 1 {
				t.Fatalf("canceled request missing: %v %v", events, err)
			}
			e := events[0]
			if e.ID == 0 || e.PayloadMode != mode || e.UpstreamIdentity != "alice" || e.TTFTMs != 20 || e.CostUSD != 0.015 || !slices.Equal(e.FallbackChain, []string{"first", "second"}) || !slices.Equal(e.DLPFindings, []string{"email"}) {
				t.Fatalf("lost audit attributes: %+v", e)
			}
			if mode == "none" && e.PayloadBytes != 0 || mode != "none" && e.PayloadBytes != len(payload) {
				t.Errorf("payload length %d", e.PayloadBytes)
			}
			if mode == "full" {
				if !strings.Contains(string(e.Payload), "private data") || !strings.Contains(string(e.Payload), "9007199254740993") || strings.Contains(string(e.Payload), "secret-") {
					t.Fatalf("unsafe payload: %s", e.Payload)
				}
			} else if len(e.Payload) > 0 {
				t.Error("payload stored despite policy")
			}
			var stored string
			if err := r.db.QueryRow("SELECT event FROM audit_events WHERE id=?", e.ID).Scan(&stored); err != nil || strings.Contains(stored, "secret-") || strings.Contains(stored, "private data") != (mode == "full") {
				t.Fatalf("unsafe persistent event: %s (%v)", stored, err)
			}
		})
	}
}

func TestAutoAuditMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	r := recorder(t, config.TelemetryConfig{PayloadStorage: "full", Sinks: []config.Sink{
		{Type: "jsonl_file", Path: path, PayloadStorage: "metadata_only"},
	}})
	candidates := []string{"local/code", "cloud/sk-abcdefghijkl"}
	r.Record(t.Context(), Event{
		Plane: "ai_gateway", AutoTier: "code", AutoProfile: "cheap", AutoCandidates: candidates,
		EstimatedCostUSD: .01, EstimatedSavingsUSD: .03, Payload: json.RawMessage(`{"message":"private"}`),
	})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if candidates[1] != "cloud/sk-abcdefghijkl" {
		t.Fatal("audit redaction changed the caller's candidate list")
	}
	events, err := r.Query(t.Context(), Filter{WithoutPayload: true})
	if err != nil || len(events) != 1 {
		t.Fatalf("reading stored auto metadata: %v %v", events, err)
	}
	line, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var exported Event
	if err := json.Unmarshal(line, &exported); err != nil {
		t.Fatal(err)
	}
	for _, e := range []Event{events[0], exported} {
		if e.AutoTier != "code" || e.AutoProfile != "cheap" || e.EstimatedCostUSD != .01 || e.EstimatedSavingsUSD != .03 ||
			!slices.Equal(e.AutoCandidates, []string{"local/code", "cloud/[REDACTED]"}) || len(e.Payload) != 0 {
			t.Fatalf("unsafe or incomplete auto metadata: %+v", e)
		}
	}
}

func TestQueryFilters(t *testing.T) {
	r := recorder(t, config.TelemetryConfig{})
	ctx := t.Context()
	start := time.Date(2025, 10, 1, 12, 0, 0, 0, time.UTC)
	for i, e := range []Event{
		{Plane: "ai_gateway", Identity: "alice", Status: 200, TraceID: "linked"},
		{Plane: "mcp_portal", Identity: "alice", Status: 200, TraceID: "linked"},
		{Plane: "mcp_portal", Identity: "bob", Status: 403, TraceID: "denied"},
		{Plane: "ai_gateway", Identity: "alice", Status: 429, TraceID: "budget"},
	} {
		e.Time = start.Add(time.Duration(i) * time.Second)
		r.Record(ctx, e)
	}
	for _, tc := range []struct {
		filter Filter
		want   []int64
	}{
		{Filter{Plane: "mcp_portal"}, []int64{2, 3}},
		{Filter{Identity: "alice"}, []int64{1, 2, 4}},
		{Filter{TraceID: "linked"}, []int64{1, 2}},
		{Filter{Status: 429}, []int64{4}},
		{Filter{Since: start.Add(time.Second * 2)}, []int64{3, 4}},
		{Filter{TraceID: "linked", Identity: "alice", Plane: "ai_gateway", Status: 200}, []int64{1}},
		{Filter{Identity: "alice' OR 1=1 --"}, nil},
		{Filter{Limit: 2}, []int64{3, 4}},
		{Filter{AfterID: 1, Limit: 2}, []int64{2, 3}},
	} {
		events, err := r.Query(ctx, tc.filter)
		if err != nil {
			t.Fatal(err)
		}
		var got []int64
		for _, e := range events {
			got = append(got, e.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%+v: got %v want %v", tc.filter, got, tc.want)
		}
	}
}

func TestRetention(t *testing.T) {
	r := recorder(t, config.TelemetryConfig{RetentionDays: 7})
	ctx := t.Context()
	now := time.Now().UTC()
	boundary := now.AddDate(0, 0, -7)
	r.Record(ctx, Event{Time: boundary.Add(-time.Nanosecond), TraceID: "expired"})
	r.Record(ctx, Event{Time: boundary, TraceID: "retained"})
	if err := r.prune(ctx, now); err != nil {
		t.Fatal(err)
	}
	events, err := r.Query(ctx, Filter{})
	if err != nil || len(events) != 1 || events[0].TraceID != "retained" {
		t.Fatalf("retained %+v: %v", events, err)
	}
	r.Record(ctx, Event{Time: now.AddDate(0, 0, -50), TraceID: "expired"})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := New(r.db, config.TelemetryConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if n, err := reader.Count(ctx); err != nil || n != 2 {
		t.Fatalf("read-only open pruned history: %d, %v", n, err)
	}
	writer, err := New(r.db, config.TelemetryConfig{RetentionDays: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if n, err := writer.Count(ctx); err != nil || n != 1 {
		t.Fatalf("startup prune: %d records, %v", n, err)
	}
}
