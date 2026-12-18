package telemetry

import (
	"encoding/json"
	"errors"
	"github.com/pablocaminog/agentgw/internal/config"
	"strings"
	"testing"
	"time"
)

func TestAnalytics(t *testing.T) {
	r := recorder(t, config.TelemetryConfig{PayloadStorage: "full"})
	ctx := t.Context()
	start := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	q := AnalyticsQuery{Since: start, Until: start.Add(24 * time.Hour), Limit: 2, GroupBy: "model", RankBy: "cost"}
	r.Record(ctx, Event{Time: start.Add(-time.Minute), Plane: "ai_gateway", CostUSD: 40, Status: 200})
	r.Record(ctx, Event{Time: q.Until, Plane: "ai_gateway", CostUSD: 100, Status: 200})
	for i := 1; i <= 1024; i++ {
		r.Record(ctx, Event{Time: start, Plane: "ai_gateway", Status: 200, ActualModel: "small", App: "worker", DurationMs: int64(i), TokensIn: 4, TokensOut: 3, CachedTokens: 2, ReasoningTokens: 1, CostUSD: .001, CacheStatus: "MISS"})
	}
	r.Record(ctx, Event{Time: start.Add(time.Hour), Plane: "ai_gateway", Status: 200, ActualModel: "large", TraceID: "joined", TTFTMs: 90, CostUSD: 4, Payload: json.RawMessage(`{"input":"private"}`), FallbackChain: []string{"a", "b"}})
	r.Record(ctx, Event{Time: start.Add(time.Hour), Plane: "mcp_portal", TraceID: "joined", Status: 200, ErrorCode: "tool_error", Operation: "tools/call", Tool: "write", Portal: "portal", DLPFindings: []string{"email", "email"}})
	r.Record(ctx, Event{Time: start.Add(time.Hour), Plane: "mcp_portal", TraceID: "joined", Nested: true, Status: 403, RPCCode: -32004, Tool: "write"})
	a, err := r.Analyze(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if a.Total.Requests != 1026 || a.Total.Errors != 1 || a.Total.DurationP50 != 511 || a.Total.DurationP95 != 973 || a.Total.TTFTP50 != 90 || a.Total.Fallbacks != 1 || a.Total.DLP != 1 || a.Total.CachedTokens != 2048 || a.Total.TokensOut != 3072 || a.Previous.CostUSD != 40 {
		t.Fatalf("bad totals %+v previous %+v", a.Total, a.Previous)
	}
	if len(a.Recent) != 2 || a.Recent[0].Tool != "write" || a.Recent[1].Payload != nil || len(a.Groups) != 2 || a.Groups[0].Key != "large" || a.GroupCount != 3 || a.Series[0].Requests != 1024 || a.Series[1].Requests != 2 {
		t.Fatal("window, ranking, tie order or payload leak")
	}
	data, _ := json.Marshal(a)
	if strings.Contains(string(data), "private") {
		t.Fatal("payload escaped")
	}
	q.TraceID = "joined"
	q.IncludeNested = true
	q.Filters = map[string]string{"tool": "write"}
	q.GroupBy = "outcome"
	a, err = r.Analyze(ctx, q)
	if err != nil || a.Total.Requests != 2 || a.Total.Nested != 1 || a.Total.Blocked != 1 || a.Previous.Requests != 0 {
		t.Fatalf("filtered trace %+v %v", a.Total, err)
	}
	for _, bad := range []AnalyticsQuery{{Since: start, Until: start}, {Since: start, Until: start.Add(32 * 24 * time.Hour)}, {GroupBy: "payload"}, {Filters: map[string]string{"payload": "private"}}, {Limit: 101}, {Plane: "admin"}} {
		if _, err := r.Analyze(ctx, bad); !errors.Is(err, ErrAnalyticsInput) {
			t.Fatalf("accepted %+v", bad)
		}
	}
}
