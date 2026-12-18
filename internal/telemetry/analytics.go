package telemetry

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"
)

// Outcomes describe logical results: an MCP error can have HTTP status 200.
func outcome(e Event) string {
	switch {
	case e.ErrorCode == "approval_pending":
		return "pending"
	case e.ApprovalState == "denied":
		return "denied"
	case e.ErrorCode == "dlp_blocked" || e.RPCCode == -32004:
		return "blocked"
	case e.Status == 429:
		return "limited"
	case e.Status == 401 || e.Status == 403:
		return "denied"
	case e.Status >= 400 || e.ErrorCode != "" || e.RPCCode != 0:
		return "error"
	default:
		return "success"
	}
}

var ErrAnalyticsInput = errors.New("invalid analytics query")

type AnalyticsQuery struct {
	Since         time.Time         `json:"since"`
	Until         time.Time         `json:"until"`
	Plane         string            `json:"plane"`
	Outcome       string            `json:"outcome"`
	TraceID       string            `json:"trace_id"`
	GroupBy       string            `json:"group_by"`
	RankBy        string            `json:"rank_by"`
	Filters       map[string]string `json:"filters"`
	Limit         int               `json:"limit"`
	IncludeNested bool              `json:"include_nested"`
}

// Each dimension is both groupable and filterable. No raw paths, arguments or
// arbitrary JSON fields can be selected by callers.
var dimensions = map[string]func(*Event) string{
	"approval_id":    func(e *Event) string { return e.ApprovalID },
	"approval_mode":  func(e *Event) string { return e.ApprovalMode },
	"approval_state": func(e *Event) string { return e.ApprovalState },
	"issuer":         func(e *Event) string { return e.Issuer },
	"plane":          func(e *Event) string { return e.Plane },
	"target":         func(e *Event) string { return e.RequestedTarget },
	"model":          func(e *Event) string { return e.ActualModel },
	"provider":       func(e *Event) string { return e.ActualProviderOrServer },
	"operation":      func(e *Event) string { return e.Operation },
	"identity":       func(e *Event) string { return e.Identity },
	"token_id":       func(e *Event) string { return e.TokenID },
	"app":            func(e *Event) string { return e.App },
	"gateway":        func(e *Event) string { return e.Gateway },
	"portal":         func(e *Event) string { return e.Portal },
	"tool":           func(e *Event) string { return e.Tool },
	"transport":      func(e *Event) string { return e.Transport },
	"policy":         func(e *Event) string { return e.PolicyID },
	"tier":           func(e *Event) string { return e.AutoTier },
	"profile":        func(e *Event) string { return e.AutoProfile },
	"error":          func(e *Event) string { return e.ErrorCode },
	"status":         func(e *Event) string { return strconv.Itoa(e.Status) },
	"cache":          func(e *Event) string { return e.CacheStatus },
	"auth_mode":      func(e *Event) string { return e.UpstreamAuthMode },
	"outcome":        func(e *Event) string { return e.Outcome },
	"stream":         func(e *Event) string { return strconv.FormatBool(e.Stream) },
	"code_mode":      func(e *Event) string { return strconv.FormatBool(e.CodeMode) },
	"dlp":            func(e *Event) string { return strconv.FormatBool(len(e.DLPFindings) > 0) },
	"usage_source":   func(e *Event) string { return e.UsageSource },
}

func (q *AnalyticsQuery) defaults() error {
	if q.Until.IsZero() {
		q.Until = time.Now().UTC()
	}
	if q.Since.IsZero() {
		q.Since = q.Until.Add(-24 * time.Hour)
	}
	if q.GroupBy == "" {
		q.GroupBy = "provider"
	}
	if q.RankBy == "" {
		q.RankBy = "requests"
	}
	if q.Limit == 0 {
		q.Limit = 25
	}
	if q.Limit < 1 || q.Limit > 100 || !q.Since.Before(q.Until) || q.Until.Sub(q.Since) > 31*24*time.Hour || q.Since.Unix() < 0 || q.Until.After(time.Unix(0, 1<<63-1)) || dimensions[q.GroupBy] == nil {
		return ErrAnalyticsInput
	}
	if q.Plane != "" && q.Plane != "ai_gateway" && q.Plane != "mcp_portal" {
		return ErrAnalyticsInput
	}
	switch q.Outcome {
	case "", "success", "error", "limited", "blocked", "denied", "pending":
	default:
		return ErrAnalyticsInput
	}
	switch q.RankBy {
	case "requests", "cost", "errors", "tokens", "latency":
	default:
		return ErrAnalyticsInput
	}
	for k := range q.Filters {
		if dimensions[k] == nil {
			return ErrAnalyticsInput
		}
	}
	return nil
}

type Metrics struct {
	Requests        int64   `json:"requests"`
	AI              int64   `json:"ai"`
	MCP             int64   `json:"mcp"`
	Successful      int64   `json:"successful"`
	Errors          int64   `json:"errors"`
	Denied          int64   `json:"denied"`
	Limited         int64   `json:"limited"`
	Blocked         int64   `json:"blocked"`
	Pending         int64   `json:"pending"`
	DLP             int64   `json:"dlp"`
	CacheHits       int64   `json:"cache_hits"`
	CacheMisses     int64   `json:"cache_misses"`
	Fallbacks       int64   `json:"fallbacks"`
	Attempts        int64   `json:"attempts"`
	ToolCalls       int64   `json:"tool_calls"`
	CodeMode        int64   `json:"code_mode"`
	Nested          int64   `json:"nested"`
	Streams         int64   `json:"streams"`
	TokensIn        int64   `json:"tokens_in"`
	TokensOut       int64   `json:"tokens_out"`
	ReasoningTokens int64   `json:"reasoning_tokens"`
	CachedTokens    int64   `json:"cached_tokens"`
	CostUSD         float64 `json:"cost_usd"`
	SavingsUSD      float64 `json:"estimated_savings_usd"`
	DurationP50     int64   `json:"duration_p50_ms"`
	DurationP95     int64   `json:"duration_p95_ms"`
	TTFTP50         int64   `json:"ttft_p50_ms"`
	TTFTSamples     int64   `json:"ttft_samples"`
}

type Bucket struct {
	Start time.Time `json:"start"`
	Metrics
}
type Group struct {
	Key string `json:"key"`
	Metrics
}
type Analytics struct {
	Since      time.Time  `json:"since"`
	Until      time.Time  `json:"until"`
	Total      Metrics    `json:"total"`
	Previous   Metrics    `json:"previous"`
	Series     []Bucket   `json:"series"`
	GroupBy    string     `json:"group_by"`
	Groups     []Group    `json:"groups"`
	GroupCount int        `json:"group_count"`
	Recent     []Event    `json:"recent"`
	Deliveries []Delivery `json:"deliveries"`
}

// Millisecond histograms retain exact nearest ranks without keeping one sample
// per request. Zero TTFT on older/non-streaming events means unavailable.
type histogram map[int64]int64

func (h *histogram) add(value int64) {
	if *h == nil {
		*h = make(histogram)
	}
	(*h)[value]++
}
func (h histogram) ranks(n int64) (int64, int64) {
	var seen, median int64
	for _, v := range slices.Sorted(maps.Keys(h)) {
		if seen*2 < n {
			median = v
		}
		seen += h[v]
		if seen*100 >= n*95 {
			return median, v
		}
	}
	return 0, 0
}

type rollup struct {
	Metrics
	duration, first histogram
}

func (m *rollup) add(e *Event) {
	m.Requests++
	if e.Plane == "ai_gateway" {
		m.AI++
	} else {
		m.MCP++
	}
	switch e.Outcome {
	case "success":
		m.Successful++
	case "denied":
		m.Denied++
	case "limited":
		m.Limited++
	case "blocked":
		m.Blocked++
	case "pending":
		m.Pending++
	default:
		m.Errors++
	}
	if len(e.DLPFindings) > 0 {
		m.DLP++
	}
	switch e.CacheStatus {
	case "HIT":
		m.CacheHits++
	case "MISS":
		m.CacheMisses++
	}
	if len(e.FallbackChain) > 1 {
		m.Fallbacks++
	}
	if e.Operation == "tools/call" {
		m.ToolCalls++
	}
	if e.CodeMode {
		m.CodeMode++
	}
	if e.Nested {
		m.Nested++
	}
	if e.Stream {
		m.Streams++
	}
	m.CostUSD += e.CostUSD
	m.SavingsUSD += e.EstimatedSavingsUSD
	m.Attempts += int64(e.Attempts)
	m.TokensIn += int64(e.TokensIn)
	m.TokensOut += int64(e.TokensOut)
	m.CachedTokens += int64(e.CachedTokens)
	m.ReasoningTokens += int64(e.ReasoningTokens)
	m.duration.add(e.DurationMs)
	if e.TTFTMs > 0 {
		m.first.add(e.TTFTMs)
		m.TTFTSamples++
	}
}
func (m *rollup) finish() Metrics {
	m.DurationP50, m.DurationP95 = m.duration.ranks(m.Requests)
	m.TTFTP50, _ = m.first.ranks(m.TTFTSamples)
	return m.Metrics
}
func (m Metrics) rank(by string) float64 {
	switch by {
	case "cost":
		return m.CostUSD
	case "errors":
		return float64(m.Errors)
	case "tokens":
		return float64(m.TokensIn + m.TokensOut)
	case "latency":
		return float64(m.DurationP95)
	}
	return float64(m.Requests)
}

func (r *Recorder) Analyze(ctx context.Context, q AnalyticsQuery) (Analytics, error) {
	if err := q.defaults(); err != nil {
		return Analytics{}, err
	}
	span := q.Until.Sub(q.Since)
	const bins = 24
	step := (span + bins - 1) / bins
	count := int((span + step - 1) / step)
	a := Analytics{Since: q.Since, Until: q.Until, GroupBy: q.GroupBy, Series: make([]Bucket, count), Recent: []Event{}, Deliveries: r.Deliveries()}
	var total, previous rollup
	series := make([]rollup, count)
	groups := make(map[string]*rollup)
	err := r.scanRange(ctx, q.Since.Add(-span), q.Until, q, func(e Event) error {
		if e.Nested && !q.IncludeNested {
			return nil
		}
		if e.Outcome == "" {
			e.Outcome = outcome(e)
		}
		if q.Outcome != "" && q.Outcome != e.Outcome {
			return nil
		}
		for key, value := range q.Filters {
			if dimensions[key](&e) != value {
				return nil
			}
		}
		if e.Time.Before(q.Since) {
			previous.add(&e)
			return nil
		}
		total.add(&e)
		series[e.Time.Sub(q.Since)/step].add(&e)
		key := dimensions[q.GroupBy](&e)
		m := groups[key]
		if m == nil {
			if len(groups) >= 10000 {
				return ErrAnalyticsInput
			}
			m = &rollup{}
			groups[key] = m
		}
		m.add(&e)
		if len(a.Recent) < q.Limit {
			a.Recent = append(a.Recent, e)
		}
		return nil
	})
	if err != nil {
		return Analytics{}, err
	}
	a.Total, a.Previous = total.finish(), previous.finish()
	for i := range series {
		a.Series[i] = Bucket{q.Since.Add(time.Duration(i) * step), series[i].finish()}
	}
	a.Groups = make([]Group, 0, len(groups))
	a.GroupCount = len(groups)
	for key, g := range groups {
		a.Groups = append(a.Groups, Group{key, g.finish()})
	}
	slices.SortFunc(a.Groups, func(l, r Group) int {
		if c := cmp.Compare(r.rank(q.RankBy), l.rank(q.RankBy)); c != 0 {
			return c
		}
		return cmp.Compare(l.Key, r.Key)
	})
	if len(a.Groups) > q.Limit {
		a.Groups = a.Groups[:q.Limit]
	}
	return a, nil
}

// Release the shared SQLite connection between pages. Freeze the high-water
// mark and use (time,id) to avoid duplicates when many events share a timestamp.
func (r *Recorder) scanRange(ctx context.Context, start, end time.Time, q AnalyticsQuery, visit func(Event) error) error {
	var high int64
	if err := r.db.QueryRowContext(ctx, "SELECT coalesce(max(id),0) FROM audit_events").Scan(&high); err != nil {
		return err
	}
	query := `SELECT id,time_ns,json_remove(event,'$.payload') FROM audit_events WHERE time_ns>=? AND id<=? AND plane IN ('ai_gateway','mcp_portal')`
	args := []any{start.UnixNano(), high}
	if q.Plane != "" {
		query += " AND plane=?"
		args = append(args, q.Plane)
	}
	if q.TraceID != "" {
		query += " AND trace_id=?"
		args = append(args, q.TraceID)
	}
	query += " AND (time_ns,id)<(?,?) ORDER BY time_ns DESC,id DESC LIMIT 256"
	ts, id := end.UnixNano(), int64(0)
	for {
		rows, err := r.db.QueryContext(ctx, query, append(args, ts, id)...)
		if err != nil {
			return err
		}
		n := 0
		for rows.Next() {
			var raw sql.RawBytes
			var e Event
			if err = rows.Scan(&id, &ts, &raw); err != nil {
				break
			}
			if err = json.Unmarshal(raw, &e); err != nil {
				break
			}
			e.ID = id
			e.Time = time.Unix(0, ts).UTC()
			e.Payload = nil
			if err = visit(e); err != nil {
				break
			}
			n++
		}
		rows.Close()
		if err != nil {
			return err
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if n < 256 {
			return nil
		}
	}
}
