// Package telemetry provides synchronous audit history and independent,
// asynchronous exports. Payload policy is applied before either destination.
package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

type Event struct {
	Issuer                 string          `json:"issuer,omitempty"`
	ApprovalID             string          `json:"approval_id,omitempty"`
	ApprovalMode           string          `json:"approval_mode,omitempty"`
	ApprovalState          string          `json:"approval_state,omitempty"`
	Operation              string          `json:"operation,omitempty"`
	Gateway                string          `json:"gateway,omitempty"`
	Portal                 string          `json:"portal,omitempty"`
	Tool                   string          `json:"tool,omitempty"`
	Transport              string          `json:"transport,omitempty"`
	PolicyID               string          `json:"policy_id,omitempty"`
	ErrorCode              string          `json:"error_code,omitempty"`
	Outcome                string          `json:"outcome,omitempty"`
	RouteReason            string          `json:"route_reason,omitempty"`
	TokenID                string          `json:"token_id,omitempty"`
	App                    string          `json:"app,omitempty"`
	Stream                 bool            `json:"stream,omitempty"`
	CodeMode               bool            `json:"code_mode,omitempty"`
	Nested                 bool            `json:"nested,omitempty"`
	Attempts               int             `json:"attempts,omitempty"`
	UpstreamStatus         int             `json:"upstream_status,omitempty"`
	RPCCode                int             `json:"rpc_code,omitempty"`
	CachedTokens           int             `json:"cached_tokens,omitempty"`
	ReasoningTokens        int             `json:"reasoning_tokens,omitempty"`
	UsageSource            string          `json:"usage_source,omitempty"`
	ID                     int64           `json:"id,omitempty"`
	Time                   time.Time       `json:"time"`
	Plane                  string          `json:"plane"`
	TraceID                string          `json:"trace_id"`
	RequestID              string          `json:"request_id"`
	Identity               string          `json:"identity"`
	AuthMethod             string          `json:"auth_method"`
	RequestedTarget        string          `json:"requested_target"`
	ActualProviderOrServer string          `json:"actual_provider_or_server"`
	ActualModel            string          `json:"actual_model,omitempty"`
	UpstreamAuthMode       string          `json:"upstream_auth_mode"`
	UpstreamIdentity       string          `json:"upstream_identity"`
	CacheStatus            string          `json:"cache_status"`
	Status                 int             `json:"status"`
	TokensIn               int             `json:"tokens_in"`
	TokensOut              int             `json:"tokens_out"`
	CostUSD                float64         `json:"cost_usd"`
	TTFTMs                 int64           `json:"ttft_ms"`
	DurationMs             int64           `json:"duration_ms"`
	DLPFindings            []string        `json:"dlp_findings,omitempty"`
	FallbackChain          []string        `json:"fallback_chain,omitempty"`
	AutoTier               string          `json:"auto_tier,omitempty"`
	AutoProfile            string          `json:"auto_profile,omitempty"`
	AutoCandidates         []string        `json:"auto_candidates,omitempty"`
	EstimatedCostUSD       float64         `json:"estimated_cost_usd"`
	EstimatedSavingsUSD    float64         `json:"estimated_savings_usd"`
	PayloadMode            string          `json:"payload_mode"`
	PayloadBytes           int             `json:"payload_bytes,omitempty"`
	Payload                json.RawMessage `json:"payload,omitempty"`
}

type Filter struct {
	Plane          string    `json:"plane"`
	Identity       string    `json:"identity"`
	TraceID        string    `json:"trace_id"`
	Status         int       `json:"status"`
	Limit          int       `json:"limit"`
	Since          time.Time `json:"since"`
	AfterID        int64     `json:"after_id"`
	WithoutPayload bool      `json:"-"`
}

type AuditStore interface {
	Record(context.Context, Event)
	Query(context.Context, Filter) ([]Event, error)
}

type Recorder struct {
	db           *sql.DB
	mode         string
	needsPayload bool
	retention    int
	sinks        []*exporter
	mu           sync.RWMutex
	closed       bool
	stop         context.CancelFunc
	wg           sync.WaitGroup
	closeOnce    sync.Once
	closeErr     error
}

func validMode(mode string) bool {
	return mode == "none" || mode == "metadata_only" || mode == "full"
}

func New(db *sql.DB, c config.TelemetryConfig) (*Recorder, error) {
	if c.PayloadStorage == "" {
		c.PayloadStorage = "none"
	}
	if !validMode(c.PayloadStorage) || c.RetentionDays < 0 {
		return nil, errors.New("invalid audit storage configuration")
	}
	r := &Recorder{db: db, mode: c.PayloadStorage, needsPayload: c.PayloadStorage == "full", retention: c.RetentionDays}
	ctx, stop := context.WithCancel(context.Background())
	r.stop = stop
	for _, sink := range c.Sinks {
		if sink.PayloadStorage == "" {
			sink.PayloadStorage = r.mode
		}
		x, err := newExporter(sink)
		if err != nil {
			r.Close()
			return nil, err
		}
		r.needsPayload = r.needsPayload || sink.PayloadStorage == "full"
		r.sinks = append(r.sinks, x)
		r.wg.Go(func() { x.run(ctx) })
	}
	if r.retention > 0 {
		if err := r.prune(ctx, time.Now()); err != nil {
			r.Close()
			return nil, err
		}
		r.wg.Go(func() {
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					if err := r.prune(ctx, now); err != nil && ctx.Err() == nil {
						slog.Error("pruning audit history", "error", err)
					}
				}
			}
		})
	}
	return r, nil
}

func (r *Recorder) prune(ctx context.Context, now time.Time) error {
	cutoff := now.UTC().AddDate(0, 0, -r.retention).UnixNano()
	_, err := r.db.ExecContext(ctx, "DELETE FROM audit_events WHERE time_ns < ?", cutoff)
	return err
}

// Close drains queues before returning. It leaves the shared DB open.
func (r *Recorder) Close() error {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		for _, x := range r.sinks {
			close(x.queue)
		}
		r.mu.Unlock()
		// Bound network shutdown without canceling healthy in-flight batches.
		timer := time.AfterFunc(5*time.Second, r.stop)
		for _, x := range r.sinks {
			r.closeErr = errors.Join(r.closeErr, <-x.done)
		}
		timer.Stop()
		r.stop()
		r.wg.Wait()
	})
	return r.closeErr
}

func (e Event) forMode(mode string) Event {
	e.PayloadMode = mode
	if mode != "full" {
		e.Payload = nil
	}
	if mode == "none" {
		e.PayloadBytes = 0
	}
	return e
}

// Export workers can outlive the caller's slices. Scrub into private storage.
func scrubList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	clean := make([]string, len(values))
	for i, v := range values {
		clean[i] = scrubText(v)
	}
	return clean
}

func (r *Recorder) prepare(ctx context.Context, e *Event) {
	e.ID = 0
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	id := auth.Identity(ctx)
	if id.Subject != "" {
		e.Identity = id.Subject
	}
	if id.AuthMethod != "" {
		e.AuthMethod = id.AuthMethod
	}
	if info, ok := ctx.Value(requestKey{}).(*requestInfo); ok {
		if !e.Nested {
			info.recorded.Store(true)
		}
		e.App = info.app
		if e.TraceID == "" {
			e.TraceID = info.trace
		}
		if e.RequestID == "" {
			e.RequestID = info.request
		}
	}
	if id.TokenID != "" {
		e.TokenID = id.TokenID
	}
	if id.Issuer != "" {
		e.Issuer = id.Issuer
	}
	e.Issuer = scrubText(e.Issuer)
	e.Outcome = outcome(*e)
	for _, value := range []*string{&e.TokenID, &e.App, &e.Gateway, &e.Portal, &e.Tool, &e.Operation, &e.Transport, &e.PolicyID, &e.ErrorCode, &e.RouteReason, &e.UsageSource, &e.AuthMethod, &e.UpstreamAuthMode} {
		if *value != "" {
			*value = scrubText(*value)
		}
	}
	e.TraceID = correlationID(e.TraceID)
	e.RequestID = correlationID(e.RequestID)
	e.RequestedTarget = scrubText(e.RequestedTarget)
	e.ActualProviderOrServer = scrubText(e.ActualProviderOrServer)
	e.ActualModel = scrubText(e.ActualModel)
	e.UpstreamIdentity = scrubText(e.UpstreamIdentity)
	e.Identity = scrubText(e.Identity)
	e.FallbackChain = scrubList(e.FallbackChain)
	e.DLPFindings = scrubList(e.DLPFindings)
	e.AutoTier = scrubText(e.AutoTier)
	e.AutoProfile = scrubText(e.AutoProfile)
	e.AutoCandidates = scrubList(e.AutoCandidates)
	e.PayloadBytes = len(e.Payload)
	if !r.needsPayload || len(e.Payload) == 0 {
		e.Payload = nil
		return
	}
	clean, err := scrubJSON(e.Payload)
	if err != nil {
		e.Payload = nil
		return
	}
	e.Payload, _ = json.Marshal(clean)
}

func (r *Recorder) insert(ctx context.Context, e Event) (int64, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return 0, err
	}
	result, err := r.db.ExecContext(ctx, `INSERT INTO audit_events(time_ns,plane,identity,trace_id,status,event) VALUES(?,?,?,?,?,?)`, e.Time.UnixNano(), e.Plane, e.Identity, e.TraceID, e.Status, string(data))
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func (r *Recorder) Record(ctx context.Context, e Event) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return
	}
	r.prepare(ctx, &e)
	// Client disconnects are auditable too. Bound the detached DB write.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	id, err := r.insert(writeCtx, e.forMode(r.mode))
	if err != nil {
		slog.ErrorContext(ctx, "storing audit event", "trace_id", e.TraceID, "error", err)
	}
	e.ID = id
	for _, x := range r.sinks {
		select {
		case x.queue <- e.forMode(x.cfg.PayloadStorage):
		default:
			x.dropped.Add(1)
			slog.WarnContext(ctx, "audit export queue full", "sink", x.cfg.Type, "trace_id", e.TraceID)
		}
	}
}

func (r *Recorder) Count(ctx context.Context) (int64, error) {
	var n int64
	err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM audit_events").Scan(&n)
	return n, err
}

// Query returns the most recent matching page in ascending ID order. With a
// cursor it returns the next page instead, so following a busy log skips none.
func (r *Recorder) Query(ctx context.Context, f Filter) ([]Event, error) {
	column := "event"
	if f.WithoutPayload {
		column = "json_remove(event, '$.payload')"
	}
	query := "SELECT id," + column + " FROM audit_events WHERE 1"
	var args []any
	if f.Plane != "" {
		query += " AND plane=?"
		args = append(args, f.Plane)
	}
	if f.Identity != "" {
		query += " AND identity=?"
		args = append(args, f.Identity)
	}
	if f.TraceID != "" {
		query += " AND trace_id=?"
		args = append(args, f.TraceID)
	}
	if f.Status != 0 {
		query += " AND status=?"
		args = append(args, f.Status)
	}
	if !f.Since.IsZero() {
		query += " AND time_ns>=?"
		args = append(args, f.Since.UnixNano())
	}
	if f.AfterID > 0 {
		query += " AND id>? ORDER BY id ASC"
		args = append(args, f.AfterID)
	} else {
		query += " ORDER BY id DESC"
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	args = append(args, min(f.Limit, 1000))
	rows, err := r.db.QueryContext(ctx, query+" LIMIT ?", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		var e Event
		var data []byte
		if err := rows.Scan(&e.ID, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &e); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	if f.AfterID <= 0 {
		slices.Reverse(events)
	}
	return events, rows.Err()
}
