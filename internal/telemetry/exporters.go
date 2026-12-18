package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

// Delivery describes a sink by its position and type, never its destination.
// Queued is the current queue depth; retries count extra requests, not events.
type Delivery struct {
	Index       int        `json:"index"`
	Type        string     `json:"type"`
	Queued      int        `json:"queued"`
	Delivered   int64      `json:"delivered"`
	Failed      int64      `json:"failed"`
	Dropped     int64      `json:"dropped"`
	Retries     int64      `json:"retries"`
	LastStatus  int        `json:"last_status"`
	LastSuccess *time.Time `json:"last_success"`
	LastFailure *time.Time `json:"last_failure"`
}

func (r *Recorder) Deliveries() []Delivery {
	stamp := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	out := make([]Delivery, len(r.sinks))
	for i, x := range r.sinks {
		x.mu.Lock()
		out[i] = Delivery{
			Index: i + 1, Type: x.cfg.Type, Queued: len(x.queue),
			Delivered: x.delivered, Failed: x.failed,
			Dropped: x.dropped.Load(), Retries: x.retries.Load(), LastStatus: x.lastStatus,
			LastSuccess: stamp(x.lastSuccess), LastFailure: stamp(x.lastFailure),
		}
		x.mu.Unlock()
	}
	return out
}

// Each sink owns an independent queue and worker. Network latency cannot
// delay a synchronous audit write or a different sink's delivery.
type exporter struct {
	cfg     config.Sink
	queue   chan Event
	done    chan error
	client  *http.Client
	out     io.Writer
	file    *os.File
	written int64

	dropped, retries         atomic.Int64
	mu                       sync.Mutex
	delivered, failed        int64
	lastStatus               int
	lastSuccess, lastFailure time.Time
}

func newExporter(c config.Sink) (*exporter, error) {
	if !validMode(c.PayloadStorage) || c.MaxBytes < 0 || c.BatchSize < 0 || c.BatchSize > 1000 ||
		c.Retries < 0 || c.Retries > 5 || c.FlushInterval < 0 || c.FlushInterval > time.Minute ||
		c.Type == "http" && (c.BatchSize > 1 || c.FlushInterval != 0) {
		return nil, errors.New("invalid audit exporter settings")
	}
	if c.FlushInterval == 0 {
		c.FlushInterval = time.Second
	}
	if c.Type == "http" {
		c.BatchSize = 1
	} else if c.BatchSize == 0 {
		c.BatchSize = 100
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = 10 << 20
	}
	x := &exporter{cfg: c, queue: make(chan Event, 256), done: make(chan error, 1)}
	switch c.Type {
	case "stdout":
		x.out = os.Stdout
	case "jsonl_file":
		if err := x.openFile(); err != nil {
			return nil, err
		}
	case "http", "http_batch", "otlp_http":
		u, err := url.Parse(c.URL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("invalid audit endpoint URL")
		}
		if c.Type == "otlp_http" && (u.Path == "" || u.Path == "/") {
			u.Path = "/v1/logs"
			x.cfg.URL = u.String()
		}
		x.client = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	default:
		return nil, fmt.Errorf("invalid audit sink %q", c.Type)
	}
	return x, nil
}

func (x *exporter) openFile() error {
	file, err := os.OpenFile(x.cfg.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	stat, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}
	x.file, x.out, x.written = file, file, stat.Size()
	return nil
}

func (x *exporter) writeLine(e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if x.cfg.Type == "jsonl_file" {
		if x.file == nil {
			if err := x.openFile(); err != nil {
				return err
			}
		}
		if x.written > 0 && x.written+int64(len(line)) > x.cfg.MaxBytes {
			err := x.file.Close()
			x.file = nil
			if err != nil {
				return err
			}
			if err = os.Rename(x.cfg.Path, x.cfg.Path+".1"); err != nil {
				return err
			}
			if err = x.openFile(); err != nil {
				return err
			}
		}
	}
	n, err := x.out.Write(line)
	x.written += int64(n)
	return err
}

func (x *exporter) run(ctx context.Context) {
	var firstErr error
	report := func(n int, status int, err error) {
		if n > 0 {
			x.mu.Lock()
			x.lastStatus = status
			if err == nil {
				x.delivered += int64(n)
				x.lastSuccess = time.Now().UTC()
			} else {
				x.failed += int64(n)
				x.lastFailure = time.Now().UTC()
			}
			x.mu.Unlock()
		}
		if err == nil {
			return
		}
		if firstErr == nil {
			firstErr = err
		}
		slog.Error("exporting audit events", "sink", x.cfg.Type, "error", err)
	}
	defer func() {
		if x.file != nil {
			report(0, 0, x.file.Close())
		}
		x.done <- firstErr
	}()
	if x.client == nil {
		for e := range x.queue {
			report(1, 0, x.writeLine(e))
		}
		return
	}
	var batch []Event
	var tick <-chan time.Time
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		timer.Stop()
		tick = nil
		status, err := x.send(ctx, batch)
		report(len(batch), status, err)
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			// Close stops producers before canceling the worker. Release queued
			// payloads and count both them and any partial batch as failed.
			pending := len(x.queue)
			for range pending {
				<-x.queue
			}
			if n := pending + len(batch); n > 0 {
				report(n, 0, ctx.Err())
			}
			return
		case e, ok := <-x.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) >= x.cfg.BatchSize {
				flush()
			} else if len(batch) == 1 {
				timer.Reset(x.cfg.FlushInterval)
				tick = timer.C
			}
		case <-tick:
			flush()
		}
	}
}

func (x *exporter) send(ctx context.Context, batch []Event) (int, error) {
	var body []byte
	var err error
	switch x.cfg.Type {
	case "http":
		body, err = json.Marshal(batch[0])
	case "otlp_http":
		body, err = otlp(batch)
	default:
		body, err = json.Marshal(batch)
	}
	if err != nil {
		return 0, err
	}
	key := rand.Text()
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.cfg.URL, bytes.NewReader(body))
		if err != nil {
			return 0, errors.New("invalid audit HTTP request")
		}
		for k, v := range x.cfg.Headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		// Only this loop may replay a POST, even on a reused connection.
		req.GetBody = nil
		if attempt > 0 {
			x.retries.Add(1)
		}
		var after string
		var status int
		res, err := x.client.Do(req)
		if err != nil {
			if attempt >= x.cfg.Retries || !transientTransportError(err) {
				// Transport errors can include the endpoint and its credentials.
				return 0, errors.New("audit HTTP delivery failed")
			}
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
			res.Body.Close()
			status = res.StatusCode
			if status >= 200 && status < 300 {
				return status, nil
			}
			transient := status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 && status < 600
			if attempt >= x.cfg.Retries || !transient {
				return status, fmt.Errorf("audit endpoint returned HTTP %d", status)
			}
			after = res.Header.Get("Retry-After")
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-time.After(retryDelay(attempt, after)):
		}
	}
}

func transientTransportError(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return dns.Timeout() || dns.Temporary()
	}
	var op *net.OpError
	var u *url.Error
	return errors.As(err, &op) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.As(err, &u) && (u.Timeout() || u.Temporary())
}

func retryDelay(attempt int, after string) time.Duration {
	const limit = 2 * time.Second
	if after != "" {
		if seconds, err := strconv.ParseUint(after, 10, 64); err == nil {
			return time.Duration(min(seconds, uint64(limit/time.Second))) * time.Second
		}
		if when, err := http.ParseTime(after); err == nil {
			return min(limit, max(0, time.Until(when)))
		}
	}
	return min(limit, (100*time.Millisecond)<<attempt)
}

// OTLP/HTTP JSON encoding represents 64-bit integers as decimal strings and
// trace IDs as 16-byte hex. Non-W3C correlation IDs remain searchable attributes.
func otlp(batch []Event) ([]byte, error) {
	type object = map[string]any
	attr := func(k, v string) object { return object{"key": k, "value": object{"stringValue": v}} }
	records := make([]object, 0, len(batch))
	for _, e := range batch {
		body, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		record := object{
			"timeUnixNano": strconv.FormatInt(e.Time.UnixNano(), 10),
			"body":         object{"stringValue": string(body)},
			"attributes":   []object{attr("trace_id", e.TraceID), attr("request_id", e.RequestID), attr("plane", e.Plane), attr("identity", e.Identity), attr("status", strconv.Itoa(e.Status))},
		}
		if len(e.TraceID) == 32 {
			if _, err := hex.DecodeString(e.TraceID); err == nil {
				record["traceId"] = e.TraceID
			}
		}
		records = append(records, record)
	}
	return json.Marshal(object{"resourceLogs": []object{{
		"resource":  object{"attributes": []object{attr("service.name", "agentgw")}},
		"scopeLogs": []object{{"scope": object{"name": "agentgw.audit"}, "logRecords": records}},
	}}})
}
