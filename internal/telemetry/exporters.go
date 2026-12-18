package telemetry

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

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
}

func newExporter(c config.Sink) (*exporter, error) {
	if !validMode(c.PayloadStorage) || c.BatchSize < 0 || c.MaxBytes < 0 {
		return nil, errors.New("invalid audit exporter settings")
	}
	if c.BatchSize == 0 {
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
	case "http_batch", "otlp_http":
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
	report := func(err error) {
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
			report(x.file.Close())
		}
		x.done <- firstErr
	}()
	if x.client == nil {
		for e := range x.queue {
			report(x.writeLine(e))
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
		report(x.send(ctx, batch))
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			report(ctx.Err())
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
				timer.Reset(time.Second)
				tick = timer.C
			}
		case <-tick:
			flush()
		}
	}
}

func (x *exporter) send(ctx context.Context, batch []Event) error {
	var body []byte
	var err error
	if x.cfg.Type == "otlp_http" {
		body, err = otlp(batch)
	} else {
		body, err = json.Marshal(batch)
	}
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid audit HTTP request")
	}
	for k, v := range x.cfg.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := x.client.Do(req)
	if err != nil {
		return errors.New("audit HTTP delivery failed")
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("audit endpoint returned HTTP %d", res.StatusCode)
	}
	return nil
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
