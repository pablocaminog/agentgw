package telemetry

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
)

func TestJSONLExporter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := recorder(t, config.TelemetryConfig{PayloadStorage: "full", Sinks: []config.Sink{{Type: "jsonl_file", Path: path, MaxBytes: 1, PayloadStorage: "none"}}})
	for _, trace := range []string{"first", "second"} {
		r.Record(t.Context(), Event{TraceID: trace, Payload: json.RawMessage(`{"message":"private"}`)})
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	for file, trace := range map[string]string{path + ".1": "first", path: "second"} {
		line, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil || e.TraceID != trace || !bytes.HasSuffix(line, []byte("\n")) || len(e.Payload) > 0 || e.PayloadMode != "none" || bytes.Contains(line, []byte("private")) {
			t.Errorf("invalid export: %s %v", line, err)
		}
	}
	events, err := r.Query(t.Context(), Filter{})
	if err != nil || len(events) != 2 || !bytes.Contains(events[0].Payload, []byte("private")) {
		t.Fatal("sink changed local payload mode")
	}
}

func TestStdoutExporter(t *testing.T) {
	x, err := newExporter(config.Sink{Type: "stdout", PayloadStorage: "none"})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	x.out = &b
	go x.run(t.Context())
	x.queue <- Event{TraceID: "first"}
	x.queue <- Event{TraceID: "second"}
	close(x.queue)
	if err := <-x.done; err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&b)
	for _, trace := range []string{"first", "second"} {
		var e Event
		if err := dec.Decode(&e); err != nil || e.TraceID != trace {
			t.Fatalf("%v %v", e, err)
		}
	}
}

func TestHTTPBatchExporter(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	batches := make(chan []Event, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Log-Key") != "configured" || r.Header.Get("Content-Type") != "application/json" || r.Method != "POST" {
			t.Error("wrong request headers or method")
		}
		var events []Event
		if err := json.NewDecoder(r.Body).Decode(&events); err != nil {
			t.Error(err)
		}
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		batches <- events
		w.WriteHeader(204)
	}))
	defer server.Close()
	r := recorder(t, config.TelemetryConfig{PayloadStorage: "none", Sinks: []config.Sink{{Type: "http_batch", URL: server.URL, Headers: map[string]string{"X-Log-Key": "configured"}, BatchSize: 2, PayloadStorage: "full"}}})
	payload := json.RawMessage(`{"message":"private","token":"secret"}`)
	for _, trace := range []string{"one", "two"} {
		r.Record(t.Context(), Event{TraceID: trace, Payload: payload})
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("full batch did not start")
	}
	// A slow remote collector must not block the local write or subsequent query.
	r.Record(t.Context(), Event{TraceID: "three", Payload: payload})
	payload[0] = '!'
	local, err := r.Query(t.Context(), Filter{})
	close(release)
	if err != nil || len(local) != 3 || len(local[0].Payload) > 0 {
		t.Fatal("local audit not independently available")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	close(batches)
	var sizes []int
	var traces []string
	for batch := range batches {
		sizes = append(sizes, len(batch))
		for _, event := range batch {
			traces = append(traces, event.TraceID)
			if event.PayloadMode != "full" || !strings.Contains(string(event.Payload), "private") || strings.Contains(string(event.Payload), "secret") {
				t.Errorf("unsafe export: %s", event.Payload)
			}
		}
	}
	if !slices.Equal(sizes, []int{2, 1}) || !slices.Equal(traces, []string{"one", "two", "three"}) {
		t.Fatalf("batches %v: %v", sizes, traces)
	}
}

func TestHTTPDelivery(t *testing.T) {
	t.Run("retry single object", func(t *testing.T) {
		type post struct {
			key  string
			body []byte
		}
		var calls atomic.Int32
		posts := make(chan post, 6)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("X-Collector") != "private-header" {
				t.Error("wrong method or headers")
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Error(err)
			}
			posts <- post{req.Header.Get("Idempotency-Key"), body}
			w.Header().Set("Retry-After", "0")
			switch calls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusTooManyRequests)
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer server.Close()
		r := recorder(t, config.TelemetryConfig{Sinks: []config.Sink{{
			Type: "http", URL: server.URL + "/private-endpoint", Headers: map[string]string{"X-Collector": "private-header"},
			Retries: 2, PayloadStorage: "full",
		}}})
		for _, trace := range []string{"first", "second"} {
			r.Record(t.Context(), Event{TraceID: trace, Payload: json.RawMessage(`{"message":"visible","token":"private-token"}`)})
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if len(posts) != 4 {
			t.Fatalf("expected three attempts and one separate event, got %d requests", len(posts))
		}
		first := <-posts
		for range 2 {
			if retry := <-posts; retry.key != first.key || !bytes.Equal(retry.body, first.body) {
				t.Error("retry changed idempotency key or body")
			}
		}
		second := <-posts
		if first.key == "" || second.key == "" || second.key == first.key {
			t.Error("distinct events require distinct keys")
		}
		for trace, p := range map[string]post{"first": first, "second": second} {
			var event Event
			if err := json.Unmarshal(p.body, &event); err != nil || event.TraceID != trace || !bytes.Contains(event.Payload, []byte("visible")) || bytes.Contains(p.body, []byte("private-")) {
				t.Errorf("invalid or unredacted %s event", trace)
			}
		}
		d := r.Deliveries()[0]
		if d.Index != 1 || d.Type != "http" || d.Delivered != 2 || d.Failed != 0 || d.Retries != 2 || d.LastStatus != 204 || d.LastSuccess == nil || d.LastFailure != nil {
			t.Fatalf("unexpected delivery totals: %+v", d)
		}
		if data, err := json.Marshal(d); err != nil || bytes.Contains(data, []byte("private-")) || bytes.Contains(data, []byte(server.URL)) {
			t.Error("delivery status must not expose destinations or credentials")
		}
	})

	db, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, tc := range []struct {
		name, kind                string
		status, retries, attempts int
	}{
		{"permanent", "http_batch", 403, 2, 1},
		{"redirect", "http_batch", 307, 2, 1},
		{"disabled", "otlp_http", 503, 0, 1},
		{"exhausted", "otlp_http", 429, 2, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.URL.Path == "/other" {
					t.Error("collector redirect followed")
					return
				}
				w.Header().Set("Retry-After", "0")
				w.Header().Set("Location", "/other")
				http.Error(w, "private-response", tc.status)
			}))
			defer server.Close()
			r, err := New(db, config.TelemetryConfig{Sinks: []config.Sink{{Type: tc.kind, URL: server.URL + "?key=private-url", Retries: tc.retries}}})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				r.Record(t.Context(), Event{Plane: "ai_gateway"})
			}
			if err := r.Close(); err == nil || strings.Contains(err.Error(), "private-") {
				t.Error("expected a sanitized delivery error")
			}
			d := r.Deliveries()[0]
			if int(calls.Load()) != tc.attempts || d.Retries != int64(tc.attempts-1) || d.Failed != 2 || d.Delivered != 0 || d.LastFailure == nil || d.LastSuccess != nil || d.LastStatus != tc.status {
				t.Fatalf("unexpected delivery totals: %+v, calls: %d", d, calls.Load())
			}
		})
	}

	t.Run("queue overflow and canceled drain", func(t *testing.T) {
		started := make(chan struct{}, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.Copy(io.Discard, req.Body)
			started <- struct{}{}
			<-req.Context().Done()
		}))
		defer server.Close()
		r, err := New(db, config.TelemetryConfig{Sinks: []config.Sink{{Type: "http_batch", URL: server.URL, FlushInterval: time.Millisecond, Retries: 2}}})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		r.Record(t.Context(), Event{TraceID: "inflight"})
		select {
		case <-started:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("configured interval did not flush a partial batch")
		}
		queue := r.sinks[0].queue
		for range cap(queue) {
			queue <- Event{TraceID: "queued"}
		}
		r.Record(t.Context(), Event{TraceID: "overflow"})
		if d := r.Deliveries()[0]; d.Queued != cap(queue) || d.Dropped != 1 {
			t.Errorf("wrong queue pressure: %+v", d)
		}
		if local, err := r.Query(t.Context(), Filter{TraceID: "overflow"}); err != nil || len(local) != 1 {
			t.Error("overflow lost the local audit event")
		}
		r.stop() // Trigger the same cancellation as the shutdown deadline.
		if err := r.Close(); err == nil {
			t.Error("canceled drain succeeded")
		}
		if d := r.Deliveries()[0]; d.Queued != 0 || d.Dropped != 1 || d.Failed != int64(cap(queue)+1) || d.Delivered != 0 || d.Retries != 0 {
			t.Errorf("unaccounted shutdown events: %+v", d)
		}
	})
}

func TestHTTPDeliveryBackoff(t *testing.T) {
	if retryDelay(0, "invalid") <= 0 || retryDelay(1, "") <= retryDelay(0, "") || retryDelay(1, "1") != time.Second {
		t.Fatal("expected increasing fallback and Retry-After support")
	}
	future := time.Now().UTC().Add(time.Hour).Format(http.TimeFormat)
	if retryDelay(0, future) != 2*time.Second || retryDelay(0, "18446744073709551615") != 2*time.Second {
		t.Fatal("Retry-After must be capped before duration conversion")
	}
}

func TestOTLPExporter(t *testing.T) {
	bodies := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong OTLP endpoint or encoding")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		bodies <- data
		w.WriteHeader(200)
	}))
	defer server.Close()
	r := recorder(t, config.TelemetryConfig{PayloadStorage: "full", Sinks: []config.Sink{{Type: "otlp_http", URL: server.URL, PayloadStorage: "metadata_only"}}})
	const trace = "0123456789abcdef0123456789abcdef"
	r.Record(t.Context(), Event{TraceID: trace, Plane: "ai_gateway", Time: time.Unix(1, 20), Payload: json.RawMessage(`{"prompt":"private"}`)})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-bodies:
		var envelope struct {
			ResourceLogs []struct {
				ScopeLogs []struct {
					LogRecords []struct {
						TraceID, TimeUnixNano string
						Body                  struct{ StringValue string }
					}
				}
			}
		}
		if err := json.Unmarshal(body, &envelope); err != nil || len(envelope.ResourceLogs) != 1 || len(envelope.ResourceLogs[0].ScopeLogs) != 1 || len(envelope.ResourceLogs[0].ScopeLogs[0].LogRecords) != 1 {
			t.Fatalf("bad OTLP envelope: %s", body)
		}
		record := envelope.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
		var event Event
		if err := json.Unmarshal([]byte(record.Body.StringValue), &event); err != nil || record.TraceID != trace || record.TimeUnixNano != "1000000020" || event.Plane != "ai_gateway" || event.PayloadMode != "metadata_only" || event.PayloadBytes == 0 || bytes.Contains(body, []byte("private")) {
			t.Fatalf("wrong log record: %s", body)
		}
	default:
		t.Fatal("partial batch not flushed on close")
	}
}
