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
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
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
