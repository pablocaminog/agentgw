package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

func TestLoggerRedaction(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		var out bytes.Buffer
		logger := NewLogger(&out, format)
		headers := http.Header{"Authorization": {"Bearer secret-one"}, "X-Api-Key": {"secret-two"}, "X-Goog-Api-Key": {"secret-three"}, "Cf-Access-Client-Secret": {"secret-four"}, "Cf-Access-Jwt-Assertion": {"secret-five"}, "Cookie": {"secret-six"}, "Accept": {"application/json"}}
		logger.With("token", "secret-seven").Info("request: Bearer secret-eight",
			"headers", headers, "trace_id", "request-123", "error", errors.New("provider?key=secret-nine&region=us"),
			slog.Group("metadata", "access_token", "secret-ten", "subject", "alice"), "data", map[string]any{"inner": []any{map[string]string{"clientSecret": "secret-eleven"}}},
			"attribute", "x-api-key: secret-twelve", "tokens_out", 25)
		got := out.String()
		if strings.Contains(got, "secret-") || !strings.Contains(got, masked) || !strings.Contains(got, "alice") || !strings.Contains(got, "application/json") || !strings.Contains(got, "request-123") {
			t.Fatalf("unsafe %s output: %s", format, got)
		}
		if format == "json" {
			var event map[string]any
			if err := json.Unmarshal(out.Bytes(), &event); err != nil || event["tokens_out"] != float64(25) {
				t.Fatalf("invalid event: %s", got)
			}
		}
		if headers.Get("Authorization") != "Bearer secret-one" {
			t.Error("mutated original request headers")
		}
	}
}

func TestMiddleware(t *testing.T) {
	r := recorder(t, config.TelemetryConfig{})
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := auth.WithIdentity(req.Context(), auth.VerifiedIdentity{Subject: "verified", AuthMethod: "api_key"})
		r.Record(ctx, Event{Status: 202, Identity: "spoofed", Plane: "ai_gateway"})
		w.WriteHeader(202)
		w.(http.Flusher).Flush()
	}))
	req := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	req.Header.Set("X-Trace-Id", "correlated")
	req.Header.Set("X-Request-Id", "Bearer bad-value")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	events, err := r.Query(t.Context(), Filter{TraceID: "correlated"})
	if err != nil || len(events) != 1 {
		t.Fatalf("missing correlated record: %v %v", events, err)
	}
	e := events[0]
	if !w.Flushed || w.Code != 202 || w.Header().Get("X-Trace-Id") != e.TraceID || w.Header().Get("X-Request-Id") != e.RequestID || e.RequestID == "" || strings.Contains(e.RequestID, "bad-value") || e.Identity != "verified" || e.AuthMethod != "api_key" {
		t.Fatalf("incorrect correlation: %+v", e)
	}
}
