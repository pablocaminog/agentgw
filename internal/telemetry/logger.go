package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
)

// NewLogger applies the same redaction to operational and access logs,
// including attributes bound with With or nested in a group.
func NewLogger(w io.Writer, format string) *slog.Logger {
	opts := &slog.HandlerOptions{ReplaceAttr: redactAttr}
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

type requestKey struct{}
type requestInfo struct {
	app             string
	recorded        atomic.Bool
	trace, request  string
	subject, method string
}

func (info *requestInfo) authenticated(subject, method string) {
	info.subject, info.method = subject, method
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)

func correlationID(value string) string {
	if validID.MatchString(value) && scrubText(value) == value {
		return value
	}
	var buf [16]byte
	rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

type response struct {
	http.ResponseWriter
	status int
}

func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *response) WriteHeader(status int) {
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *response) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}
func (w *response) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func plane(path string) string {
	switch {
	case strings.HasPrefix(path, "/admin/"):
		return "admin"
	case strings.HasPrefix(path, "/gw/"), strings.HasPrefix(path, "/v1/"), strings.HasPrefix(path, "/v1beta/"):
		return "ai_gateway"
	case strings.HasPrefix(path, "/portals/"), path == "/mcp", path == "/sse", path == "/message":
		return "mcp_portal"
	default:
		return "gateway"
	}
}

// Middleware supplies correlation even for requests that fail authentication.
// Never log raw URLs, query strings, headers or payloads in the access log.
func Middleware(next http.Handler) http.Handler {
	return accessLog(next, nil)
}

func (r *Recorder) DataMiddleware(next http.Handler) http.Handler {
	return accessLog(next, r)
}

func accessLog(next http.Handler, audit *Recorder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &requestInfo{trace: correlationID(r.Header.Get("X-Trace-Id")), request: correlationID(r.Header.Get("X-Request-Id"))}
		if app := r.Header.Get("X-AGW-App"); len(app) <= 64 && validID.MatchString(app) && scrubText(app) == app {
			info.app = app
		}
		w.Header().Set("X-Trace-Id", info.trace)
		w.Header().Set("X-Request-Id", info.request)
		ctx := context.WithValue(r.Context(), requestKey{}, info)
		ctx = auth.ObserveAuthentication(ctx, info.authenticated)
		rw := &response{ResponseWriter: w}
		next.ServeHTTP(rw, r.WithContext(ctx))
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
		if audit != nil && rw.status >= 400 && !info.recorded.Load() {
			p := plane(r.URL.Path)
			if p == "ai_gateway" || p == "mcp_portal" {
				code := "request_rejected"
				switch rw.status {
				case 401:
					code = "authentication_required"
				case 403:
					code = "access_denied"
				}
				audit.Record(ctx, Event{Plane: p, Operation: "admission", Status: rw.status, Identity: info.subject, AuthMethod: info.method, ErrorCode: code, CacheStatus: "BYPASS", DurationMs: time.Since(start).Milliseconds()})
			}
		}
		slog.InfoContext(ctx, "request", "trace_id", info.trace, "request_id", info.request, "plane", plane(r.URL.Path), "method", r.Method, "auth_method", info.method, "subject", info.subject, "status", rw.status, "duration_ms", time.Since(start).Milliseconds())
	})
}
