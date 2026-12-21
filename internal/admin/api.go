// Package admin serves the control plane behind the gateway's admin-scope middleware.
package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/mcpportal"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

const maxRequest = 1 << 20

var errInput = errors.New("invalid parameters")

type Server struct {
	mux            *http.ServeMux
	auth           *auth.Service
	catalog        *mcpportal.Server
	policy         *policy.Engine
	audit          *telemetry.Recorder
	doctor, verify func(context.Context) (any, error)
	requests       atomic.Uint64
	settings       map[string]any
}

func New(s *auth.Service, m *mcpportal.Server, p *policy.Engine, a *telemetry.Recorder, doctor, verify func(context.Context) (any, error)) *Server {
	h := &Server{mux: http.NewServeMux(), auth: s, catalog: m, policy: p, audit: a, doctor: doctor, verify: verify}
	h.mux.HandleFunc("GET /admin/v1/config", h.configuration)
	h.mux.HandleFunc("GET /admin/v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		rows, err := h.auth.ListTokens(r.Context())
		respond(w, http.StatusOK, rows, err)
	})
	h.mux.HandleFunc("POST /admin/v1/tokens", post(http.StatusCreated, h.issue))
	h.mux.HandleFunc("DELETE /admin/v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, err := h.revoke(r.Context(), tokenID{ID: r.PathValue("id")})
		respond(w, http.StatusNoContent, nil, err)
	})
	h.mux.HandleFunc("GET /admin/v1/catalog", func(w http.ResponseWriter, r *http.Request) {
		entries, err := h.entries(r.Context(), false)
		respond(w, http.StatusOK, entries, err)
	})
	h.mux.HandleFunc("POST /admin/v1/catalog/sync", func(w http.ResponseWriter, r *http.Request) {
		respond(w, http.StatusOK, success(), h.catalog.Sync(r.Context()))
	})
	h.mux.HandleFunc("POST /admin/v1/catalog/status", post(http.StatusOK, h.setStatus))
	h.mux.HandleFunc("GET /admin/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		f, err := parseFilter(r.URL.RawQuery)
		if err != nil {
			respond(w, 0, nil, errInput)
			return
		}
		events, err := h.query(r.Context(), f)
		respond(w, http.StatusOK, events, err)
	})
	h.mux.HandleFunc("POST /admin/v1/simulate", post(http.StatusOK, h.simulate))
	h.mux.HandleFunc("GET /admin/v1/health", func(w http.ResponseWriter, r *http.Request) {
		respond(w, http.StatusOK, success(), h.auth.Doctor(r.Context()))
	})
	h.mux.HandleFunc("GET /admin/v1/metrics", h.metrics)
	h.mux.HandleFunc("POST /admin/v1/analytics", post(http.StatusOK, h.analyze))
	h.mux.HandleFunc("POST /admin/mcp", h.mcpHTTP)
	return h
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func success() map[string]bool { return map[string]bool{"ok": true} }

// Never forward database, upstream, or callback error strings to clients.
func respond(w http.ResponseWriter, status int, value any, err error) {
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		status = http.StatusServiceUnavailable
		message := "operation failed"
		if errors.Is(err, errInput) {
			status = http.StatusBadRequest
			message = errInput.Error()
		}
		if errors.Is(err, sql.ErrNoRows) {
			status = http.StatusNotFound
			message = "not found"
		}
		value = map[string]string{"error": message}
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func decode[T any](body io.Reader) (T, error) {
	var v T
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if dec.Decode(&v) != nil || dec.Decode(new(any)) != io.EOF {
		return v, errInput
	}
	return v, nil
}

type action[T any] func(context.Context, T) (any, error)

func post[T any](status int, fn action[T]) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		args, err := decode[T](http.MaxBytesReader(w, r.Body, maxRequest))
		if err != nil {
			respond(w, 0, nil, err)
			return
		}
		value, err := fn(r.Context(), args)
		respond(w, status, value, err)
	}
}

func (s *Server) issue(ctx context.Context, t config.Token) (any, error) {
	if strings.TrimSpace(t.Subject) == "" || len(t.Scopes) == 0 || t.Secret != "" || strings.Contains(t.ID, "/") || t.ID == "." || t.ID == ".." {
		return nil, errInput
	}
	issued, err := s.auth.Issue(ctx, t)
	if err != nil {
		return nil, errInput
	}
	return issued, nil
}

type tokenID struct {
	ID string `json:"id"`
}

func (s *Server) revoke(ctx context.Context, t tokenID) (any, error) {
	if t.ID == "" {
		return nil, errInput
	}
	return success(), s.auth.Revoke(ctx, t.ID)
}

func (s *Server) entries(ctx context.Context, pendingOnly bool) (any, error) {
	entries, err := s.catalog.List(ctx)
	if err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []mcpportal.Entry{}
	}
	if !pendingOnly {
		return entries, nil
	}
	pending := make([]mcpportal.Entry, 0)
	for _, e := range entries {
		if e.Kind == "tools" && e.Status == "disabled" {
			// Do not feed upstream-controlled descriptions or schemas to the ops agent.
			pending = append(pending, mcpportal.Entry{Portal: e.Portal, Server: e.Server, Kind: e.Kind, Name: e.Name, Status: e.Status, Alias: e.Alias})
		}
	}
	return pending, nil
}

func (s *Server) setStatus(ctx context.Context, e mcpportal.Entry) (any, error) {
	if e.Portal == "" || e.Server == "" || e.Name == "" {
		return nil, errInput
	}
	switch e.Status {
	case "approved", "disabled", "blocked":
	default:
		return nil, errInput
	}
	switch e.Kind {
	case "tools", "prompts", "resources":
	default:
		return nil, errInput
	}
	return success(), s.catalog.SetStatus(ctx, e.Portal, e.Server, e.Kind, e.Name, e.Status)
}

type auditFilter struct {
	Plane    string    `json:"plane"`
	Identity string    `json:"identity"`
	TraceID  string    `json:"trace_id"`
	Status   int       `json:"status"`
	Limit    int       `json:"limit"`
	Since    time.Time `json:"since"`
	AfterID  int64     `json:"after_id"`
}

func parseFilter(raw string) (auditFilter, error) {
	var f auditFilter
	q, err := url.ParseQuery(raw)
	if err != nil {
		return f, errInput
	}
	for key, values := range q {
		if len(values) != 1 {
			return f, errInput
		}
		v := values[0]
		switch key {
		case "plane":
			f.Plane = v
		case "identity":
			f.Identity = v
		case "trace_id":
			f.TraceID = v
		case "status":
			f.Status, err = strconv.Atoi(v)
		case "limit":
			f.Limit, err = strconv.Atoi(v)
		case "since":
			f.Since, err = time.Parse(time.RFC3339, v)
		case "after_id":
			f.AfterID, err = strconv.ParseInt(v, 10, 64)
		default:
			return f, errInput
		}
		if err != nil {
			return f, errInput
		}
	}
	return f, nil
}

func (s *Server) query(ctx context.Context, f auditFilter) (any, error) {
	if f.Limit < 0 || f.Limit > 1000 || f.AfterID < 0 || (f.Status != 0 && (f.Status < 100 || f.Status > 599)) {
		return nil, errInput
	}
	events, err := s.audit.Query(ctx, telemetry.Filter{Plane: f.Plane, Identity: f.Identity, TraceID: f.TraceID, Status: f.Status, Limit: f.Limit, Since: f.Since, AfterID: f.AfterID, WithoutPayload: true})
	if events == nil {
		events = []telemetry.Event{}
	}
	return events, err
}

func (s *Server) analyze(ctx context.Context, q telemetry.AnalyticsQuery) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	report, err := s.audit.Analyze(ctx, q)
	if errors.Is(err, telemetry.ErrAnalyticsInput) {
		return nil, errInput
	}
	return report, err
}

type simulation struct {
	Issuer     string         `json:"issuer"`
	Plane      string         `json:"plane"`
	Subject    string         `json:"subject"`
	Email      string         `json:"email"`
	Groups     []string       `json:"groups"`
	TokenID    string         `json:"token_id"`
	Scopes     []string       `json:"scopes"`
	ClientIP   string         `json:"client_ip"`
	AuthMethod string         `json:"auth_method"`
	Provider   string         `json:"provider"`
	Model      string         `json:"model"`
	Alias      string         `json:"alias"`
	Portal     string         `json:"portal"`
	Server     string         `json:"server"`
	Tool       string         `json:"tool"`
	Arguments  map[string]any `json:"arguments"`
}

type decision struct {
	Allowed  bool   `json:"allowed"`
	PolicyID string `json:"policy_id,omitempty"`
}

func (s *Server) simulate(_ context.Context, q simulation) (any, error) {
	if q.Subject == "" {
		return nil, errInput
	}
	id := auth.VerifiedIdentity{Issuer: q.Issuer, Subject: q.Subject, Email: q.Email, Groups: q.Groups, TokenID: q.TokenID, Scopes: q.Scopes, ClientIP: q.ClientIP, AuthMethod: q.AuthMethod}
	switch q.Plane {
	case "ai":
		if q.Provider == "" || q.Model == "" {
			return nil, errInput
		}
		p, ok := s.policy.AI(id, q.Provider, q.Model, q.Alias)
		return decision{Allowed: ok, PolicyID: p.ID}, nil
	case "mcp":
		if q.Portal == "" || q.Server == "" && q.Tool != "" {
			return nil, errInput
		}
		// A tool simulation is a call, not discovery: always enforce CEL checks.
		if q.Tool != "" && q.Arguments == nil {
			q.Arguments = map[string]any{}
		}
		return decision{Allowed: s.policy.MCP(id, q.Portal, q.Server, q.Tool, q.Arguments)}, nil
	default:
		return nil, errInput
	}
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	count, err := s.audit.Count(r.Context())
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	entries, err := s.catalog.List(r.Context())
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	var approved, disabled, blocked int
	for _, e := range entries {
		if e.Kind != "tools" {
			continue
		}
		switch e.Status {
		case "approved":
			approved++
		case "disabled":
			disabled++
		case "blocked":
			blocked++
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, `# TYPE gateway_admin_requests_total counter
gateway_admin_requests_total %d
# TYPE gateway_audit_events gauge
gateway_audit_events %d
# TYPE gateway_mcp_tools gauge
gateway_mcp_tools{status="approved"} %d
gateway_mcp_tools{status="disabled"} %d
gateway_mcp_tools{status="blocked"} %d
`, s.requests.Load(), count, approved, disabled, blocked)
}

func invoke[T any](ctx context.Context, raw json.RawMessage, fn action[T]) (any, error) {
	args, err := decode[T](bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return fn(ctx, args)
}
