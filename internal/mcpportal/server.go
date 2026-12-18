package mcpportal

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/approval"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

var (
	denied          = &rpcError{Code: -32003, Message: "access denied"}
	blocked         = &rpcError{Code: -32004, Message: "blocked by data policy"}
	upstreamFailure = &rpcError{Code: -32002, Message: "upstream unavailable"}
	invalidParams   = &rpcError{Code: -32602, Message: "invalid params"}
	internalFailure = &rpcError{Code: -32603, Message: "internal error"}
)

type upstream struct {
	transport transport
	lock      chan struct{}
	synced    bool
}

type Server struct {
	approvals *approval.Manager
	db        *sql.DB
	cfg       config.MCPPortalConfig
	origin    string
	auth      *auth.Service
	policy    *policy.Engine
	dlp       *dlp.Scanner
	audit     *telemetry.Recorder
	cache     *cache.Cache
	upstreams map[string]*upstream
	mu        sync.Mutex
	sessions  map[string]*session
	closed    bool
}

func New(db *sql.DB, c config.Config, svc *auth.Service, p *policy.Engine, d *dlp.Scanner, a *telemetry.Recorder, store *cache.Cache) (*Server, error) {
	s := &Server{db: db, cfg: c.MCPPortal, origin: strings.TrimRight(c.Server.Origin, "/"), auth: svc, policy: p, dlp: d, audit: a, cache: store, upstreams: make(map[string]*upstream), sessions: make(map[string]*session)}
	if err := s.cfg.ValidateApprovals(s.origin); err != nil {
		return nil, err
	}
	if s.cfg.Approvals.SMTP.Addr != "" {
		s.approvals = approval.New(s.origin, s.cfg.Approvals, approval.NewSMTP(s.cfg.Approvals.SMTP), a)
	}
	for key, cfg := range s.cfg.Servers {
		t, err := newTransport(cfg)
		if err != nil {
			return nil, fmt.Errorf("MCP server %s: %w", key, err)
		}
		s.upstreams[key] = &upstream{transport: t, lock: make(chan struct{}, 1)}
	}
	for name, p := range s.cfg.Portals {
		for _, key := range p.Servers {
			if s.upstreams[key] == nil {
				return nil, fmt.Errorf("portal %s: unknown server %s", name, key)
			}
		}
		switch p.CodeMode {
		case "", "disabled", "offer", "default", "required":
		default:
			return nil, errors.New("invalid code mode")
		}
	}
	return s, nil
}

func (s *Server) RegisterApprovals(mux *http.ServeMux) {
	if s.approvals != nil {
		s.approvals.Register(mux)
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	for _, sess := range s.sessions {
		s.removeLocked(sess)
	}
	s.mu.Unlock()
	for _, up := range s.upstreams {
		up.transport.close()
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (s.origin != "" && s.origin != origin) || (s.origin == "" && (u.Host != r.Host || (u.Scheme != "http" && u.Scheme != "https"))) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}
	portal, path := "default", r.URL.Path
	if rest, ok := strings.CutPrefix(path, "/portals/"); ok {
		var route string
		portal, route, _ = strings.Cut(rest, "/")
		path = "/" + route
	}
	pc, ok := s.cfg.Portals[portal]
	if !ok || (path != "/mcp" && path != "/sse" && path != "/message") {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	id := auth.Identity(ctx)
	if id.Subject == "" || !s.policy.MCP(id, portal, "", "", nil) {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !supportedVersion(v) {
		http.Error(w, "unsupported protocol", http.StatusBadRequest)
		return
	}
	mode := r.Header.Get("X-MCP-Code-Mode")
	if path == "/sse" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		sess := s.createSession(portal, id, true, mode)
		if sess == nil {
			http.Error(w, "session limit", http.StatusServiceUnavailable)
			return
		}
		s.stream(w, r, sess)
		return
	}
	sid := r.Header.Get("Mcp-Session-Id")
	if path == "/message" {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		sid = r.URL.Query().Get("sessionId")
	}
	var sess *session
	if sid != "" {
		sess = s.session(sid, portal, id, path == "/message")
		if sess == nil {
			http.NotFound(w, r)
			return
		}
		if mode == "" {
			mode = sess.mode
		}
	} else if path == "/message" || r.Method == http.MethodGet || r.Method == http.MethodDelete {
		http.Error(w, "session ID required", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.stream(w, r, sess)
		return
	case http.MethodDelete:
		s.remove(sess)
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		methodNotAllowed(w, "POST, GET, DELETE")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil {
		http.Error(w, "invalid request body", http.StatusRequestEntityTooLarge)
		return
	}
	start := time.Now()
	var req request
	reply := response{JSONRPC: "2.0"}
	event := telemetry.Event{Plane: "mcp_portal", Portal: portal, CodeMode: codeEnabled(pc.CodeMode, mode), CacheStatus: "BYPASS", Status: http.StatusOK}
	defer func() { s.record(ctx, &event, start, reply.Error) }()
	if err := json.Unmarshal(data, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" || !validID(req.ID) {
		reply.Error = &rpcError{Code: -32600, Message: "invalid request"}
		if !json.Valid(data) {
			reply.Error = &rpcError{Code: -32700, Message: "parse error"}
		}
		event.Operation = "invalid"
	} else {
		event.Operation = rpcOperation(req.Method)
		if req.ID == nil {
			event.Status = http.StatusAccepted
			w.WriteHeader(http.StatusAccepted)
			return
		}
		reply.ID = req.ID
		if req.Method == "initialize" && sess != nil && !sess.legacy {
			reply.Error = invalidParams
		} else {
			reply.Result, reply.Error = s.dispatch(ctx, &event, req)
			if req.Method == "initialize" && sess == nil && reply.Error == nil {
				sess = s.createSession(portal, id, false, mode)
				if sess == nil {
					event.Status, event.ErrorCode = http.StatusServiceUnavailable, "session_limit"
					http.Error(w, "session limit", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Mcp-Session-Id", sess.id)
			}
		}
	}
	if sess != nil && sess.legacy {
		msg, _ := json.Marshal(reply)
		select {
		case sess.events <- msg:
			event.Status = http.StatusAccepted
			w.WriteHeader(http.StatusAccepted)
		case <-sess.done:
			event.Status, event.ErrorCode = http.StatusNotFound, "session_closed"
			http.NotFound(w, r)
		case <-ctx.Done():
			event.Status, event.ErrorCode = 499, "canceled"
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(reply); err != nil {
		event.Status, event.ErrorCode = http.StatusInternalServerError, "response_failed"
	}
}

func validID(id json.RawMessage) bool {
	return len(id) == 0 || id[0] == '"' || id[0] == '-' || (id[0] >= '0' && id[0] <= '9')
}
func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// Unknown method strings are arbitrary client data, not audit dimensions.
func rpcOperation(method string) string {
	switch method {
	case "initialize", "ping", "notifications/initialized", "notifications/cancelled",
		"tools/list", "prompts/list", "resources/list", "tools/call", "prompts/get", "resources/read":
		return method
	default:
		return "unknown"
	}
}

func (s *Server) dispatch(ctx context.Context, event *telemetry.Event, r request) (json.RawMessage, *rpcError) {
	portal := event.Portal
	switch r.Method {
	case "initialize":
		var init struct {
			Version string `json:"protocolVersion"`
		}
		if json.Unmarshal(r.Params, &init) != nil {
			return nil, invalidParams
		}
		if !supportedVersion(init.Version) {
			init.Version = protocol
		}
		caps := map[string]any{}
		for _, kind := range []string{"tools", "prompts", "resources"} {
			caps[kind] = map[string]bool{"listChanged": true}
		}
		return encoded(map[string]any{"protocolVersion": init.Version, "serverInfo": map[string]string{"name": "agentgw", "version": "1"}, "capabilities": caps})
	case "ping":
		return json.RawMessage(`{}`), nil
	case "tools/list", "prompts/list", "resources/list":
		kind, _, _ := strings.Cut(r.Method, "/")
		if err := s.bootstrap(ctx, event); err != nil {
			return nil, err
		}
		if event.CodeMode && kind == "tools" {
			return codeTools, nil
		}
		entries, err := s.allowed(ctx, portal, kind, "")
		if err != nil {
			return nil, internalFailure
		}
		items := make([]json.RawMessage, 0, len(entries))
		for _, e := range entries {
			if e.Name != e.Alias {
				var obj map[string]json.RawMessage
				if json.Unmarshal(e.Schema, &obj) != nil {
					return nil, internalFailure
				}
				obj[identifier(kind)], _ = json.Marshal(e.Alias)
				e.Schema, _ = json.Marshal(obj)
			}
			items = append(items, e.Schema)
		}
		return encoded(map[string]any{kind: items})
	case "tools/call", "prompts/get", "resources/read":
		kind, _, _ := strings.Cut(r.Method, "/")
		var params struct {
			Name      string         `json:"name"`
			URI       string         `json:"uri"`
			Arguments map[string]any `json:"arguments"`
		}
		if json.Unmarshal(r.Params, &params) != nil {
			return nil, invalidParams
		}
		if kind == "resources" {
			params.Name = params.URI
			params.Arguments = map[string]any{"uri": params.URI}
		}
		if params.Name == "" {
			return nil, invalidParams
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		if kind == "tools" && event.CodeMode {
			return s.code(ctx, event, params.Name, params.Arguments)
		}
		return s.invoke(ctx, event, kind, params.Name, params.Arguments)
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found"}
	}
}

func encoded(value any) (json.RawMessage, *rpcError) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, internalFailure
	}
	return raw, nil
}

func (s *Server) login(server string) *rpcError {
	return &rpcError{Code: -32001, Message: "upstream authorization required", Data: map[string]string{"server": server, "login_url": s.origin + "/oauth/mcp/" + url.PathEscape(server) + "/authorize"}}
}

func (s *Server) credential(ctx context.Context, key string) (string, error) {
	c := s.cfg.Servers[key]
	switch c.AuthMode {
	case "per_user_oauth":
		token, err := s.auth.UpstreamToken(ctx, auth.Identity(ctx).Subject, key)
		if err != nil || token == "" {
			return "", errUnauthorized
		}
		return token, nil
	case "service_token", "admin_credential":
		return c.Credential, nil
	default:
		return "", nil
	}
}

const requestTimeout = 30 * time.Second
