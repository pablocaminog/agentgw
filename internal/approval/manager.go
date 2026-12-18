// Package approval gates one retry of an exact MCP action on email consent.
package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

// Action is the resolved catalog entry and the post-DLP arguments that would
// be sent upstream. A retry must pass normal admission and DLP again.
type Action struct {
	Portal, Server, Kind, Name, Alias, SchemaHash string
	Arguments                                     map[string]any
}

type Result struct{ ID, Mode, State string }

type Sender interface {
	Send(ctx context.Context, to, link string) error
}

const (
	reviewPath     = "/approvals/review"
	maxRequests    = 1024
	maxReviewBytes = 16 << 20
)

type key struct{ scope, arguments [sha256.Size]byte }

type review struct {
	Action
	Subject, Issuer, AuthMethod string
	JSON                        []byte
	CSRF                        string
}

type request struct {
	result  Result
	expires time.Time
	timer   *time.Timer
	token   [sha256.Size]byte
	review  *review
	size    int
}

type Manager struct {
	origin   string
	ttl      time.Duration
	contacts map[string]string
	sender   Sender
	audit    *telemetry.Recorder

	mu       sync.Mutex
	requests map[key]*request
	links    map[[sha256.Size]byte]*request
	bytes    int
}

func New(origin string, c config.ApprovalConfig, sender Sender, audit *telemetry.Recorder) *Manager {
	if c.TTL == 0 {
		c.TTL = 10 * time.Minute
	}
	return &Manager{
		origin: strings.TrimSuffix(origin, "/"), ttl: c.TTL, contacts: c.Contacts, sender: sender, audit: audit,
		requests: make(map[key]*request), links: make(map[[sha256.Size]byte]*request),
	}
}

// Check reserves the request before sending mail. Neither SMTP nor a browser
// response holds the lock that protects link redemption and grant consumption.
func (m *Manager) Check(ctx context.Context, rule config.Approval, action Action) Result {
	if rule.Mode == "" || rule.Mode == "auto" {
		return Result{Mode: "auto", State: "auto"}
	}
	unavailable := Result{Mode: rule.Mode, State: "unavailable"}
	id := auth.Identity(ctx)
	to := m.contacts[id.Subject]
	if id.Subject == "" || to == "" || m.sender == nil || m.origin == "" || m.ttl <= 0 {
		return unavailable
	}
	switch rule.Mode {
	case "self":
	case "third_party":
		if rule.Email == "" || strings.EqualFold(to, rule.Email) {
			return unavailable
		}
		to = rule.Email
	default:
		return unavailable
	}

	// encoding/json sorts map keys. Keep only immutable JSON, never the caller's
	// map. Identity slices are private copies from auth.Identity.
	args, err := json.Marshal(action.Arguments)
	if err != nil {
		return unavailable
	}
	action.Arguments = nil
	slices.Sort(id.Groups)
	slices.Sort(id.Scopes)
	scope, _ := json.Marshal(struct {
		Action
		Subject, Issuer, TokenID, AuthMethod, Mode, Recipient string
		Groups, Scopes                                        []string
	}{action, id.Subject, id.Issuer, id.TokenID, id.AuthMethod, rule.Mode, to, id.Groups, id.Scopes})
	k := key{sha256.Sum256(scope), sha256.Sum256(args)}
	m.mu.Lock()
	if old := m.requests[k]; old != nil {
		if time.Now().Before(old.expires) {
			result := old.result
			if result.State == "approved" {
				m.remove(k, old)
			}
			m.mu.Unlock()
			return result
		}
		m.remove(k, old)
	}
	size := len(args) + len(scope)
	if len(m.requests) >= maxRequests || size > maxReviewBytes-m.bytes {
		m.mu.Unlock()
		return unavailable
	}
	token := rand.Text()
	r := &request{
		result:  Result{ID: rand.Text(), Mode: rule.Mode, State: "pending"},
		expires: time.Now().Add(m.ttl), token: sha256.Sum256([]byte(token)), size: size,
		review: &review{Action: action, Subject: id.Subject, Issuer: id.Issuer, AuthMethod: id.AuthMethod, JSON: args, CSRF: rand.Text()},
	}
	m.requests[k] = r
	m.bytes += size
	r.timer = time.AfterFunc(m.ttl, func() {
		m.mu.Lock()
		m.remove(k, r)
		m.mu.Unlock()
	})
	m.mu.Unlock()

	err = m.sender.Send(ctx, to, m.origin+reviewPath+"?token="+token)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil || !time.Now().Before(r.expires) {
		m.remove(k, r)
		return unavailable
	}
	// A failed or partial SMTP delivery must never leave a usable link.
	m.links[r.token] = r
	return r.result
}

// Called with mu held. An old timer or SMTP completion can race a replacement.
func (m *Manager) remove(k key, r *request) {
	if m.requests[k] != r {
		return
	}
	r.timer.Stop()
	delete(m.requests, k)
	delete(m.links, r.token)
	m.bytes -= r.size
}

//go:embed review.html
var reviewHTML string

//go:embed review.css
var reviewCSS []byte

var page = template.Must(template.New("review").Parse(reviewHTML))

func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+reviewPath, m.serveReview)
	mux.HandleFunc("POST "+reviewPath, m.serveReview)
	mux.HandleFunc("GET /approvals/review.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(reviewCSS)
	})
}

func (m *Manager) serveReview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	post := r.Method == http.MethodPost
	origins := r.Header.Values("Origin")
	if (post || len(origins) > 0) && (len(origins) != 1 || origins[0] != m.origin) {
		http.Error(w, "Forbidden origin", http.StatusForbidden)
		return
	}
	var token, decision string
	if post {
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if r.ParseForm() != nil || len(r.PostForm["token"]) != 1 || len(r.PostForm["csrf"]) != 1 || len(r.PostForm["decision"]) != 1 {
			http.Error(w, "Invalid review", http.StatusBadRequest)
			return
		}
		token, decision = r.PostForm.Get("token"), r.PostForm.Get("decision")
		if decision != "approve" && decision != "deny" {
			http.Error(w, "Invalid decision", http.StatusBadRequest)
			return
		}
	} else {
		token = r.URL.Query().Get("token")
	}

	m.mu.Lock()
	req := m.links[sha256.Sum256([]byte(token))]
	if req == nil || !time.Now().Before(req.expires) {
		m.mu.Unlock()
		http.Error(w, "This review link is invalid, expired, or already used.", http.StatusGone)
		return
	}
	v := req.review
	if post {
		if subtle.ConstantTimeCompare([]byte(v.CSRF), []byte(r.PostForm.Get("csrf"))) != 1 {
			m.mu.Unlock()
			http.Error(w, "Invalid review", http.StatusForbidden)
			return
		}
		delete(m.links, req.token)
		m.bytes -= req.size
		req.size, req.review = 0, nil
		req.result.State = "denied"
		if decision == "approve" {
			req.result.State = "approved"
		}
	}
	result := req.result
	m.mu.Unlock()

	if post && m.audit != nil {
		ctx := auth.WithIdentity(r.Context(), auth.VerifiedIdentity{Subject: v.Subject, AuthMethod: v.AuthMethod, Issuer: v.Issuer})
		event := telemetry.Event{
			Plane: "mcp_portal", Operation: "approval/decision", Portal: v.Portal, Status: http.StatusOK,
			ActualProviderOrServer: v.Server, Issuer: v.Issuer,
			ApprovalID: result.ID, ApprovalMode: result.Mode, ApprovalState: result.State,
		}
		if v.Kind == "tools" {
			event.Tool = v.Name
		}
		m.audit.Record(ctx, event)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page.Execute(w, struct {
		*review
		Result
		Token   string
		Expires string
	}{v, result, token, req.expires.UTC().Format(time.RFC1123)})
}
