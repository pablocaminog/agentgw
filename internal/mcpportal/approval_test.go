package mcpportal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/approval"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type mailbox struct {
	to, link string
	sends    int
}

func (m *mailbox) Send(ctx context.Context, to, link string) error {
	m.to, m.link = to, link
	m.sends++
	return nil
}
func (m *mailbox) decide(t *testing.T, h http.Handler, decision string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", m.link, nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/repo/file") {
		t.Fatal("review missing action")
	}
	f := url.Values{"decision": {decision}}
	for _, field := range []string{"csrf", "token"} {
		v := regexp.MustCompile(`name="` + field + `" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(v) != 2 {
			t.Fatal("missing form field", field)
		}
		f.Set(field, v[1])
	}
	r := httptest.NewRequest("POST", "https://gateway.test/approvals/review", strings.NewReader(f.Encode()))
	r.Header.Set("Origin", "https://gateway.test")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}
func TestActionApproval(t *testing.T) {
	for _, mode := range []string{"self", "third_party"} {
		t.Run(mode, func(t *testing.T) {
			server := config.MCPServer{Tools: map[string]config.Tool{"read": {Status: "approved", Approval: config.Approval{Mode: "auto"}}, "write": {Status: "approved", Identity: config.IdentityRule{Subjects: []string{"alice"}}, Approval: config.Approval{Mode: "self"}}}}
			recipient := "alice@example.org"
			if mode == "third_party" {
				recipient = "review@example.org"
				server.Approval = config.Approval{Mode: mode, Email: recipient}
				server.Tools["read"] = config.Tool{Status: "approved"}
				w := server.Tools["write"]
				w.Approval = config.Approval{}
				server.Tools["write"] = w
			}
			c := configFor(server)
			c.MCPPortal.Portals = map[string]config.Portal{"default": {Servers: []string{"docs"}, CodeMode: "offer"}}
			c.MCPPortal.Approvals = config.ApprovalConfig{TTL: time.Minute, Contacts: map[string]string{"alice": "alice@example.org"}, SMTP: config.SMTPConfig{Addr: "mail.test:587", From: "op@example.org"}}
			f := setup(t, c)
			inbox := &mailbox{}
			f.approvals = approval.New(f.origin, c.MCPPortal.Approvals, inbox, f.audit)
			mux := http.NewServeMux()
			f.RegisterApprovals(mux)
			args := map[string]any{"path": "/repo/file"}
			run := func() response { return tool(t, f, "alice", "write", args) }
			expectError(t, tool(t, f, "bob", "write", args), -32003)
			if strings.Contains(string(rpc(t, f, "bob", "tools/list", nil).Result), `"write"`) {
				t.Fatal("hidden tool was discoverable")
			}
			pending := run()
			expectError(t, pending, -32008)
			data, _ := json.Marshal(pending.Error)
			if strings.Contains(string(data), "token=") || strings.Contains(string(data), "@example.org") {
				t.Fatal("approval link or recipient leaked")
			}
			header := map[string]string{"X-MCP-Code-Mode": "true"}
			js := post(t, f, "alice", "/mcp", "tools/call", map[string]any{"name": "execute", "arguments": map[string]any{"code": `mcp.call("write",{path:"/repo/file"})`}}, header)
			if !strings.Contains(js.Body.String(), `-32008`) || inbox.to != recipient || inbox.sends != 1 || f.calls.Load() != 0 {
				t.Fatalf("wrong nested decision or duplicate send: %s", js.Body)
			}
			inbox.decide(t, mux, "approve")
			expect(t, run(), "write:")
			expectError(t, run(), -32008)
			inbox.decide(t, mux, "deny")
			expectError(t, run(), -32009)
			if f.calls.Load() != 1 || inbox.sends != 2 {
				t.Fatal("replayed grant or denial")
			}
			events, err := f.audit.Query(t.Context(), telemetry.Filter{})
			must(t, err)
			var approved, denied bool
			for _, e := range events {
				if e.Operation == "tools/call" && e.ApprovalID != "" {
					approved = approved || e.ApprovalState == "approved" && e.Attempts == 1
					denied = denied || e.ApprovalState == "denied" && e.Outcome == "denied"
				}
			}
			if !approved || !denied {
				t.Fatal("approval states missing from logs")
			}
			if mode == "self" {
				expect(t, tool(t, f, "alice", "read", args), "read:")
			} else {
				expectError(t, tool(t, f, "alice", "read", args), -32008)
			}
		})
	}
}
