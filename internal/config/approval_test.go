package config

import (
	"testing"
	"time"
)

func TestApprovalConfig(t *testing.T) {
	cfg := MCPPortalConfig{Approvals: ApprovalConfig{SMTP: SMTPConfig{Addr: "mail.example.org:587", From: "agent@example.org"}, Contacts: map[string]string{"alice": "user@example.org"}}, Servers: map[string]MCPServer{"docs": {Approval: Approval{Mode: "third_party", Email: "manager@example.org"}, Tools: map[string]Tool{"write": {}}}}}
	check := func(want bool) {
		t.Helper()
		if err := cfg.ValidateApprovals("https://gateway.example.org"); (err == nil) != want {
			t.Fatalf("valid=%t: %v", want, err)
		}
	}
	check(true)
	if cfg.ValidateApprovals("http://public.example.org") == nil {
		t.Fatal("unencrypted approval URL")
	}
	for _, r := range []Approval{{Mode: "auto"}, {Mode: "self"}, {Mode: "third_party", Email: "alternate@example.org"}, {Mode: "third_party", Email: "bad\nheader"}} {
		cfg.Servers["docs"].Tools["write"] = Tool{Approval: r}
		check(false)
	}
	cfg.Servers["docs"] = MCPServer{Tools: map[string]Tool{"write": {Approval: Approval{Mode: "self"}}}}
	check(true)
	cfg.Approvals.TTL = 2 * time.Hour
	check(false)
	cfg.Approvals.TTL = time.Minute
	cfg.Approvals.Contacts = nil
	check(false)
}
