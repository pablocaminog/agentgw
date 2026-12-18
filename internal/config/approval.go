package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type IdentityRule struct {
	Subjects    []string `yaml:"subjects,omitempty" json:"subjects,omitempty"`
	Groups      []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Tokens      []string `yaml:"tokens,omitempty" json:"tokens,omitempty"`
	Issuers     []string `yaml:"issuers,omitempty" json:"issuers,omitempty"`
	AuthMethods []string `yaml:"auth_methods,omitempty" json:"auth_methods,omitempty"`
}

type Approval struct {
	Mode  string `yaml:"mode" json:"mode" jsonschema:"enum=auto,enum=self,enum=third_party"`
	Email string `yaml:"email,omitempty" json:"email,omitempty"`
}

type ApprovalConfig struct {
	TTL      time.Duration     `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	SMTP     SMTPConfig        `yaml:"smtp,omitempty" json:"smtp,omitempty"`
	Contacts map[string]string `yaml:"contacts,omitempty" json:"contacts,omitempty"`
}

type SMTPConfig struct {
	Addr        string `yaml:"addr" json:"addr"`
	From        string `yaml:"from" json:"from"`
	Username    string `yaml:"username,omitempty" json:"username,omitempty"`
	Password    string `yaml:"password,omitempty" json:"password,omitempty"`
	ImplicitTLS bool   `yaml:"implicit_tls,omitempty" json:"implicit_tls,omitempty"`
}

func ValidMailbox(value string) bool {
	addr, err := mail.ParseAddress(value)
	return err == nil && addr.Address == value && !strings.ContainsAny(value, "\r\n")
}
func (rule IdentityRule) validate() error {
	for _, list := range [][]string{rule.Subjects, rule.Groups, rule.Tokens, rule.Issuers, rule.AuthMethods} {
		for _, v := range list {
			if strings.TrimSpace(v) == "" {
				return errors.New("empty MCP identity selector")
			}
		}
	}
	return nil
}
func (rule Approval) Human() bool { return rule.Mode == "self" || rule.Mode == "third_party" }
func (rule Approval) valid() bool {
	switch rule.Mode {
	case "", "auto", "self":
		return rule.Email == ""
	case "third_party":
		return ValidMailbox(rule.Email)
	}
	return false
}
func (m MCPPortalConfig) ValidateApprovals(origin string) error {
	needed := false
	for _, p := range m.Portals {
		if err := p.Identity.validate(); err != nil {
			return err
		}
	}
	for name, s := range m.Servers {
		if err := s.Identity.validate(); err != nil {
			return err
		}
		if !s.Approval.valid() {
			return fmt.Errorf("invalid approval on server %q", name)
		}
		needed = needed || s.Approval.Human()
		for tool, t := range s.Tools {
			if err := t.Identity.validate(); err != nil {
				return err
			}
			if !t.Approval.valid() || s.Approval.Human() && t.Approval.Mode != "" && s.Approval != t.Approval {
				return fmt.Errorf("invalid or conflicting approval on %s/%s", name, tool)
			}
			needed = needed || t.Approval.Human()
		}
	}
	a := m.Approvals
	if a.TTL < 0 || a.TTL > time.Hour {
		return errors.New("approval ttl must be positive and at most 1h")
	}
	for subject, addr := range a.Contacts {
		if strings.TrimSpace(subject) == "" || !ValidMailbox(addr) {
			return errors.New("invalid approval contact")
		}
	}
	if !needed && a.SMTP == (SMTPConfig{}) {
		return nil
	}
	if needed && len(a.Contacts) == 0 {
		return errors.New("human approval requires trusted subject contacts")
	}
	u, err := url.Parse(origin)
	if err != nil || !secureEndpoint(origin) || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return errors.New("approval origin must be an HTTPS origin or loopback")
	}
	smtp := a.SMTP
	host, port, err := net.SplitHostPort(smtp.Addr)
	n, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 || !ValidMailbox(smtp.From) || (smtp.Username == "") != (smtp.Password == "") {
		return errors.New("configure smtp.addr (host:port), from and paired username/password")
	}
	return nil
}
