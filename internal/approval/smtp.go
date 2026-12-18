package approval

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

type smtpSender struct {
	cfg config.SMTPConfig
	tls *tls.Config
}

func NewSMTP(c config.SMTPConfig) Sender {
	host, _, _ := net.SplitHostPort(c.Addr)
	return &smtpSender{cfg: c, tls: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
}

func (s *smtpSender) Send(ctx context.Context, to, link string) error {
	if s.tls.ServerName == "" || strings.ContainsAny(s.cfg.Addr, "\x00\r\n\t /@\\?#") ||
		(s.cfg.Username == "") != (s.cfg.Password == "") || !config.ValidMailbox(s.cfg.From) ||
		!config.ValidMailbox(to) || strings.ContainsAny(link, "\r\n") {
		return errors.New("invalid approval mail settings")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.deliver(ctx, to, link); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// SMTP replies can echo the message, including the bearer link.
		return errors.New("approval mail delivery failed")
	}
	return nil
}

func (s *smtpSender) deliver(ctx context.Context, to, link string) error {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	defer raw.Close()
	// net/smtp has no context support, including while waiting for the greeting.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn := raw
	if s.cfg.ImplicitTLS {
		conn = tls.Client(raw, s.tls)
	}
	client, err := smtp.NewClient(conn, s.tls.ServerName)
	if err != nil {
		return err
	}
	if !s.cfg.ImplicitTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(s.tls); err != nil {
				return err
			}
		} else if s.cfg.Username != "" || !net.ParseIP(s.tls.ServerName).IsLoopback() {
			// Only an unauthenticated local preview on a literal loopback IP may omit TLS.
			return errors.New("SMTP requires STARTTLS")
		}
	}
	if s.cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.tls.ServerName)); err != nil {
			return err
		}
	}
	if err := client.Mail(s.cfg.From); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Date: %s\r\nFrom: %s\r\nTo: %s\r\nSubject: Review an MCP action\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"+
		"Review the proposed MCP action before approving or denying it.\r\n"+
		"This private, single-use link expires. Do not forward it.\r\n\r\n%s\r\n",
		time.Now().UTC().Format(time.RFC1123Z), s.cfg.From, to, link)
	if err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// DATA was accepted. A disconnect during QUIT must not invalidate the link.
	_ = client.Quit()
	return nil
}
