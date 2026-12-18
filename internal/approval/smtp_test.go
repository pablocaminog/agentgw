package approval

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestApprovalSMTP(t *testing.T) {
	const from, to = "gateway@example.org", "reviewer@example.org"
	const link = "https://gateway.example.org/approval?token=private"
	// Borrow a trusted loopback certificate without changing system roots.
	fixture := httptest.NewTLSServer(nil)
	serverTLS := &tls.Config{Certificates: fixture.TLS.Certificates}
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()

	for _, mode := range []string{"implicit", "starttls", "preview", "no-upgrade", "rejected", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			deadline := time.Now().Add(3 * time.Second)
			if err := ln.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			cfg := config.SMTPConfig{Addr: ln.Addr().String(), From: from, ImplicitTLS: mode == "implicit"}
			if mode == "starttls" || mode == "implicit" || mode == "no-upgrade" {
				cfg.Username, cfg.Password = "submit", "test-password"
			}
			sender := NewSMTP(cfg).(*smtpSender)
			sender.tls.RootCAs = roots
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- sender.Send(ctx, to, link) }()
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if mode == "cancel" {
				cancel() // Withhold the greeting so only cancellation can unblock the client.
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("expected cancellation, got %v", err)
					}
				case <-time.After(time.Second):
					t.Fatal("cancellation did not interrupt SMTP greeting")
				}
				return
			}
			if mode == "implicit" {
				conn = tls.Server(conn, serverTLS)
			}
			wire := textproto.NewConn(conn)
			reply := func(line string) {
				t.Helper()
				if err := wire.PrintfLine("%s", line); err != nil {
					t.Fatal(err)
				}
			}
			expect := func(command string) {
				t.Helper()
				if line, err := wire.ReadLine(); err != nil || line != command {
					t.Fatalf("expected %s command, read error: %v", strings.Fields(command)[0], err)
				}
			}
			reply("220 test mailbox")
			expect("EHLO localhost")
			if mode == "starttls" {
				reply("250-test mailbox")
				reply("250 STARTTLS")
				expect("STARTTLS")
				reply("220 ready")
				wire = textproto.NewConn(tls.Server(conn, serverTLS))
				expect("EHLO localhost")
			}
			if cfg.Username != "" {
				reply("250-test mailbox")
				reply("250 AUTH PLAIN")
				if mode == "no-upgrade" {
					if _, err := wire.ReadLine(); err != io.EOF || <-done == nil {
						t.Fatal("client did not abort before plaintext submission")
					}
					return
				}
				expect("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+cfg.Username+"\x00"+cfg.Password)))
				reply("235 authenticated")
			} else {
				reply("250 test mailbox")
			}
			expect("MAIL FROM:<" + from + ">")
			reply("250 ok")
			expect("RCPT TO:<" + to + ">")
			reply("250 ok")
			expect("DATA")
			reply("354 send mail")
			msg, err := mail.ReadMessage(wire.DotReader())
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(msg.Body)
			if err != nil || msg.Header.Get("From") != from || msg.Header.Get("To") != to ||
				!strings.Contains(msg.Header.Get("Content-Type"), "text/plain") || strings.Count(string(body), link) != 1 {
				t.Fatal("approval email missing review link or incorrect headers")
			}
			if mode == "rejected" {
				reply("550 rejected " + link)
				if err := <-done; err == nil || strings.Contains(err.Error(), link) {
					t.Fatal("failed to report rejection safely")
				}
				return
			}
			reply("250 accepted")
			expect("QUIT")
			reply("221 bye")
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
