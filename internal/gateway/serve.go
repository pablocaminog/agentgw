package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func digest(c config.Config) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// Apply publishes only a fingerprint. Neither plaintext credentials nor the
// resolved configuration are written to the reload table.
func (r *Runtime) Apply(ctx context.Context, c config.Config) error {
	if err := r.Sync(ctx); err != nil {
		return err
	}
	sum, err := digest(c)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "UPDATE applied_config SET generation=generation+1,digest=? WHERE singleton=1", sum)
	return err
}

func listeners(c config.ServerConfig) (net.Listener, net.Listener, error) {
	var tc *tls.Config
	if c.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, nil, err
		}
		tc = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		if c.ClientCA != "" {
			b, err := os.ReadFile(c.ClientCA)
			if err != nil {
				return nil, nil, err
			}
			tc.ClientCAs = x509.NewCertPool()
			if !tc.ClientCAs.AppendCertsFromPEM(b) {
				return nil, nil, errors.New("invalid client CA bundle")
			}
			tc.ClientAuth = tls.VerifyClientCertIfGiven
			if c.RequireClientCert {
				tc.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}
	}
	data, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return nil, nil, err
	}
	admin, err := net.Listen("tcp", c.AdminListen)
	if err != nil {
		data.Close()
		return nil, nil, err
	}
	if tc != nil {
		return tls.NewListener(data, tc), tls.NewListener(admin, tc), nil
	}
	return data, admin, nil
}

// Serve drains both listeners on cancellation or a matching apply generation.
// A nil next configuration denotes shutdown, not a request to restart.
func (r *Runtime) Serve(ctx context.Context, c config.Config, load func() (config.Config, error)) (*config.Config, error) {
	var generation int64
	if err := r.db.QueryRowContext(ctx, "SELECT generation FROM applied_config").Scan(&generation); err != nil {
		return nil, err
	}
	data, admin, err := listeners(c.Server)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	if n := c.MCPPortal.SyncInterval; n > 0 {
		wg.Go(func() {
			t := time.NewTicker(n)
			defer t.Stop()
			for {
				select {
				case <-run.Done():
					return
				case <-t.C:
					syncCatalog(run, r)
				}
			}
		})
	}
	failures := make(chan error, 2)
	serve := func(l net.Listener, h http.Handler) *http.Server {
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, BaseContext: func(net.Listener) context.Context { return run }}
		wg.Go(func() { failures <- srv.Serve(l) })
		return srv
	}
	servers := []*http.Server{serve(data, r.Data), serve(admin, r.Admin)}
	defer func() {
		cancel()
		drain, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, s := range servers {
			if err := s.Shutdown(drain); err != nil {
				s.Close()
			}
		}
		wg.Wait()
	}()
	slog.Info("listening", "data", data.Addr().String(), "admin", admin.Addr().String())
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, nil
		case err := <-failures:
			return nil, err
		case <-poll.C:
			var next int64
			var want []byte
			if err := r.db.QueryRowContext(run, "SELECT generation,digest FROM applied_config").Scan(&next, &want); err != nil {
				if ctx.Err() != nil {
					return nil, nil
				}
				return nil, err
			}
			if next == generation {
				continue
			}
			updated, err := load()
			if err != nil {
				return nil, err
			}
			got, err := digest(updated)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(got, want) {
				return nil, errors.New("applied configuration differs from server file or secrets; refusing stale policy")
			}
			return &updated, nil
		}
	}
}
func syncCatalog(ctx context.Context, r *Runtime) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := r.Sync(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("MCP catalog sync failed", "error", err)
	}
}
