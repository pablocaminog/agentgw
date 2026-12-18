package mcpportal

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/pablocaminog/agentgw/internal/config"
)

// slots limits concurrent jobs. Each child has a single borrower, so a
// cancelled request cannot leave unread messages in another caller's stream.
type processPool struct {
	server   config.MCPServer
	slots    chan struct{}
	mu       sync.Mutex
	idle     []*process
	children map[*process]bool
	closed   bool
}

func newProcessPool(s config.MCPServer) *processPool {
	return &processPool{server: s, slots: make(chan struct{}, 4), children: make(map[*process]bool)}
}

type process struct {
	*connection
	pool  *processPool
	cmd   *exec.Cmd
	in    io.WriteCloser
	out   io.ReadCloser
	lines *bufio.Scanner
	stop  sync.Once
}

func (pool *processPool) start() (*process, error) {
	s := pool.server
	cmd := exec.Command(s.Command, s.Args...)
	// A nil Env would inherit *all* credentials from the gateway.
	cmd.Env = make([]string, 0, len(s.EnvAllowlist))
	for _, key := range s.EnvAllowlist {
		if value, ok := os.LookupEnv(key); ok && !strings.Contains(key, "=") {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{pool: pool, cmd: cmd, in: in, out: out, lines: scanner(out)}
	p.connection = &connection{wire: p}
	pool.children[p] = true
	return p, nil
}

func (pool *processPool) connect(ctx context.Context, _ string) (*connection, error) {
	select {
	case pool.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		<-pool.slots
		return nil, errors.New("stdio pool closed")
	}
	if n := len(pool.idle); n > 0 {
		p := pool.idle[n-1]
		pool.idle = pool.idle[:n-1]
		pool.mu.Unlock()
		return p.connection, nil
	}
	p, err := pool.start()
	pool.mu.Unlock()
	if err != nil {
		<-pool.slots
		return nil, err
	}
	if err := p.initialize(ctx); err != nil {
		p.release(false)
		return nil, err
	}
	return p.connection, nil
}

func (p *process) exchange(ctx context.Context, r request) (result json.RawMessage, err error) {
	stop := context.AfterFunc(ctx, p.kill)
	defer func() {
		if !stop() {
			result, err = nil, ctx.Err()
		}
	}()
	if err := json.NewEncoder(p.in).Encode(r); err != nil {
		return nil, err
	}
	if r.ID == nil {
		return nil, nil
	}
	for p.lines.Scan() {
		raw, err := decodeReply(p.lines.Bytes(), r.ID)
		if raw != nil || err != nil {
			return raw, err
		}
	}
	if err := p.lines.Err(); err != nil {
		return nil, err
	}
	return nil, io.ErrUnexpectedEOF
}

func (p *process) kill() {
	p.stop.Do(func() {
		p.in.Close()
		p.out.Close()
		p.cmd.Process.Kill()
		p.cmd.Wait()
	})
}

func (p *process) release(reuse bool) {
	pool := p.pool
	pool.mu.Lock()
	if reuse && !pool.closed {
		pool.idle = append(pool.idle, p)
	} else {
		delete(pool.children, p)
		p.kill()
	}
	pool.mu.Unlock()
	<-pool.slots
}

func (pool *processPool) close() {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.closed = true
	for p := range pool.children {
		p.kill()
	}
	pool.idle = nil
}
