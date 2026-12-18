package mcpportal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

// Run the test binary as an MCP subprocess; this exercises actual process
// inheritance, initialization, cancellation, and reuse without a shell.
func TestTransportsChild(t *testing.T) {
	if os.Getenv("PORTAL_CHILD") != "run" {
		return
	}
	in := json.NewDecoder(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for {
		var r request
		if in.Decode(&r) != nil {
			os.Exit(0)
		}
		if r.ID == nil {
			continue
		}
		var result any
		switch r.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": protocol, "capabilities": map[string]any{"tools": struct{}{}}}
		case "hang":
			time.Sleep(time.Hour)
		default:
			result = map[string]any{"pid": os.Getpid(), "visible": os.Getenv("PORTAL_CHILD"), "hidden": os.Getenv("GATEWAY_MASTER_KEY")}
		}
		out.Encode(map[string]any{"jsonrpc": "2.0", "id": r.ID, "result": result})
	}
}

func TestTransportsStdio(t *testing.T) {
	t.Setenv("GATEWAY_MASTER_KEY", "never-inherit")
	t.Setenv("PORTAL_CHILD", "run")
	exe, err := os.Executable()
	must(t, err)
	pool := newProcessPool(config.MCPServer{Command: exe, Args: []string{"-test.run=^TestTransportsChild$"}, EnvAllowlist: []string{"PORTAL_CHILD"}})
	defer pool.close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var first int
	for range 2 {
		conn, err := pool.connect(ctx, "")
		must(t, err)
		raw, err := conn.call(ctx, "inspect", nil)
		must(t, err)
		conn.release(true)
		var env struct {
			PID             int
			Visible, Hidden string
		}
		must(t, json.Unmarshal(raw, &env))
		if env.PID == 0 || env.Visible != "run" || env.Hidden != "" || first != 0 && first != env.PID {
			t.Fatalf("stdio isolation or reuse failed: %s", raw)
		}
		first = env.PID
	}
	conn, err := pool.connect(ctx, "")
	must(t, err)
	short, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	defer stop()
	_, err = conn.call(short, "hang", nil)
	conn.release(false)
	if err == nil || short.Err() == nil {
		t.Fatal("hanging process not interrupted")
	}
	conn, err = pool.connect(ctx, "")
	must(t, err)
	raw, err := conn.call(ctx, "inspect", nil)
	must(t, err)
	conn.release(true)
	var second struct{ PID int }
	must(t, json.Unmarshal(raw, &second))
	if second.PID == first {
		t.Fatal("cancelled process was reused")
	}
}

func TestTransportsLegacySSE(t *testing.T) {
	f := setup(t, configFor(config.MCPServer{Tools: map[string]config.Tool{"read": {Status: "approved"}}}))
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer legacy" {
			w.WriteHeader(401)
			return
		}
		f.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), auth.Identity(as("alice")))))
	}))
	defer host.Close()
	tx, err := newTransport(config.MCPServer{Transport: "sse", URL: host.URL + "/portals/default/sse"})
	must(t, err)
	defer tx.close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := tx.connect(ctx, "legacy")
	must(t, err)
	defer c.release(true)
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": "read"})
	must(t, err)
	if !strings.Contains(string(raw), "read:") {
		t.Fatal(string(raw))
	}
}

func TestTransportsStreamableHTTP(t *testing.T) {
	var deletes, notifications atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "upstream.test" || r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(401)
			return
		}
		if r.Method == "DELETE" && r.Header.Get("Mcp-Session-Id") == "session" {
			deletes.Add(1)
			w.WriteHeader(204)
			return
		}
		var req request
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(400)
			return
		}
		if req.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "session")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`, req.ID)
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "session" || r.Header.Get("MCP-Protocol-Version") != "2025-03-26" {
			w.WriteHeader(400)
			return
		}
		if req.Method == "notifications/initialized" {
			notifications.Add(1)
			w.WriteHeader(202)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, ": keepalive\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":%s,\"result\":{\"tools\":[]}}\n\n", req.ID)
	}))
	defer proxy.Close()
	tx, err := newTransport(config.MCPServer{Transport: "streamable_http", URL: "http://upstream.test/mcp", Proxy: proxy.URL})
	must(t, err)
	defer tx.close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := tx.connect(ctx, "token")
	must(t, err)
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	must(t, err)
	c.release(true)
	if string(raw) != `{"tools":[]}` || notifications.Load() != 1 || deletes.Load() != 1 {
		t.Fatalf("session lifecycle: %s, init=%d delete=%d", raw, notifications.Load(), deletes.Load())
	}
}

func TestTransportsRejectCrossOriginEndpoint(t *testing.T) {
	var forwarded atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded.Store(true) }))
	defer other.Close()
	sse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "event: endpoint\ndata: %s/message\n\n", other.URL)
	}))
	defer sse.Close()
	tx, err := newTransport(config.MCPServer{Transport: "sse", URL: sse.URL})
	must(t, err)
	defer tx.close()
	if _, err := tx.connect(t.Context(), "token"); err == nil || forwarded.Load() {
		t.Fatal("sent a credential to a different origin")
	}
}
