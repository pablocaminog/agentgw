package mcpportal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

type httpTransport struct {
	client *http.Client
	base   *url.URL
	legacy bool
}

func newHTTPTransport(s config.MCPServer) (*httpTransport, error) {
	base, err := url.Parse(s.URL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || base.User != nil {
		return nil, errors.New("invalid upstream URL")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if s.Proxy != "" {
		proxy, err := url.Parse(s.Proxy)
		if err != nil || proxy.Host == "" || (proxy.Scheme != "http" && proxy.Scheme != "https") {
			return nil, errors.New("invalid proxy URL")
		}
		t.Proxy = http.ProxyURL(proxy)
	}
	return &httpTransport{base: base, legacy: s.Transport == "sse", client: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (t *httpTransport) close() { t.client.CloseIdleConnections() }

type httpWire struct {
	*httpTransport
	conn                *connection
	endpoint            *url.URL
	credential, session string
	stream              io.ReadCloser
	events              *bufio.Scanner
}

func (t *httpTransport) connect(ctx context.Context, token string) (*connection, error) {
	w := &httpWire{httpTransport: t, endpoint: t.base, credential: token}
	w.conn = &connection{wire: w}
	if t.legacy {
		res, err := w.send(ctx, http.MethodGet, nil)
		if err != nil {
			return nil, err
		}
		w.stream = res.Body
		w.events = scanner(res.Body)
		kind, data, err := readEvent(w.events)
		// An upstream controls this URL. Never send a credential off-origin.
		u, parseErr := t.base.Parse(string(data))
		if err != nil || kind != "endpoint" || len(data) == 0 || parseErr != nil || u.User != nil || u.Scheme != t.base.Scheme || u.Host != t.base.Host {
			res.Body.Close()
			return nil, errors.New("invalid upstream SSE endpoint")
		}
		w.endpoint = u
	}
	if err := w.conn.initialize(ctx); err != nil {
		w.release(false)
		return nil, err
	}
	return w.conn, nil
}

func (w *httpWire) release(_ bool) {
	if w.stream != nil {
		w.stream.Close()
		return
	}
	if w.session != "" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if res, err := w.send(ctx, http.MethodDelete, nil); err == nil {
			res.Body.Close()
		}
	}
}

var errUnauthorized = errors.New("upstream authorization required")

func (w *httpWire) send(ctx context.Context, method string, data []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, w.endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if w.credential != "" {
		req.Header.Set("Authorization", "Bearer "+w.credential)
	}
	if w.session != "" {
		req.Header.Set("Mcp-Session-Id", w.session)
	}
	if w.conn.version != "" {
		req.Header.Set("MCP-Protocol-Version", w.conn.version)
	}
	res, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized {
			return nil, errUnauthorized
		}
		return nil, fmt.Errorf("upstream HTTP %d", res.StatusCode)
	}
	return res, nil
}

func (w *httpWire) exchange(ctx context.Context, r request) (json.RawMessage, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	res, err := w.send(ctx, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if !w.legacy && r.Method == "initialize" {
		w.session = res.Header.Get("Mcp-Session-Id")
	}
	if r.ID == nil {
		return nil, nil
	}
	events := w.events
	if events == nil {
		if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
			data, err := io.ReadAll(io.LimitReader(res.Body, maxMessage+1))
			if err != nil || len(data) > maxMessage {
				return nil, errors.New("invalid upstream body")
			}
			result, err := decodeReply(data, r.ID)
			if result == nil && err == nil {
				return nil, errors.New("missing upstream response")
			}
			return result, err
		}
		events = scanner(res.Body)
	}
	for {
		kind, data, err := readEvent(events)
		if err != nil {
			return nil, err
		}
		if kind != "message" {
			continue
		}
		result, err := decodeReply(data, r.ID)
		if result != nil || err != nil {
			return result, err
		}
	}
}

func scanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(nil, maxMessage)
	return s
}

func readEvent(s *bufio.Scanner) (string, []byte, error) {
	kind := "message"
	var data []byte
	for s.Scan() {
		line := s.Bytes()
		if len(line) == 0 {
			if len(data) != 0 {
				return kind, data[:len(data)-1], nil
			}
			kind = "message"
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			kind = string(value)
		case "data":
			if len(data)+len(value) > maxMessage {
				return "", nil, errors.New("oversized SSE event")
			}
			data = append(data, value...)
			data = append(data, '\n')
		}
	}
	if err := s.Err(); err != nil {
		return "", nil, err
	}
	return "", nil, io.EOF
}
