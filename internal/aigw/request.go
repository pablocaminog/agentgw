package aigw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

const maxBody = 32 << 20

type request struct {
	api            providers.API
	gateway, model string
	body           map[string]any
	stream, models bool
}

func endpoint(path string) (request, bool) {
	var q request
	kind := ""
	if prefix, ok := strings.CutPrefix(path, "/gw/"); ok {
		var rest string
		q.gateway, rest, ok = strings.Cut(prefix, "/")
		if !ok || q.gateway == "" {
			return q, false
		}
		kind, rest, ok = strings.Cut(rest, "/")
		if !ok {
			return q, false
		}
		path = "/" + rest
		if kind == "google-ai-studio" {
			kind = "gemini"
			if !strings.HasPrefix(rest, "v1beta/") {
				path = "/v1beta/" + rest
			}
		} else if !strings.HasPrefix(rest, "v1/") {
			path = "/v1/" + rest
		}
	}
	switch providers.API(path) {
	case providers.Chat, providers.Responses, providers.Messages, providers.Embeddings:
		q.api = providers.API(path)
	case "/v1/models":
		q.api = providers.Chat
		q.models = true
	case "/v1beta/models":
		q.api = providers.Generate
		q.models = true
	default:
		rest, ok := strings.CutPrefix(path, "/v1beta/models/")
		if !ok {
			return q, false
		}
		model, op, hasOp := rest, "", false
		if i := strings.LastIndexByte(rest, ':'); i >= 0 {
			model, op, hasOp = rest[:i], rest[i+1:], true
		}
		if model == "" {
			return q, false
		}
		q.model = model
		if !hasOp {
			q.api = providers.Model
		} else {
			switch providers.API(op) {
			case providers.Generate, providers.Count, providers.Embed, providers.BatchEmbed:
				q.api = providers.API(op)
			case "streamGenerateContent":
				q.api = providers.Generate
				q.stream = true
			default:
				if model != "auto" {
					return q, false
				}
				q.api, q.model = providers.Model, rest
			}
		}
	}
	return q, kind == "" || q.api.Provider() == kind
}

func decode(data []byte) (map[string]any, error) {
	var body map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&body); err != nil {
		return nil, err
	}
	if body == nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a single object")
	}
	return body, nil
}
func encode(v any) []byte { b, _ := json.Marshal(v); return b }
func validModel(s string) bool {
	if s == "" || len(s) > 1024 || strings.ContainsAny(s, "?#\\") {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c == 0x7f {
			return false
		}
	}
	for _, p := range strings.Split(s, "/") {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}
func (q *request) parse(data []byte) error {
	body, err := decode(data)
	if err != nil {
		return err
	}
	return q.parseBody(body)
}
func (q *request) parseBody(body map[string]any) error {
	q.body = body
	if q.api.Provider() != "gemini" {
		q.model, _ = body["model"].(string)
		if s, ok := body["stream"]; ok {
			stream, valid := s.(bool)
			if !valid || stream && q.api == providers.Embeddings {
				return errors.New("invalid stream parameter")
			}
			q.stream = stream
		}
	}
	if !validModel(q.model) {
		return errors.New("invalid model")
	}
	return nil
}

func (q request) maxOutput() (int, error) {
	if q.api == providers.Embeddings || q.api == providers.Embed || q.api == providers.BatchEmbed || q.api == providers.Model || q.api == providers.Count {
		return 0, nil
	}
	b := q.body
	if q.api == providers.Generate {
		b, _ = q.body["generationConfig"].(map[string]any)
		if b == nil {
			b, _ = q.body["generation_config"].(map[string]any)
		}
	}
	limit := 0
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens", "maxOutputTokens"} {
		if v, exists := b[k]; exists {
			n, ok := v.(json.Number)
			i, err := strconv.ParseInt(string(n), 10, 32)
			if !ok || err != nil || i <= 0 {
				return 0, errors.New("invalid output limit")
			}
			limit = max(limit, int(i))
		}
	}
	if limit == 0 {
		limit = 4096
	}
	for _, k := range []string{"n", "candidateCount", "candidate_count"} {
		if v, exists := b[k]; exists {
			n, ok := v.(json.Number)
			i, err := strconv.ParseInt(string(n), 10, 16)
			if !ok || err != nil || i <= 0 {
				return 0, errors.New("invalid output count")
			}
			limit *= int(i)
			break
		}
	}
	return limit, nil
}

func (h *Handler) credential(ctx context.Context, r *http.Request, name string, p config.Provider) (string, error) {
	switch p.Mode() {
	case "byok":
		key, err := h.vault.Get(ctx, "provider", name)
		if err != nil || len(key) == 0 {
			return "", errors.New("provider credential unavailable")
		}
		return string(key), nil
	case "passthrough":
		key := r.Header.Get("X-Gateway-Upstream-Key")
		// The auth layer exclusively verifies cf-aig-authorization when it
		// is present. Only in that case is a native header a distinct key.
		if key == "" && r.Header.Get("Cf-Aig-Authorization") != "" {
			switch p.Type {
			case "openai":
				if value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
					key = value
				}
			case "anthropic":
				key = r.Header.Get("X-Api-Key")
			case "gemini":
				key = r.Header.Get("X-Goog-Api-Key")
			}
		}
		if !distinctKey(r, key) {
			return "", errors.New("missing distinct upstream credential")
		}
		return key, nil
	case "api_key", "standard":
		if p.APIKey == "" && (p.Preset != "" || p.Mode() == "api_key") {
			return "", errors.New("missing provider key")
		}
		return p.APIKey, nil
	case "per_user_oauth":
		if h.broker == nil {
			return "", errors.New("OAuth broker unavailable")
		}
		return h.broker.AIUpstreamToken(ctx, auth.Identity(ctx).Subject, name)
	case "mtls", "aws_sigv4", "gcp_adc", "vercel_oidc", "oidc_exchange", "oauth_passthrough":
		return h.upstreams[name].Assertion(r)
	}
	return "", errors.New("unsupported upstream credential mode")
}

// A native API key is not a JWT forwarding channel. Ignore authorization
// scheme casing and whitespace when excluding the credential used for entry.
func distinctKey(r *http.Request, key string) bool {
	if key == "" || strings.ContainsAny(key, " \t\r\n") || strings.HasPrefix(key, "at_") || strings.Count(key, ".") == 2 {
		return false
	}
	for _, name := range []string{"Cf-Aig-Authorization", "Authorization"} {
		for _, value := range r.Header.Values(name) {
			parts := strings.Fields(value)
			if len(parts) > 0 && parts[len(parts)-1] == key {
				return false
			}
		}
		if name == "Cf-Aig-Authorization" && r.Header.Get(name) != "" {
			return true
		}
	}
	for _, name := range []string{"X-Api-Key", "X-Goog-Api-Key", "CF-Access-Jwt-Assertion", "X-Service-Client-Secret", "CF-Access-Client-Secret"} {
		if r.Header.Get(name) == key {
			return false
		}
	}
	return r.URL.Query().Get("key") != key
}

func upstreamURL(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return "", errors.New("invalid provider base URL")
	}
	base = strings.TrimRight(base, "/")
	for _, version := range []string{"/v1", "/v1beta"} {
		if strings.HasSuffix(base, version) && strings.HasPrefix(path, version+"/") {
			base = strings.TrimSuffix(base, version)
		}
	}
	return base + path, nil
}
func upstream(r *http.Request, p config.Provider, api providers.API, model string, stream bool, key string, data []byte) (*http.Request, error) {
	if p.Mode() != "standard" && p.Mode() != "byok" && p.Mode() != "api_key" && p.Mode() != "passthrough" {
		key = ""
	}
	path := api.Path(model, stream)
	if r.Method == http.MethodGet && model == "" {
		path = "/v1/models"
		if p.Type == "gemini" {
			path = "/v1beta/models"
		}
	}
	u, err := upstreamURL(p.BaseURL, path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if r.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	}
	// Construct a fresh allowlisted header set. In particular, never forward
	// the original query string, cookies, proxy headers or gateway credentials.
	switch p.Type {
	case "anthropic":
		version := r.Header.Get("Anthropic-Version")
		if version == "" {
			version = "2023-06-01"
		}
		req.Header.Set("Anthropic-Version", version)
		if beta := r.Header.Get("Anthropic-Beta"); beta != "" {
			req.Header.Set("Anthropic-Beta", beta)
		}
		if key != "" {
			req.Header.Set("X-Api-Key", key)
		}
	case "gemini":
		if key != "" {
			req.Header.Set("X-Goog-Api-Key", key)
		}
	case "openai":
		if beta := r.Header.Get("OpenAI-Beta"); beta != "" {
			req.Header.Set("OpenAI-Beta", beta)
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	for name, value := range p.ExtraHeaders {
		req.Header.Set(name, value)
	}
	return req, nil
}
