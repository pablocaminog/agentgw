// Package providers adapts the public model protocols to each other. Native
// requests keep their provider-specific fields, including extension fields.
package providers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

type API string

const (
	Chat       API = "/v1/chat/completions"
	Responses  API = "/v1/responses"
	Embeddings API = "/v1/embeddings"
	Messages   API = "/v1/messages"
	Generate   API = "generateContent"
	Embed      API = "embedContent"
	BatchEmbed API = "batchEmbedContents"
	Count      API = "countTokens"
	Model      API = "getModel"
)

func (a API) Provider() string {
	switch a {
	case Chat, Responses, Embeddings:
		return "openai"
	case Messages:
		return "anthropic"
	default:
		return "gemini"
	}
}

func (a API) Path(model string, stream bool) string {
	if a.Provider() != "gemini" {
		return string(a)
	}
	path := "/v1beta/models/" + url.PathEscape(model)
	if a == Model {
		return path
	}
	if stream {
		return path + ":streamGenerateContent?alt=sse"
	}
	return path + ":" + string(a)
}

type object = map[string]any

func obj(v any) object { m, _ := v.(object); return m }
func list(v any) []any { l, _ := v.([]any); return l }
func str(v any) string { s, _ := v.(string); return s }
func integer(v any) int {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case int:
		return n
	case float64:
		return int(n)
	}
	return 0
}
func first(m object, keys ...string) any {
	for _, k := range keys {
		if m[k] != nil {
			return m[k]
		}
	}
	return nil
}
func put(m object, k string, v any) {
	if v != nil {
		m[k] = v
	}
}
func asJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

var ErrUnsupported = errors.New("unsupported cross-provider operation or content")

// Adapt returns the API and body to send upstream. The caller can try another
// destination when a route cannot carry a particular operation losslessly.
func Adapt(from API, kind, model string, body object, stream bool) (API, object, error) {
	if from.Provider() == kind {
		if kind != "gemini" {
			out := make(object, len(body))
			for k, v := range body {
				out[k] = v
			}
			out["model"] = model
			return from, out, nil
		}
		if from == BatchEmbed {
			requests := make([]any, 0, len(list(body["requests"])))
			for _, v := range list(body["requests"]) {
				entry := object{}
				for k, x := range obj(v) {
					entry[k] = x
				}
				entry["model"] = "models/" + model
				requests = append(requests, entry)
			}
			return from, object{"requests": requests}, nil
		}
		return from, body, nil
	}
	if from == Embeddings || from == Embed || from == BatchEmbed {
		return adaptEmbedding(from, kind, model, body)
	}
	if from == Count || from == Model {
		return "", nil, ErrUnsupported
	}
	to := map[string]API{"openai": Chat, "anthropic": Messages, "gemini": Generate}[kind]
	if to == "" {
		return "", nil, ErrUnsupported
	}
	c, err := decodeConversation(from, body)
	if err != nil {
		return "", nil, err
	}
	out, err := c.encode(to, model, stream)
	return to, out, err
}

func adaptEmbedding(from API, kind, model string, b object) (API, object, error) {
	if from == Embeddings && kind == "gemini" {
		if str(b["encoding_format"]) == "base64" {
			return "", nil, ErrUnsupported
		}
		entry := func(s string) object {
			m := object{"model": "models/" + model, "content": object{"parts": []any{object{"text": s}}}}
			put(m, "outputDimensionality", b["dimensions"])
			return m
		}
		if s, ok := b["input"].(string); ok {
			return Embed, entry(s), nil
		}
		var reqs []any
		for _, v := range list(b["input"]) {
			s, ok := v.(string)
			if !ok {
				return "", nil, ErrUnsupported
			}
			reqs = append(reqs, entry(s))
		}
		if len(reqs) > 0 {
			return BatchEmbed, object{"requests": reqs}, nil
		}
	}
	if kind == "openai" {
		entries := list(b["requests"])
		if from == Embed {
			entries = []any{b}
		}
		var inputs []string
		out := object{"model": model}
		for _, entry := range entries {
			var text strings.Builder
			for _, part := range list(obj(obj(entry)["content"])["parts"]) {
				s, ok := obj(part)["text"].(string)
				if !ok {
					return "", nil, ErrUnsupported
				}
				text.WriteString(s)
			}
			inputs = append(inputs, text.String())
			put(out, "dimensions", obj(entry)["outputDimensionality"])
		}
		if len(inputs) > 0 {
			out["input"] = inputs
			return Embeddings, out, nil
		}
	}
	return "", nil, ErrUnsupported
}

// Usage is cumulative, not additive: many providers repeat totals at the end
// of a stream. Anthropic reports input and output in separate events.
type Usage struct {
	Input, Output int
	// Detail counts are already included in vendor totals, not extra charges.
	Cached, Reasoning int
}

func (u *Usage) Observe(b object) {
	if b["message"] != nil {
		u.Observe(obj(b["message"]))
	}
	if b["response"] != nil {
		u.Observe(obj(b["response"]))
	}
	m := obj(first(b, "usage", "usageMetadata"))
	if m == nil {
		return
	}
	cacheReads := integer(m["cache_read_input_tokens"])
	thoughts := integer(m["thoughtsTokenCount"])
	in := obj(first(m, "prompt_tokens_details", "input_tokens_details"))
	out := obj(first(m, "completion_tokens_details", "output_tokens_details"))
	u.Cached = max(u.Cached, cacheReads, integer(in["cached_tokens"]), integer(first(m, "cachedContentTokenCount", "prompt_cache_hit_tokens")))
	u.Reasoning = max(u.Reasoning, thoughts, integer(out["reasoning_tokens"]), integer(m["reasoning_tokens"]))
	u.Input = max(u.Input, integer(first(m, "prompt_tokens", "input_tokens", "promptTokenCount"))+integer(m["cache_creation_input_tokens"])+cacheReads)
	u.Output = max(u.Output, integer(first(m, "completion_tokens", "output_tokens", "candidatesTokenCount"))+thoughts)
	if total := integer(first(m, "total_tokens", "totalTokenCount")); total > u.Input+u.Output {
		u.Output = total - u.Input
	}
}
func (u Usage) encode(a API) object {
	switch a {
	case Chat, Embeddings:
		return object{"prompt_tokens": u.Input, "completion_tokens": u.Output, "total_tokens": u.Input + u.Output}
	case Messages:
		return object{"input_tokens": u.Input, "output_tokens": u.Output}
	case Responses:
		return object{"input_tokens": u.Input, "output_tokens": u.Output, "total_tokens": u.Input + u.Output}
	default:
		return object{"promptTokenCount": u.Input, "candidatesTokenCount": u.Output, "totalTokenCount": u.Input + u.Output}
	}
}

func embeddingResponse(to API, model string, b object, u Usage) (object, error) {
	var out []any
	if to == Embeddings {
		embs := list(b["embeddings"])
		if b["embedding"] != nil {
			embs = []any{b["embedding"]}
		}
		for i, item := range embs {
			out = append(out, object{"index": i, "object": "embedding", "embedding": obj(item)["values"]})
		}
		if len(out) > 0 {
			return object{"object": "list", "model": model, "data": out, "usage": u.encode(to)}, nil
		}
	} else {
		for _, item := range list(b["data"]) {
			out = append(out, object{"values": obj(item)["embedding"]})
		}
		if to == Embed && len(out) == 1 {
			return object{"embedding": out[0]}, nil
		}
		if to == BatchEmbed && len(out) > 0 {
			return object{"embeddings": out}, nil
		}
	}
	return nil, fmt.Errorf("invalid embedding response")
}
