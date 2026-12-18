package providers

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

// Represent finish reasons in chat terminology at the protocol boundary.
func finish(reason string, tools bool) string {
	switch reason {
	case "MAX_TOKENS", "max_tokens", "length":
		return "length"
	case "tool_use", "tool_calls", "function_call":
		return "tool_calls"
	case "SAFETY", "BLOCKLIST", "PROHIBITED_CONTENT", "RECITATION", "content_filter", "refusal":
		return "content_filter"
	}
	if tools {
		return "tool_calls"
	}
	return "stop"
}
func stopReason(a API, reason string) string {
	switch a {
	case Messages:
		switch reason {
		case "tool_calls":
			return "tool_use"
		case "length":
			return "max_tokens"
		case "content_filter":
			return "refusal"
		}
		return "end_turn"
	case Generate:
		switch reason {
		case "length":
			return "MAX_TOKENS"
		case "content_filter":
			return "SAFETY"
		}
		return "STOP"
	}
	return reason
}

func chatChunk(id, model string, created int64, delta object, reason any) object {
	return object{"id": id, "model": model, "created": created, "object": "chat.completion.chunk", "choices": []any{object{"index": 0, "delta": delta, "finish_reason": reason}}}
}
func assistant(id, model string, content []any, reason any, u Usage) object {
	return object{"id": id, "model": model, "role": "assistant", "type": "message", "content": content, "stop_reason": reason, "stop_sequence": nil, "usage": u.encode(Messages)}
}
func candidate(model string, parts []any, reason string) object {
	c := object{"index": 0, "content": object{"role": "model", "parts": parts}}
	if reason != "" {
		c["finishReason"] = reason
	}
	return object{"modelVersion": model, "candidates": []any{c}}
}
func outputMessage(id, status, text string) object {
	content := []any{}
	if status == "completed" || text != "" {
		content = append(content, outputText(text))
	}
	return object{"type": "message", "id": id, "role": "assistant", "status": status, "content": content}
}
func outputText(text string) object {
	return object{"type": "output_text", "text": text, "annotations": []any{}}
}
func response(id, model string, created int64, output []any, status string, usage any) object {
	b := object{"object": "response", "id": id, "created_at": created, "model": model, "output": output, "status": status, "usage": usage, "error": nil, "incomplete_details": nil}
	if status == "incomplete" {
		b["incomplete_details"] = object{"reason": "max_output_tokens"}
	}
	return b
}

func resultParts(from API, b object) ([]part, string, error) {
	var content []any
	var reason string
	switch from {
	case Messages:
		content = list(b["content"])
		reason = str(b["stop_reason"])
	case Generate:
		candidates := list(b["candidates"])
		if len(candidates) == 0 {
			return nil, "", ErrUnsupported
		}
		c := obj(candidates[0])
		content = list(obj(c["content"])["parts"])
		reason = str(c["finishReason"])
	case Chat:
		choices := list(b["choices"])
		if len(choices) == 0 {
			return nil, "", ErrUnsupported
		}
		c := obj(choices[0])
		reason = str(c["finish_reason"])
		m := obj(c["message"])
		content = append(items(m["content"]), list(m["tool_calls"])...)
	}
	var parts []part
	var tools bool
	for i, v := range content {
		m := obj(v)
		if m["type"] == "thinking" || m["type"] == "redacted_thinking" || m["thought"] == true {
			continue
		}
		p, err := decodePart(v)
		if err != nil {
			return nil, "", err
		}
		if p.kind == "call" {
			tools = true
			if p.id == "" {
				p.id = fmt.Sprintf("call_%d", i)
			}
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 && reason == "" {
		return nil, "", ErrUnsupported
	}
	return parts, finish(reason, tools), nil
}

// Translate converts a non-streaming upstream response into the client's API.
func Translate(from, to API, model string, b object, u Usage) (object, error) {
	if from == to {
		return b, nil
	}
	if from == Embed || from == BatchEmbed || from == Embeddings {
		return embeddingResponse(to, model, b, u)
	}
	parts, reason, err := resultParts(from, b)
	if err != nil {
		return nil, err
	}
	id := str(first(b, "id", "responseId"))
	if id == "" {
		id = "gw_" + rand.Text()
	}
	created := time.Now().Unix()
	reason = stopReason(to, reason)
	var blocks []any
	var text strings.Builder
	for _, p := range parts {
		if to == Responses && p.kind == "text" {
			text.WriteString(p.text)
			continue
		}
		blocks = append(blocks, p.block(to))
	}
	switch to {
	case Messages:
		return assistant(id, model, blocks, reason, u), nil
	case Generate:
		m := candidate(model, blocks, reason)
		m["usageMetadata"] = u.encode(to)
		return m, nil
	case Responses:
		if text.Len() > 0 || len(blocks) == 0 {
			blocks = append([]any{outputMessage("msg_"+id, "completed", text.String())}, blocks...)
		}
		status := "completed"
		if reason == "length" {
			status = "incomplete"
		}
		return response(id, model, created, blocks, status, u.encode(to)), nil
	default:
		msg := object{"role": "assistant", "content": nil}
		if len(parts) > 0 {
			msg = obj((turn{"assistant", parts}).messages(Chat)[0])
		}
		if content := list(msg["content"]); content != nil {
			for _, v := range content {
				if obj(v)["type"] != "text" {
					return nil, ErrUnsupported
				}
				text.WriteString(str(obj(v)["text"]))
			}
			msg["content"] = text.String()
		}
		return object{"object": "chat.completion", "model": model, "id": id, "created": created, "choices": []any{object{"index": 0, "message": msg, "finish_reason": reason}}, "usage": u.encode(to)}, nil
	}
}
