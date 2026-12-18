package providers

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Keep the order of interleaved text, images, calls and results. A call's name
// is needed by Gemini even when the originating SDK supplied only a call ID.
type part struct {
	kind, text, id, name, mime string
	value                      any
}
type turn struct {
	role  string
	parts []part
}
type conversation struct {
	system                                 []string
	turns                                  []turn
	tools                                  []any
	choice                                 string
	temperature, topP, limit, stop, format any
}

func parseArgs(v any) (any, error) {
	if s, ok := v.(string); ok {
		if s == "" {
			return object{}, nil
		}
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if !json.Valid([]byte(s)) || dec.Decode(&v) != nil {
			return nil, ErrUnsupported
		}
	}
	if v == nil {
		v = object{}
	}
	return v, nil
}

func decodePart(v any) (part, error) {
	if s, ok := v.(string); ok {
		return part{kind: "text", text: s}, nil
	}
	m := obj(v)
	if s, ok := m["text"].(string); ok {
		return part{kind: "text", text: s}, nil
	}
	switch str(m["type"]) {
	case "image_url", "input_image":
		u := str(m["image_url"])
		if u == "" {
			u = str(obj(m["image_url"])["url"])
		}
		if mime, data, ok := strings.Cut(strings.TrimPrefix(u, "data:"), ";base64,"); ok {
			return part{kind: "image", mime: mime, text: data}, nil
		}
		return part{kind: "url", text: u}, nil
	case "image":
		s := obj(m["source"])
		if s["type"] == "url" {
			return part{kind: "url", text: str(s["url"])}, nil
		}
		return part{kind: "image", mime: str(s["media_type"]), text: str(s["data"])}, nil
	case "tool_result", "function_call_output":
		return part{kind: "result", id: str(first(m, "tool_use_id", "call_id")), value: first(m, "content", "output")}, nil
	case "function", "function_call", "tool_use":
		fn := obj(m["function"])
		if fn == nil {
			fn = m
		}
		args, err := parseArgs(first(fn, "arguments", "input"))
		return part{kind: "call", id: str(first(m, "call_id", "id")), name: str(fn["name"]), value: args}, err
	}
	if s := obj(first(m, "inlineData", "inline_data")); s != nil {
		return part{kind: "image", mime: str(first(s, "mimeType", "mime_type")), text: str(s["data"])}, nil
	}
	if s := obj(m["fileData"]); s != nil {
		return part{kind: "url", mime: str(s["mimeType"]), text: str(s["fileUri"])}, nil
	}
	if s := obj(m["functionCall"]); s != nil {
		return part{kind: "call", id: str(s["id"]), name: str(s["name"]), value: s["args"]}, nil
	}
	if s := obj(m["functionResponse"]); s != nil {
		return part{kind: "result", id: str(s["id"]), name: str(s["name"]), value: s["response"]}, nil
	}
	if m["function"] != nil {
		fn := obj(m["function"])
		args, err := parseArgs(fn["arguments"])
		return part{kind: "call", id: str(m["id"]), name: str(fn["name"]), value: args}, err
	}
	return part{}, ErrUnsupported
}

func items(v any) []any {
	if v == nil {
		return nil
	}
	if l, ok := v.([]any); ok {
		return l
	}
	return []any{v}
}

func decodeConversation(from API, b object) (conversation, error) {
	var c conversation
	if b["previous_response_id"] != nil || b["conversation"] != nil || integer(b["n"]) > 1 {
		return c, ErrUnsupported
	}
	config := b
	if from == Generate {
		config = obj(first(b, "generationConfig", "generation_config"))
	}
	c.temperature = config["temperature"]
	c.topP = first(config, "top_p", "topP")
	c.limit = first(config, "max_tokens", "max_completion_tokens", "max_output_tokens", "maxOutputTokens")
	c.stop = first(config, "stop", "stop_sequences", "stopSequences")
	if s, ok := c.stop.(string); ok {
		c.stop = []any{s}
	}
	c.format = first(obj(b["response_format"]), "type")
	if config["responseMimeType"] == "application/json" {
		c.format = "json_object"
	}
	sys := first(b, "system", "instructions", "systemInstruction", "system_instruction")
	if obj(sys) != nil {
		sys = obj(sys)["parts"]
	}
	for _, v := range items(sys) {
		p, err := decodePart(v)
		if err != nil || p.kind != "text" {
			return c, ErrUnsupported
		}
		c.system = append(c.system, p.text)
	}
	calls := map[string]string{}
	for _, v := range items(first(b, "messages", "contents", "input")) {
		m := obj(v)
		role := str(m["role"])
		if role == "model" {
			role = "assistant"
		}
		if role == "" {
			role = "user"
		}
		var parts []part
		content := items(first(m, "content", "parts"))
		if _, ok := v.(string); ok || m["type"] == "function_call" || m["type"] == "function_call_output" {
			content = []any{v}
		}
		if role == "tool" {
			role = "user"
			content = []any{object{"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}}
		}
		for _, item := range append(content, list(m["tool_calls"])...) {
			p, err := decodePart(item)
			if err != nil {
				return c, err
			}
			switch p.kind {
			case "call":
				role = "assistant"
				if p.id == "" {
					p.id = fmt.Sprintf("call_%d", len(calls))
				}
				calls[p.id] = p.name
			case "result":
				if p.name == "" {
					p.name = calls[p.id]
				}
				if p.id == "" {
					for id, name := range calls {
						if name == p.name {
							p.id = id
							break
						}
					}
				}
				delete(calls, p.id)
			}
			if role == "system" || role == "developer" {
				if p.kind != "text" {
					return c, ErrUnsupported
				}
				c.system = append(c.system, p.text)
			} else {
				parts = append(parts, p)
			}
		}
		if len(parts) > 0 {
			c.turns = append(c.turns, turn{role, parts})
		} else if role != "system" && role != "developer" {
			return c, ErrUnsupported
		}
	}
	if len(c.turns) == 0 {
		return c, ErrUnsupported
	}
	for _, t := range list(b["tools"]) {
		tool := obj(t)
		if fn := obj(tool["function"]); fn != nil {
			tool = fn
		}
		decls := list(tool["functionDeclarations"])
		if decls == nil {
			decls = []any{tool}
		}
		for _, d := range decls {
			fn := obj(d)
			if str(fn["name"]) == "" {
				return c, ErrUnsupported
			}
			declaration := object{"name": fn["name"]}
			put(declaration, "description", fn["description"])
			put(declaration, "parameters", first(fn, "parameters", "input_schema"))
			c.tools = append(c.tools, declaration)
		}
	}
	choice := b["tool_choice"]
	c.choice = str(choice)
	if ch := obj(choice); ch != nil {
		c.choice = str(ch["type"])
		if name := str(first(ch, "name")); name != "" {
			c.choice = name
		}
		if name := str(obj(ch["function"])["name"]); name != "" {
			c.choice = name
		}
	}
	if fc := obj(obj(b["toolConfig"])["functionCallingConfig"]); fc != nil {
		c.choice = strings.ToLower(str(fc["mode"]))
		if names := list(fc["allowedFunctionNames"]); len(names) == 1 {
			c.choice = str(names[0])
		}
	}
	if c.choice == "any" {
		c.choice = "required"
	}
	return c, nil
}

func (p part) block(to API) object {
	switch p.kind {
	case "text":
		if to == Generate {
			return object{"text": p.text}
		}
		return object{"type": "text", "text": p.text}
	case "image", "url":
		switch to {
		case Messages:
			source := object{"type": "url", "url": p.text}
			if p.kind == "image" {
				source = object{"type": "base64", "media_type": p.mime, "data": p.text}
			}
			return object{"type": "image", "source": source}
		case Generate:
			if p.kind == "image" {
				return object{"inlineData": object{"mimeType": p.mime, "data": p.text}}
			}
			file := object{"fileUri": p.text}
			if p.mime != "" {
				file["mimeType"] = p.mime
			}
			return object{"fileData": file}
		default:
			u := p.text
			if p.kind == "image" {
				u = "data:" + p.mime + ";base64," + u
			}
			return object{"type": "image_url", "image_url": object{"url": u}}
		}
	case "call":
		switch to {
		case Generate:
			return object{"functionCall": object{"name": p.name, "args": p.value}}
		case Messages:
			return object{"type": "tool_use", "id": p.id, "name": p.name, "input": p.value}
		case Responses:
			return object{"type": "function_call", "id": "fc_" + p.id, "call_id": p.id, "name": p.name, "arguments": asJSON(p.value), "status": "completed"}
		default:
			return object{"type": "function", "id": p.id, "function": object{"name": p.name, "arguments": asJSON(p.value)}}
		}
	default:
		v := p.value
		if to == Generate {
			if obj(v) == nil {
				v = object{"result": v}
			}
			return object{"functionResponse": object{"name": p.name, "response": v}}
		}
		if _, ok := v.(string); !ok {
			v = asJSON(v)
		}
		if to == Messages {
			return object{"type": "tool_result", "tool_use_id": p.id, "content": v}
		}
		return object{"role": "tool", "tool_call_id": p.id, "content": v}
	}
}

func (t turn) messages(to API) []any {
	var content, calls, out []any
	for _, p := range t.parts {
		block := p.block(to)
		if to == Chat && p.kind == "call" {
			calls = append(calls, block)
		} else if to == Chat && p.kind == "result" {
			out = append(out, block)
		} else {
			content = append(content, block)
		}
	}
	if len(content) == 0 && len(calls) == 0 {
		return out
	}
	role := t.role
	if to == Generate {
		if role == "assistant" {
			role = "model"
		}
		return []any{object{"role": role, "parts": content}}
	}
	m := object{"role": role, "content": content}
	if to == Chat && len(content) == 1 && obj(content[0])["type"] == "text" {
		m["content"] = obj(content[0])["text"]
	}
	if len(calls) > 0 {
		m["tool_calls"] = calls
	}
	return append(out, m)
}

func (c conversation) encode(to API, model string, stream bool) (object, error) {
	b := object{}
	var msgs []any
	system := strings.Join(c.system, "\n\n")
	if to == Chat && system != "" {
		msgs = append(msgs, object{"role": "system", "content": system})
	}
	for _, t := range c.turns {
		msgs = append(msgs, t.messages(to)...)
	}
	if to == Generate {
		b["contents"] = msgs
		if system != "" {
			b["systemInstruction"] = object{"parts": []any{object{"text": system}}}
		}
		g := object{}
		put(g, "temperature", c.temperature)
		put(g, "topP", c.topP)
		put(g, "maxOutputTokens", c.limit)
		put(g, "stopSequences", c.stop)
		if c.format == "json_object" {
			g["responseMimeType"] = "application/json"
		}
		if len(g) > 0 {
			b["generationConfig"] = g
		}
	} else {
		b["model"] = model
		b["messages"] = msgs
		b["stream"] = stream
		put(b, "temperature", c.temperature)
		put(b, "top_p", c.topP)
		put(b, "max_tokens", c.limit)
		if to == Messages {
			if system != "" {
				b["system"] = system
			}
			if c.limit == nil {
				b["max_tokens"] = 4096
			}
			put(b, "stop_sequences", c.stop)
		} else {
			put(b, "stop", c.stop)
			if stream {
				b["stream_options"] = object{"include_usage": true}
			}
			if c.format == "json_object" {
				b["response_format"] = object{"type": "json_object"}
			}
		}
	}
	if len(c.tools) > 0 {
		var tools []any
		switch to {
		case Generate:
			tools = []any{object{"functionDeclarations": c.tools}}
		case Chat:
			for _, fn := range c.tools {
				tools = append(tools, object{"type": "function", "function": fn})
			}
		case Messages:
			for _, t := range c.tools {
				fn := obj(t)
				m := object{"name": fn["name"], "input_schema": fn["parameters"]}
				if m["input_schema"] == nil {
					m["input_schema"] = object{"type": "object", "properties": object{}}
				}
				put(m, "description", fn["description"])
				tools = append(tools, m)
			}
		}
		b["tools"] = tools
		if c.choice != "" {
			named := c.choice != "required" && c.choice != "none" && c.choice != "auto"
			switch to {
			case Chat:
				b["tool_choice"] = c.choice
				if named {
					b["tool_choice"] = object{"type": "function", "function": object{"name": c.choice}}
				}
			case Messages:
				choice := object{"type": c.choice}
				if c.choice == "required" {
					choice["type"] = "any"
				}
				if named {
					choice = object{"type": "tool", "name": c.choice}
				}
				b["tool_choice"] = choice
			case Generate:
				choice := object{"mode": strings.ToUpper(c.choice)}
				if named || c.choice == "required" {
					choice["mode"] = "ANY"
				}
				if named {
					choice["allowedFunctionNames"] = []string{c.choice}
				}
				b["toolConfig"] = object{"functionCallingConfig": choice}
			}
		}
	}
	return b, nil
}
