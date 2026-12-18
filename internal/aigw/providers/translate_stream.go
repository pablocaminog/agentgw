package providers

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Chat streams can interleave several function calls. Buffer only the tool
// arguments until complete so sequential-block and JSON-object clients receive
// exactly one valid call per index; text still streams immediately.
type pendingCall struct {
	index, sub int
	id, name   string
	args       strings.Builder
}
type translator struct {
	api               API
	model, id, reason string
	created           int64
	emit              Emit
	usage             Usage
	started, hasText  bool
	seq               int
	text              strings.Builder
	calls             []*pendingCall
}

func newTranslator(a API, model string, emit Emit) *translator {
	return &translator{api: a, model: model, emit: emit}
}
func (t *translator) typed(kind string, m object) error {
	m["type"] = kind
	if t.api == Responses {
		m["sequence_number"] = t.seq
		t.seq++
	}
	return t.emit.send(kind, m)
}
func (t *translator) start() error {
	if t.started {
		return nil
	}
	t.started = true
	t.id = "gw_" + rand.Text()
	t.created = time.Now().Unix()
	switch t.api {
	case Chat:
		return t.emit.send("", chatChunk(t.id, t.model, t.created, object{"role": "assistant"}, nil))
	case Messages:
		return t.typed("message_start", object{"message": assistant(t.id, t.model, []any{}, nil, Usage{Input: t.usage.Input})})
	case Responses:
		for _, event := range []string{"response.created", "response.in_progress"} {
			if err := t.typed(event, object{"response": response(t.id, t.model, t.created, []any{}, "in_progress", nil)}); err != nil {
				return err
			}
		}
	}
	return nil
}
func (t *translator) add(f fragment) error {
	if f.kind == "tool" {
		var call *pendingCall
		for _, c := range t.calls {
			if c.index == f.index && c.sub == f.sub && (f.name == "" || c.name == "") {
				call = c
				break
			}
		}
		if call == nil {
			if len(t.calls) >= 128 {
				return errors.New("too many tool calls")
			}
			call = &pendingCall{index: f.index, sub: f.sub}
			t.calls = append(t.calls, call)
		}
		if f.id != "" {
			call.id = f.id
		}
		if f.name != "" {
			call.name = f.name
		}
		if call.args.Len()+len(f.text) > 8<<20 {
			return errors.New("tool arguments too large")
		}
		call.args.WriteString(f.text)
		return nil
	}
	if f.kind != "content" && f.kind != "refusal" || f.text == "" {
		return nil
	}
	if err := t.start(); err != nil {
		return err
	}
	if !t.hasText {
		t.hasText = true
		switch t.api {
		case Messages:
			if err := t.typed("content_block_start", object{"index": 0, "content_block": object{"type": "text", "text": ""}}); err != nil {
				return err
			}
		case Responses:
			if err := t.typed("response.output_item.added", object{"output_index": 0, "item": outputMessage("msg_"+t.id, "in_progress", "")}); err != nil {
				return err
			}
			if err := t.typed("response.content_part.added", object{"output_index": 0, "item_id": "msg_" + t.id, "content_index": 0, "part": outputText("")}); err != nil {
				return err
			}
		}
	}
	switch t.api {
	case Chat:
		return t.emit.send("", chatChunk(t.id, t.model, t.created, object{"content": f.text}, nil))
	case Messages:
		return t.typed("content_block_delta", object{"index": 0, "delta": object{"type": "text_delta", "text": f.text}})
	case Generate:
		return t.emit.send("", candidate(t.model, []any{object{"text": f.text}}, ""))
	default:
		if t.text.Len()+len(f.text) > 32<<20 {
			return errors.New("response too large")
		}
		t.text.WriteString(f.text)
		return t.typed("response.output_text.delta", object{"item_id": "msg_" + t.id, "output_index": 0, "content_index": 0, "delta": f.text})
	}
}
func (t *translator) tool(i int, p part) error {
	switch t.api {
	case Chat:
		call := p.block(Chat)
		call["index"] = i
		return t.emit.send("", chatChunk(t.id, t.model, t.created, object{"tool_calls": []any{call}}, nil))
	case Generate:
		return t.emit.send("", candidate(t.model, []any{p.block(Generate)}, ""))
	case Messages:
		block := p.block(Messages)
		block["input"] = object{}
		if err := t.typed("content_block_start", object{"index": i, "content_block": block}); err != nil {
			return err
		}
		if err := t.typed("content_block_delta", object{"index": i, "delta": object{"type": "input_json_delta", "partial_json": asJSON(p.value)}}); err != nil {
			return err
		}
		return t.typed("content_block_stop", object{"index": i})
	default:
		item := p.block(Responses)
		item["arguments"] = ""
		item["status"] = "in_progress"
		if err := t.typed("response.output_item.added", object{"output_index": i, "item": item}); err != nil {
			return err
		}
		if err := t.typed("response.function_call_arguments.delta", object{"output_index": i, "item_id": item["id"], "delta": asJSON(p.value)}); err != nil {
			return err
		}
		if err := t.typed("response.function_call_arguments.done", object{"output_index": i, "item_id": item["id"], "arguments": asJSON(p.value)}); err != nil {
			return err
		}
		return t.typed("response.output_item.done", object{"output_index": i, "item": p.block(Responses)})
	}
}
func (t *translator) finish() error {
	if err := t.start(); err != nil {
		return err
	}
	output := []any{}
	base := 0
	if t.hasText {
		switch t.api {
		case Messages:
			base = 1
			if err := t.typed("content_block_stop", object{"index": 0}); err != nil {
				return err
			}
		case Responses:
			base = 1
			id := "msg_" + t.id
			item := outputMessage(id, "completed", t.text.String())
			output = append(output, item)
			if err := t.typed("response.output_text.done", object{"item_id": id, "output_index": 0, "content_index": 0, "text": t.text.String()}); err != nil {
				return err
			}
			if err := t.typed("response.content_part.done", object{"item_id": id, "output_index": 0, "content_index": 0, "part": outputText(t.text.String())}); err != nil {
				return err
			}
			if err := t.typed("response.output_item.done", object{"output_index": 0, "item": item}); err != nil {
				return err
			}
		}
	}
	for i, call := range t.calls {
		args, err := parseArgs(call.args.String())
		if err != nil {
			return err
		}
		if call.id == "" {
			call.id = fmt.Sprintf("call_%d", i)
		}
		p := part{kind: "call", id: call.id, name: call.name, value: args}
		if err := t.tool(base+i, p); err != nil {
			return err
		}
		if t.api == Responses {
			output = append(output, p.block(Responses))
		}
	}
	reason := stopReason(t.api, finish(t.reason, len(t.calls) > 0))
	usage := t.usage.encode(t.api)
	switch t.api {
	case Chat:
		m := chatChunk(t.id, t.model, t.created, object{}, reason)
		m["usage"] = usage
		if err := t.emit.send("", m); err != nil {
			return err
		}
		return t.emit("", []byte("[DONE]"))
	case Generate:
		m := candidate(t.model, []any{}, reason)
		m["usageMetadata"] = usage
		return t.emit.send("", m)
	case Messages:
		if err := t.typed("message_delta", object{"delta": object{"stop_reason": reason, "stop_sequence": nil}, "usage": usage}); err != nil {
			return err
		}
		return t.typed("message_stop", object{})
	default:
		status := "completed"
		if reason == "length" {
			status = "incomplete"
		}
		return t.typed("response."+status, object{"response": response(t.id, t.model, t.created, output, status, usage)})
	}
}
