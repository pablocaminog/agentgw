package providers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/dlp"
)

// Inspect decoded JSON values, including escaped strings. Applying a regexp to
// the wire encoding can miss escaped text or produce syntactically invalid JSON.
func Inspect(v any, scan func(string) (string, error)) error {
	var err error
	switch x := v.(type) {
	case object:
		for k, v := range x {
			if s, ok := v.(string); ok {
				x[k], err = scan(s)
			} else {
				err = Inspect(v, scan)
			}
			if err != nil {
				return err
			}
		}
	case []any:
		for i, v := range x {
			if s, ok := v.(string); ok {
				x[i], err = scan(s)
			} else {
				err = Inspect(v, scan)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

type StreamResult struct {
	Usage       Usage
	Findings    []string
	TTFTMs      int64
	OutputBytes int
}

var ErrBlocked = errors.New("stream blocked by policy")

type Emit func(event string, data []byte) error

func (emit Emit) send(event string, m object) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return emit(event, data)
}

// SSE data is joined with newlines per the event-stream specification. Bound
// both individual lines and complete events, never the lifetime of the stream.
func readEvents(r io.Reader, fn func(string, []byte) error) error {
	const eventLimit = 8 << 20
	s := bufio.NewScanner(r)
	s.Buffer(nil, eventLimit)
	var event string
	var data []byte
	for s.Scan() {
		line := s.Bytes()
		if len(line) == 0 {
			if len(data) > 0 {
				if err := fn(event, data[:len(data)-1]); err != nil {
					return err
				}
			}
			event = ""
			data = data[:0]
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			event = string(value)
		case "data":
			if len(data)+len(value) >= eventLimit {
				return errors.New("SSE event too large")
			}
			data = append(data, value...)
			data = append(data, '\n')
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	if len(data) > 0 {
		return fn(event, data[:len(data)-1])
	}
	return nil
}

type fragment struct {
	kind           string
	index, sub     int
	name, id, text string
	parent         object
	field          string
}
type tail struct {
	scan     *dlp.StreamScanner
	last     fragment
	envelope object
}

func fragments(a API, m object) ([]fragment, string, bool) {
	var fs []fragment
	var reason string
	var end bool
	add := func(f fragment, p object, k string) {
		f.parent = p
		f.field = k
		f.text = str(p[k])
		fs = append(fs, f)
	}
	switch a {
	case Chat:
		for _, v := range list(m["choices"]) {
			c := obj(v)
			i := integer(c["index"])
			d := obj(c["delta"])
			for _, k := range []string{"content", "refusal", "reasoning_content"} {
				if _, ok := d[k].(string); ok {
					add(fragment{kind: k, index: i}, d, k)
				}
			}
			for _, tool := range list(d["tool_calls"]) {
				t := obj(tool)
				fn := obj(t["function"])
				add(fragment{kind: "tool", index: i, sub: integer(t["index"]), name: str(fn["name"]), id: str(t["id"])}, fn, "arguments")
			}
			if r := str(c["finish_reason"]); r != "" {
				reason = r
				end = true
			}
		}
	case Messages:
		i := integer(m["index"])
		d := obj(m["delta"])
		b := obj(m["content_block"])
		switch m["type"] {
		case "content_block_start":
			if b["type"] == "tool_use" {
				fs = append(fs, fragment{kind: "tool", index: i, name: str(b["name"]), id: str(b["id"])})
			} else if str(b["text"]) != "" {
				add(fragment{kind: "content", index: i}, b, "text")
			}
		case "content_block_delta":
			if d["text"] != nil {
				add(fragment{kind: "content", index: i}, d, "text")
			}
			if d["thinking"] != nil {
				add(fragment{kind: "thinking", index: i}, d, "thinking")
			}
			if d["partial_json"] != nil {
				add(fragment{kind: "tool", index: i}, d, "partial_json")
			}
		case "content_block_stop", "message_delta", "message_stop":
			end = true
			reason = str(d["stop_reason"])
		}
	case Generate:
		for _, v := range list(m["candidates"]) {
			c := obj(v)
			i := integer(c["index"])
			for j, v := range list(obj(c["content"])["parts"]) {
				p := obj(v)
				if p["text"] != nil {
					k := "content"
					if p["thought"] == true {
						k = "thinking"
					}
					add(fragment{kind: k, index: i}, p, "text")
				}
				if fn := obj(p["functionCall"]); fn != nil {
					fs = append(fs, fragment{kind: "tool", index: i, sub: j, id: str(fn["id"]), name: str(fn["name"]), text: asJSON(fn["args"])})
				}
			}
			if r := str(c["finishReason"]); r != "" {
				reason = r
				end = true
			}
		}
	case Responses:
		k := str(m["type"])
		if strings.HasSuffix(k, ".delta") && m["delta"] != nil {
			add(fragment{kind: k, index: integer(m["output_index"]), sub: integer(m["content_index"])}, m, "delta")
		}
		end = strings.HasSuffix(k, ".done") || k == "response.completed" || k == "response.incomplete"
	}
	return fs, reason, end
}

// A delayed tail must be emitted in the originating protocol, on the same
// choice/content-block/tool index, and before that block's terminal event.
func tailEvent(a API, f fragment, m object) (string, object) {
	switch a {
	case Chat:
		d := object{f.kind: f.text}
		if f.kind == "tool" {
			d = object{"tool_calls": []any{object{"index": f.sub, "function": object{"arguments": f.text}}}}
		}
		return "", object{"object": "chat.completion.chunk", "id": m["id"], "created": m["created"], "model": m["model"], "choices": []any{object{"index": f.index, "delta": d, "finish_reason": nil}}}
	case Messages:
		d := object{"type": "text_delta", "text": f.text}
		if f.kind == "tool" {
			d = object{"type": "input_json_delta", "partial_json": f.text}
		} else if f.kind == "thinking" {
			d = object{"type": "thinking_delta", "thinking": f.text}
		}
		return "content_block_delta", object{"type": "content_block_delta", "index": f.index, "delta": d}
	case Generate:
		p := object{"text": f.text}
		if f.kind == "thinking" {
			p["thought"] = true
		}
		return "", object{"candidates": []any{object{"index": f.index, "content": object{"role": "model", "parts": []any{p}}}}}
	default:
		m["delta"] = f.text
		return f.kind, m
	}
}

// Relay handles native and translated streams identically until after DLP.
// No bytes from a provider delta are forwarded before passing the scanner.
func Relay(ctx context.Context, r io.Reader, from, to API, model string, d *dlp.Scanner, start time.Time, emit Emit) (StreamResult, error) {
	var result StreamResult
	translate := newTranslator(to, model, emit)
	var tails []tail
	var started, seen bool
	findings := func(matches []string, err error) error {
		for _, m := range matches {
			if !slices.Contains(result.Findings, m) {
				result.Findings = append(result.Findings, m)
			}
		}
		if err != nil {
			return ErrBlocked
		}
		return nil
	}
	scan := func(s string) (string, error) {
		clean, matches, err := d.Scan(ctx, s)
		return clean, findings(matches, err)
	}
	flush := func() error {
		for _, t := range tails {
			text, matches, err := t.scan.Push(ctx, "", true)
			if err := findings(matches, err); err != nil {
				return err
			}
			if text == "" {
				continue
			}
			f := t.last
			f.text = text
			f.name = ""
			f.id = ""
			if from == to {
				if err := emit.send(tailEvent(from, f, t.envelope)); err != nil {
					return err
				}
			} else if err := translate.add(f); err != nil {
				return err
			}
		}
		clear(tails)
		tails = tails[:0]
		return nil
	}
	done := errors.New("stream complete")
	err := readEvents(r, func(event string, data []byte) error {
		if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
			if err := flush(); err != nil {
				return err
			}
			if from == to {
				if err := emit(event, data); err != nil {
					return err
				}
			}
			return done
		}
		var m object
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		if m == nil || event == "error" || m["error"] != nil || m["type"] == "error" || m["type"] == "response.failed" {
			return errors.New("upstream stream error")
		}
		seen = true
		result.Usage.Observe(m)
		if from == Messages && m["type"] == nil {
			m["type"] = event
		}
		fs, reason, end := fragments(from, m)
		if from != to {
			translate.usage = result.Usage
			if reason != "" {
				translate.reason = reason
			}
		}
		// Temporarily remove deltas. A static scan of the raw chunk could redact
		// only the suffix of a secret and leave the preceding fragment exposed.
		for _, f := range fs {
			if f.parent != nil {
				delete(f.parent, f.field)
			}
		}
		if err := Inspect(m, scan); err != nil {
			return err
		}
		for _, f := range fs {
			if f.kind == "tool" && from == Generate {
				var err error
				f.text, err = scan(f.text)
				if err != nil {
					return err
				}
			}
			result.OutputBytes += len(f.text)
			if f.parent != nil && f.text != "" {
				i := slices.IndexFunc(tails, func(t tail) bool { return t.last.kind == f.kind && t.last.index == f.index && t.last.sub == f.sub })
				if i < 0 {
					if len(tails) >= 128 {
						return errors.New("too many parallel streams")
					}
					i = len(tails)
					tails = append(tails, tail{scan: d.Stream(start)})
				}
				t := &tails[i]
				t.last = f
				t.envelope = m
				text, matches, err := t.scan.Push(ctx, f.text, end)
				if err := findings(matches, err); err != nil {
					return err
				}
				if !started {
					result.TTFTMs = t.scan.TTFT()
					started = true
				}
				f.text = text
			}
			if f.parent != nil {
				f.parent[f.field] = f.text
			}
			if from != to {
				if err := translate.add(f); err != nil {
					return err
				}
			}
		}
		if end {
			if err := flush(); err != nil {
				return err
			}
		}
		if from == to {
			return emit.send(event, m)
		}
		return nil
	})
	if err != nil && err != done {
		return result, err
	}
	if !seen {
		return result, fmt.Errorf("empty event stream")
	}
	if err := flush(); err != nil {
		return result, err
	}
	if from != to {
		err = translate.finish()
	} else {
		err = nil
	}
	return result, err
}
