package mcpportal

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

var codeTools = json.RawMessage(`{"tools":[
 {"name":"search","description":"Find available tools by keyword. Returns aliases and input schemas.","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}},
 {"name":"execute","description":"Execute one tool, or orchestrate JavaScript with mcp.call(tool, args) and mcp.listTools().","inputSchema":{"type":"object","properties":{"tool":{"type":"string"},"arguments":{"type":"object"},"code":{"type":"string"}},"oneOf":[{"required":["tool"]},{"required":["code"]}]}}
]}`)

func codeEnabled(mode, override string) bool {
	switch mode {
	case "required":
		return true
	case "offer":
		return override == "true"
	case "default":
		return override != "false"
	default:
		return false
	}
}

type description struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	score       int
}

func (s *Server) search(ctx context.Context, portal, query string) ([]description, *rpcError) {
	entries, err := s.allowed(ctx, portal, "tools", "")
	if err != nil {
		return nil, internalFailure
	}
	words := strings.Fields(strings.ToLower(query))
	out := make([]description, 0, len(entries))
	for _, e := range entries {
		var d description
		if json.Unmarshal(e.Schema, &d) != nil {
			return nil, internalFailure
		}
		d.Name = e.Alias
		name, text := strings.ToLower(e.Alias), strings.ToLower(d.Description)
		for _, word := range words {
			if name == word {
				d.score += 10
			} else if strings.Contains(name, word) {
				d.score += 4
			}
			if strings.Contains(text, word) {
				d.score++
			}
		}
		if d.score > 0 || len(words) == 0 {
			out = append(out, d)
		}
	}
	slices.SortStableFunc(out, func(a, b description) int { return b.score - a.score })
	return out, nil
}

func content(raw json.RawMessage) (json.RawMessage, *rpcError) {
	return encoded(map[string]any{"content": []any{map[string]string{"type": "text", "text": string(raw)}}})
}

func (s *Server) code(ctx context.Context, event *telemetry.Event, name string, args map[string]any) (json.RawMessage, *rpcError) {
	portal := event.Portal
	switch name {
	case "search":
		event.RequestedTarget, event.Tool = name, name
		query, ok := args["query"].(string)
		if !ok || len(query) > 4096 {
			return nil, invalidParams
		}
		tools, err := s.search(ctx, portal, query)
		if err != nil {
			return nil, err
		}
		if len(tools) > 25 {
			tools = tools[:25]
		}
		raw, _ := json.Marshal(tools)
		return content(raw)
	case "execute":
		event.RequestedTarget, event.Tool = name, name
		if tool, ok := args["tool"].(string); ok {
			if _, conflict := args["code"]; conflict || tool == "" {
				return nil, invalidParams
			}
			params, ok := args["arguments"].(map[string]any)
			if !ok && args["arguments"] != nil {
				return nil, invalidParams
			}
			if params == nil {
				params = map[string]any{}
			}
			return s.nestedCall(ctx, portal, tool, params, event)
		}
		script, ok := args["code"].(string)
		if !ok || len(script) == 0 || len(script) > 65536 {
			return nil, invalidParams
		}
		clean, err := s.inspect(ctx, script, event)
		if err != nil {
			return nil, blocked
		}
		raw, failure := s.runJS(ctx, portal, clean.(string))
		if failure != nil {
			return nil, failure
		}
		var value any
		if json.Unmarshal(raw, &value) != nil {
			return nil, invalidParams
		}
		value, err = s.inspect(ctx, value, event)
		if err != nil {
			return nil, blocked
		}
		raw, _ = json.Marshal(value)
		return content(raw)
	default:
		return nil, denied
	}
}

func (s *Server) nestedCall(ctx context.Context, portal, name string, args map[string]any, direct *telemetry.Event) (json.RawMessage, *rpcError) {
	start := time.Now()
	event := telemetry.Event{Plane: "mcp_portal", Portal: portal, Operation: "tools/call", CodeMode: true, Nested: true, CacheStatus: "BYPASS", Status: 200}
	raw, failure := s.invoke(ctx, &event, "tools", name, args)
	s.record(ctx, &event, start, failure)
	// Direct execute passes the result through; a script may handle isError itself.
	if direct != nil {
		direct.ErrorCode = event.ErrorCode
		direct.ApprovalID, direct.ApprovalMode, direct.ApprovalState = event.ApprovalID, event.ApprovalMode, event.ApprovalState
	}
	return raw, failure
}

var (
	scriptTimeout = &rpcError{Code: -32005, Message: "script timeout"}
	callLimit     = &rpcError{Code: -32006, Message: "tool call limit exceeded"}
	scriptError   = &rpcError{Code: -32007, Message: "script execution failed"}
)

// Pass only JSON strings over the VM boundary. Go maps, reflected structs,
// errors, and the runtime itself must not become script-accessible objects.
const bridge = `(function(call, list) {
 const parse = JSON.parse, stringify = JSON.stringify;
 Object.defineProperty(globalThis, 'mcp', {value:Object.freeze({
   call(tool,args={}) { if(typeof tool !== 'string') throw TypeError(); return parse(call(tool,stringify(args))); },
   listTools() { return parse(list()); }
 })});
})`

func (s *Server) runJS(ctx context.Context, portal, script string) (json.RawMessage, *rpcError) {
	pc := s.cfg.Portals[portal]
	timeout, maxCalls := pc.Timeout, pc.MaxCalls
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if maxCalls <= 0 {
		maxCalls = 16
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	vm := goja.New()
	vm.SetMaxCallStackSize(256)
	stop := context.AfterFunc(ctx, func() { vm.Interrupt(scriptTimeout) })
	defer stop()
	var failure *rpcError
	fail := func(err *rpcError) goja.Value {
		failure = err
		vm.Interrupt(err)
		return goja.Undefined()
	}
	call := func(c goja.FunctionCall) goja.Value {
		if maxCalls <= 0 {
			return fail(callLimit)
		}
		maxCalls--
		var args map[string]any
		data := c.Argument(1).String()
		if len(data) > maxMessage || json.Unmarshal([]byte(data), &args) != nil || args == nil {
			return fail(invalidParams)
		}
		raw, err := s.nestedCall(ctx, portal, c.Argument(0).String(), args, nil)
		if err != nil {
			return fail(err)
		}
		return vm.ToValue(string(raw))
	}
	list := func(goja.FunctionCall) goja.Value {
		tools, err := s.search(ctx, portal, "")
		if err != nil {
			return fail(err)
		}
		raw, _ := json.Marshal(tools)
		return vm.ToValue(string(raw))
	}
	v, err := vm.RunString(bridge)
	install, ok := goja.AssertFunction(v)
	if err != nil || !ok {
		return nil, scriptError
	}
	if _, err = install(goja.Undefined(), vm.ToValue(call), vm.ToValue(list)); err != nil {
		return nil, scriptError
	}
	// Compile user code separately: no escaping a wrapper to capture bridge
	// arguments. Accept expressions, arrow functions, and statement bodies.
	source := strings.TrimSuffix(strings.TrimSpace(script), ";")
	program, err := goja.Compile("execute", `(function(){"use strict";return (`+source+"\n)})", true)
	if err != nil {
		program, err = goja.Compile("execute", `(function(){"use strict";`+script+"\n})", true)
	}
	if err != nil {
		return nil, scriptError
	}
	fn, err := vm.RunProgram(program)
	if err != nil {
		return nil, scriptError
	}
	wrapper, err := vm.RunString(`(function(run, done) {
 const stringify=JSON.stringify, resolve=Promise.resolve.bind(Promise), then=Function.call.bind(Promise.prototype.then);
 let value=run(); if (typeof value === 'function') value=value();
 then(resolve(value), result => done(stringify(result === undefined ? null : result)));
})`)
	execute, ok := goja.AssertFunction(wrapper)
	if err != nil || !ok {
		return nil, scriptError
	}
	// Never Export a user-controlled object: getters could execute outside
	// the VM's interruptible call, including during result conversion.
	var raw string
	done := func(c goja.FunctionCall) goja.Value {
		if text, ok := c.Argument(0).(goja.String); ok {
			raw = text.String()
		}
		return goja.Undefined()
	}
	_, err = execute(goja.Undefined(), fn, vm.ToValue(done))
	if ctx.Err() != nil {
		return nil, scriptTimeout
	}
	if failure != nil {
		return nil, failure
	}
	if err != nil {
		return nil, scriptError
	}
	if raw == "" || len(raw) > maxMessage {
		return nil, scriptError
	}
	return json.RawMessage(raw), nil
}
