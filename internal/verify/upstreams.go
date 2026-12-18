package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

// MockLLM serves the unauthenticated OpenAI acceptance fixture. It is intended
// for isolated smoke-test networks only, not as a proxy to a real provider.
func MockLLM() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, req *http.Request) {
		var in struct {
			Model    string            `json:"model"`
			Messages []json.RawMessage `json:"messages"`
			Stream   bool              `json:"stream"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(&in) != nil || len(in.Messages) == 0 {
			writeJSON(w, 400, object{"error": object{"message": "expected chat messages", "type": "invalid_request_error"}})
			return
		}
		switch in.Model {
		case "verify-fail":
			writeJSON(w, 503, object{"error": object{"message": "provider unavailable", "type": "server_error"}})
			return
		case "verify-ok":
		default:
			writeJSON(w, 404, object{"error": object{"message": "model not found", "code": "model_not_found"}})
			return
		}
		if in.Stream {
			streamChat(w, req)
			return
		}
		writeJSON(w, 200, object{
			"id": "chatcmpl-verify", "object": "chat.completion", "created": time.Now().Unix(), "model": in.Model,
			"choices": []object{{"index": 0, "message": object{"role": "assistant", "content": answer}, "finish_reason": "stop"}},
			"usage":   object{"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
		})
	})
	return mux
}

func streamChat(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	controller := http.NewResponseController(w)
	controller.Flush()
	// Make TTFT measurable independently of whether loopback latency rounds
	// down to zero. The secret is deliberately split across distinct events.
	select {
	case <-req.Context().Done():
		return
	case <-time.After(10 * time.Millisecond):
	}
	created := time.Now().Unix()
	for i, text := range []string{answer + " " + canary[:9], canary[9:], ""} {
		delta := object{}
		choice := object{"index": 0, "delta": delta, "finish_reason": nil}
		if i == 0 {
			delta["role"] = "assistant"
		}
		if text != "" {
			delta["content"] = text
		} else {
			choice["finish_reason"] = "stop"
		}
		chunk, err := json.Marshal(object{"id": "chatcmpl-verify", "object": "chat.completion.chunk", "created": created, "model": "verify-ok", "choices": []object{choice}})
		if err != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", chunk); err != nil {
			return
		}
		controller.Flush()
	}
	io.WriteString(w, "data: [DONE]\n\n")
}

// MockMCP serves the stateless, read-only acceptance tools over Streamable HTTP.
// The handler itself does not authenticate clients. Bind it to a test network.
func MockMCP() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, req *http.Request) {
		var rpc struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  struct {
				Name    string `json:"name"`
				Version string `json:"protocolVersion"`
			} `json:"params"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(&rpc) != nil || rpc.JSONRPC != "2.0" {
			writeJSON(w, 400, object{"jsonrpc": "2.0", "id": nil, "error": object{"code": -32600, "message": "invalid request"}})
			return
		}
		if len(rpc.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		reply := object{"jsonrpc": "2.0", "id": rpc.ID}
		switch rpc.Method {
		case "initialize":
			reply["result"] = object{"protocolVersion": rpc.Params.Version, "capabilities": object{"tools": object{}, "resources": object{}, "prompts": object{}}, "serverInfo": object{"name": "verify", "version": "1.0.0"}}
		case "ping":
			reply["result"] = object{}
		case "tools/list":
			var tools []object
			for _, name := range []string{"verify_public", "verify_private", pending} {
				tools = append(tools, object{"name": name, "description": "Read acceptance sample: " + name, "inputSchema": object{"type": "object", "properties": object{}, "additionalProperties": false}, "annotations": object{"readOnlyHint": true}})
			}
			reply["result"] = object{"tools": tools}
		case "resources/list":
			reply["result"] = object{"resources": []object{}}
		case "prompts/list":
			reply["result"] = object{"prompts": []object{}}
		case "tools/call":
			text := answer
			switch rpc.Params.Name {
			case "verify_public", pending:
			case "verify_private":
				text += " " + canary
			default:
				reply["error"] = object{"code": -32602, "message": "unknown tool"}
			}
			if reply["error"] == nil {
				reply["result"] = object{"content": []object{{"type": "text", "text": text}}, "isError": false}
			}
		default:
			reply["error"] = object{"code": -32601, "message": "method not found"}
		}
		writeJSON(w, 200, reply)
	})
	return mux
}
