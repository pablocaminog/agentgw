package providers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/dlp"
)

func fixture(t *testing.T, s string) object {
	t.Helper()
	var m object
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestProviderRequests(t *testing.T) {
	cases := map[API]string{
		Chat:      `{"model":"alias","messages":[{"role":"system","content":"rules"},{"role":"user","content":"question"},{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"weather","arguments":"{\"zip\":42}"}}]},{"role":"tool","tool_call_id":"a","content":"sun"}],"max_tokens":22,"temperature":0,"tools":[{"type":"function","function":{"name":"weather","parameters":{"type":"object"}}}]}`,
		Messages:  `{"model":"alias","system":"rules","messages":[{"role":"user","content":"question"},{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"weather","input":{"zip":42}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"sun"}]}],"max_tokens":22,"temperature":0,"tools":[{"name":"weather","input_schema":{"type":"object"}}]}`,
		Generate:  `{"systemInstruction":{"parts":[{"text":"rules"}]},"contents":[{"role":"user","parts":[{"text":"question"}]},{"role":"model","parts":[{"functionCall":{"name":"weather","args":{"zip":42}}}]},{"role":"user","parts":[{"functionResponse":{"name":"weather","response":{"result":"sun"}}}]}],"generationConfig":{"maxOutputTokens":22,"temperature":0},"tools":[{"functionDeclarations":[{"name":"weather","parameters":{"type":"object"}}]}]}`,
		Responses: `{"model":"alias","instructions":"rules","input":[{"role":"user","content":[{"type":"input_text","text":"question"}]},{"type":"function_call","call_id":"a","name":"weather","arguments":"{\"zip\":42}"},{"type":"function_call_output","call_id":"a","output":"sun"}],"temperature":0,"max_output_tokens":22,"tools":[{"type":"function","name":"weather","parameters":{"type":"object"}}]}`,
	}
	for from, wire := range cases {
		for _, to := range []API{Chat, Messages, Generate} {
			t.Run(string(from)+"-"+to.Provider(), func(t *testing.T) {
				b := fixture(t, wire)
				b["native_extension"] = true
				a, out, err := Adapt(from, to.Provider(), "actual", b, true)
				if err != nil {
					t.Fatal(err)
				}
				if from.Provider() == to.Provider() {
					if a != from || out["native_extension"] != true || from != Generate && out["model"] != "actual" {
						t.Fatalf("passthrough %v", out)
					}
					return
				}
				if a != to || to != Generate && (out["model"] != "actual" || out["stream"] != true) {
					t.Fatalf("route %s %v", a, out)
				}
				if to == Generate && a.Path("actual", true) != "/v1beta/models/actual:streamGenerateContent?alt=sse" {
					t.Fatal(a.Path("actual", true))
				}
				c, err := decodeConversation(to, out)
				if err != nil {
					t.Fatal(err)
				}
				if len(c.system) != 1 || c.system[0] != "rules" || len(c.turns) != 3 || c.turns[0].parts[0].text != "question" || c.turns[1].parts[0].name != "weather" || asJSON(c.turns[1].parts[0].value) != `{"zip":42}` || !strings.Contains(asJSON(c.turns[2].parts[0].value), "sun") || len(c.tools) != 1 || integer(c.limit) != 22 || c.temperature == nil {
					t.Fatalf("lost conversation fields: %+v", out)
				}
			})
		}
	}
}

func TestProviderResponses(t *testing.T) {
	for from, wire := range map[API]string{
		Chat:     `{"choices":[{"message":{"content":"ok"},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`,
		Messages: `{"content":[{"type":"text","text":"ok"}],"stop_reason":"max_tokens","usage":{"input_tokens":10,"output_tokens":2}}`,
		Generate: `{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":2}}`,
	} {
		for _, to := range []API{Chat, Messages, Generate, Responses} {
			b := fixture(t, wire)
			var usage Usage
			usage.Observe(b)
			result, err := Translate(from, to, "actual", b, usage)
			if err != nil {
				t.Fatal(err)
			}
			var got Usage
			got.Observe(result)
			if got != (Usage{Input: 10, Output: 2}) {
				t.Fatalf("usage %v in %+v", got, result)
			}
			if to == Responses {
				if result["status"] != "incomplete" || !strings.Contains(asJSON(result["output"]), `"text":"ok"`) {
					t.Fatal(result)
				}
				continue
			}
			p, finish, err := resultParts(to, result)
			if err != nil || len(p) != 1 || p[0].text != "ok" || finish != "length" {
				t.Fatalf("%s -> %s: %v %s %v", from, to, p, finish, err)
			}
		}
	}
}

func TestUsageDetails(t *testing.T) {
	for name, frames := range map[string][]string{
		"Anthropic": {
			`{"message":{"usage":{"input_tokens":2,"cache_creation_input_tokens":3,"cache_read_input_tokens":5}}}`,
			`{"usage":{"output_tokens":4}}`,
		},
		"Gemini":    {`{"usageMetadata":{"promptTokenCount":10,"cachedContentTokenCount":5,"candidatesTokenCount":1,"thoughtsTokenCount":3,"totalTokenCount":14}}`},
		"Responses": {`{"response":{"usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":5},"output_tokens":4,"output_tokens_details":{"reasoning_tokens":3}}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			var usage Usage
			for _, frame := range frames {
				b := fixture(t, frame)
				usage.Observe(b)
				usage.Observe(b) // Repeated stream totals are not deltas.
			}
			want := Usage{Input: 10, Output: 4, Cached: 5, Reasoning: 3}
			if name == "Anthropic" {
				want.Reasoning = 0
			}
			if usage != want {
				t.Fatalf("usage %+v, want %+v", usage, want)
			}
		})
	}
}

func TestProviderEmbeddings(t *testing.T) {
	a, out, err := Adapt(Embeddings, "gemini", "vec", fixture(t, `{"input":["a","b"],"dimensions":2}`), false)
	if err != nil || a != BatchEmbed || !strings.Contains(asJSON(out), `"model":"models/vec"`) {
		t.Fatalf("%s %v %v", a, out, err)
	}
	result, err := Translate(a, Embeddings, "vec", fixture(t, `{"embeddings":[{"values":[1,2]},{"values":[3,4]}]}`), Usage{})
	if err != nil || len(list(result["data"])) != 2 || asJSON(obj(list(result["data"])[1])["embedding"]) != "[3,4]" {
		t.Fatalf("%v %v", result, err)
	}
}

func TestStreamingMatrix(t *testing.T) {
	inputs := map[API][]string{
		Chat:     {`{"choices":[{"delta":{"content":"start SEC"}}]}`, `{"choices":[{"delta":{"content":"RET end"}}]}`, `{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":3}}`, `[DONE]`},
		Messages: {`{"type":"message_start","message":{"usage":{"input_tokens":4}}}`, `{"type":"content_block_delta","delta":{"type":"text_delta","text":"start SEC"}}`, `{"type":"content_block_delta","delta":{"type":"text_delta","text":"RET end"}}`, `{"type":"content_block_stop"}`, `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`, `{"type":"message_stop"}`},
		Generate: {`{"candidates":[{"content":{"parts":[{"text":"start SEC"}]}}]}`, `{"candidates":[{"content":{"parts":[{"text":"RET end"}]}}]}`, `{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":3}}`},
	}
	s, err := dlp.New(config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"canary": "SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	for from, frames := range inputs {
		for _, to := range []API{Chat, Messages, Generate, Responses} {
			t.Run(string(from)+"-"+string(to), func(t *testing.T) {
				wire := "data: " + strings.Join(frames, "\r\n\r\ndata: ") + "\r\n\r\n"
				var got strings.Builder
				var ended bool
				stats, err := Relay(t.Context(), strings.NewReader(wire), from, to, "actual", s, time.Now().Add(-time.Millisecond), func(event string, data []byte) error {
					if string(data) == "[DONE]" {
						ended = true
						return nil
					}
					m := fixture(t, string(data))
					fs, _, end := fragments(to, m)
					for _, f := range fs {
						got.WriteString(f.text)
					}
					if to == Messages && m["type"] == "message_stop" || to == Responses && event == "response.completed" || to == Generate && end {
						ended = true
					}
					return nil
				})
				if err != nil || got.String() != "start [REDACTED] end" || !ended || stats.TTFTMs <= 0 || len(stats.Findings) == 0 || stats.Usage != (Usage{Input: 4, Output: 3}) {
					t.Fatalf("data %q ended %t stats %+v err %v", got.String(), ended, stats, err)
				}
			})
		}
	}
}
func TestGeminiTerminalDelta(t *testing.T) {
	s, err := dlp.New(config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"canary": "SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("abc ", 80) + "SECRET end"
	wire := "data: " + asJSON(candidate("model", []any{object{"text": text}}, "STOP")) + "\n\n"
	var got strings.Builder
	_, err = Relay(t.Context(), strings.NewReader(wire), Generate, Generate, "model", s, time.Now(), func(_ string, data []byte) error {
		fs, _, _ := fragments(Generate, fixture(t, string(data)))
		for _, f := range fs {
			got.WriteString(f.text)
		}
		return nil
	})
	if err != nil || got.String() != strings.Replace(text, "SECRET", "[REDACTED]", 1) {
		t.Fatalf("out of order terminal text %q: %v", got.String(), err)
	}
}

func TestStreamedFunctionArguments(t *testing.T) {
	s, err := dlp.New(config.DLPConfig{Enabled: true, Action: "redact", Patterns: map[string]string{"canary": "SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	frames := []string{
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"abc","function":{"name":"lookup","arguments":"{\"q\":\"SEC"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"RET\"}"}}]}}]}`,
		`{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}`, `[DONE]`,
	}
	var output strings.Builder
	_, err = Relay(t.Context(), strings.NewReader("data: "+strings.Join(frames, "\n\ndata: ")+"\n\n"), Chat, Generate, "model", s, time.Now(), func(_ string, data []byte) error { output.Write(data); return nil })
	if err != nil || !strings.Contains(output.String(), `"functionCall":{"args":{"q":"[REDACTED]"},"name":"lookup"}`) {
		t.Fatalf("tool call %s: %v", output.String(), err)
	}
}

func TestStreamBlock(t *testing.T) {
	s, err := dlp.New(config.DLPConfig{Enabled: true, Action: "block", Patterns: map[string]string{"canary": "SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	wire := "data: {\"choices\":[{\"delta\":{\"content\":\"SEC\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"RET\"}}]}\n\n"
	_, err = Relay(context.Background(), strings.NewReader(wire), Chat, Messages, "m", s, time.Now(), func(_ string, data []byte) error { t.Fatalf("released blocked text %s", data); return nil })
	if !errors.Is(err, ErrBlocked) {
		t.Fatal(err)
	}
}
