package aigw

import (
	"testing"

	"github.com/pablocaminog/agentgw/internal/aigw/providers"
)

func TestSignals(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		want             signals
	}{
		{"openai", string(providers.Chat), `{"model":"auto","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"..."}},{"type":"image_url","image_url":{"url":"..."}}]}],"functions":[{"name":"lookup"}],"response_format":{"type":"json_schema"},"reasoning_effort":"high","max_completion_tokens":40,"stream":true}`, signals{vision: true, audio: true, tools: true, schema: true, reasoning: true, output: 40, stream: true}},
		{"responses", string(providers.Responses), `{"model":"auto","input":[{"role":"user","content":[{"type":"input_image","image_url":"data:..."},{"type":"input_text","text":"describe"}]}],"text":{"format":{"type":"json_schema"}},"reasoning":{"effort":"low"},"max_output_tokens":15}`, signals{vision: true, schema: true, reasoning: true, output: 15, text: "describe"}},
		{"anthropic", string(providers.Messages), `{"model":"auto","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"..."}}]}],"system":[{"type":"text","text":"Extract fields"}],"tools":[{"name":"test"}],"thinking":{"type":"enabled"},"output_config":{"format":{"type":"json_schema"}},"max_tokens":2000}`, signals{vision: true, tools: true, schema: true, reasoning: true, extraction: true, text: "Extract fields", output: 2000}},
		{"gemini", "/v1beta/models/auto:streamGenerateContent", `{"contents":[{"parts":[{"inlineData":{"mimeType":"image/jpeg","data":"..."}},{"fileData":{"mimeType":"audio/mpeg","fileUri":"..."}},{"text":"hello"}]}],"tools":[{"functionDeclarations":[{}]}],"generationConfig":{"responseSchema":{},"thinkingConfig":{"thinkingBudget":5},"maxOutputTokens":8,"candidateCount":2}}`, signals{vision: true, audio: true, tools: true, schema: true, reasoning: true, stream: true, text: "hello", output: 16}},
		{"gemini alternate fields", "/v1beta/models/auto:generateContent", `{"contents":[{"parts":[{"inline_data":{"mime_type":"audio/wav","data":"..."}}]}],"generation_config":{"max_output_tokens":12,"thinking_config":{"thinking_budget":0},"response_schema":{}}}`, signals{audio: true, schema: true, output: 12}},
		{"content not metadata", string(providers.Chat), `{"model":"auto","messages":[{"role":"user","content":"hello"}],"metadata":{"type":"image","text":"solve"},"tools":[],"response_format":{"type":"json_object"},"reasoning_effort":"none"}`, signals{text: "hello", output: 4096}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, ok := endpoint(tc.path)
			if !ok {
				t.Fatal("unknown API")
			}
			if err := q.parse([]byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			limit, err := q.maxOutput()
			if err != nil {
				t.Fatal(err)
			}
			tc.want.input = (len(tc.body) + 3) / 4
			if got := q.signals(tc.want.input, limit); got != tc.want {
				t.Fatalf("signals: %+v, want %+v", got, tc.want)
			}
		})
	}
}
