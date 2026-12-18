package aigw

import (
	"encoding/json"
	"regexp"
	"strings"
)

type signals struct {
	vision, audio, tools, schema, stream bool
	reasoning, extraction                bool
	input, output                        int
	text                                 string
}

func field(v any, key string) any {
	m, _ := v.(map[string]any)
	return m[key]
}

func nonemptyList(v any) bool {
	items, _ := v.([]any)
	return len(items) > 0
}

// Reuse the admission estimate and parsed limit. Walk only the content fields:
// schema properties, tool arguments and base64 payloads are not prompt text.
func (q request) signals(input, output int) signals {
	b := q.body
	s := signals{input: input, output: output, stream: q.stream}
	s.tools = nonemptyList(b["tools"]) || nonemptyList(b["functions"])
	if modalities, ok := b["modalities"].([]any); ok {
		for _, modality := range modalities {
			s.audio = s.audio || modality == "audio"
		}
	}
	s.schema = field(b["response_format"], "type") == "json_schema" || field(field(b["text"], "format"), "type") == "json_schema" ||
		field(b["output_format"], "type") == "json_schema" || field(field(b["output_config"], "format"), "type") == "json_schema"
	effort, _ := b["reasoning_effort"].(string)
	if effort == "" {
		effort, _ = field(b["reasoning"], "effort").(string)
	}
	s.reasoning = effort != "" && effort != "none" || b["thinking"] != nil && field(b["thinking"], "type") != "disabled"
	for _, key := range []string{"generationConfig", "generation_config"} {
		g, _ := b[key].(map[string]any)
		if g == nil {
			continue
		}
		s.schema = s.schema || g["responseSchema"] != nil || g["response_schema"] != nil || g["responseJsonSchema"] != nil || g["response_json_schema"] != nil
		for _, key := range []string{"thinkingConfig", "thinking_config"} {
			if t := g[key]; t != nil && field(t, "thinkingBudget") != json.Number("0") && field(t, "thinking_budget") != json.Number("0") {
				s.reasoning = true
			}
		}
	}
	var text strings.Builder
	for _, key := range []string{"system", "instructions", "systemInstruction", "system_instruction"} {
		s.content(b[key], true, &text)
	}
	for _, key := range []string{"messages", "contents", "input", "content", "requests"} {
		s.content(b[key], false, &text)
	}
	s.text = text.String()
	return s
}

// Bound the amount of free text inspected by the heuristics and optional
// classifier, but always inspect every part for hard capability requirements.
const maxSignalText = 8192

func (s *signals) content(v any, system bool, text *strings.Builder) {
	switch p := v.(type) {
	case string:
		if p == "" || text.Len() >= maxSignalText {
			return
		}
		if text.Len() > 0 {
			text.WriteByte('\n')
		}
		part := p[:min(len(p), maxSignalText-text.Len())]
		if system && strings.Contains(strings.ToLower(part), "extract") {
			s.extraction = true
		}
		text.WriteString(part)
	case []any:
		for _, item := range p {
			s.content(item, system, text)
		}
	case map[string]any:
		system = system || p["role"] == "system" || p["role"] == "developer"
		switch p["type"] {
		case "image", "image_url", "input_image":
			s.vision = true
		case "audio", "input_audio", "audio_url":
			s.audio = true
		case "tool_use", "tool_result", "function_call", "function_call_output":
			s.tools = true
		}
		s.tools = s.tools || nonemptyList(p["tool_calls"]) || p["role"] == "tool" || p["function_call"] != nil || p["functionCall"] != nil || p["functionResponse"] != nil || p["function_response"] != nil
		for _, key := range []string{"inlineData", "inline_data", "fileData", "file_data", "source"} {
			if data := p[key]; data != nil {
				for _, name := range []string{"mimeType", "mime_type", "media_type"} {
					mime, _ := field(data, name).(string)
					s.vision = s.vision || strings.HasPrefix(mime, "image/")
					s.audio = s.audio || strings.HasPrefix(mime, "audio/")
				}
			}
		}
		for _, key := range []string{"content", "parts", "text"} {
			if child := p[key]; child != nil {
				s.content(child, system, text)
			}
		}
	}
}

var (
	codePrompt      = regexp.MustCompile(`(?im)(^diff --git |^@@ .+ @@|^\+\+\+ [ab]/|traceback \(most recent call last\)|stack trace|^\s*at \S+\(.*:\d+|panic: |\b[\w.-]+[/\\][\w./\\-]+\.\w+\b|\b\w+\.(go|py|js|ts|tsx|rs|java|cpp|rb|sql)\b)`)
	reasoningPrompt = regexp.MustCompile(`(?i)\b(proof|prove|theorem|derive|solve|math|mathematics|equation|integral|calculate|step by step)\b|\d\s*[-+*/^=]\s*\d`)
)

func (s signals) tier() string {
	switch {
	case s.schema || s.extraction:
		return "extract"
	case s.vision:
		return "vision"
	case strings.Contains(s.text, "```") || codePrompt.MatchString(s.text):
		return "code"
	case s.reasoning || reasoningPrompt.MatchString(s.text):
		return "reasoning"
	case s.input >= 8192:
		return "long_context"
	case s.input <= 128 && !s.tools && !s.audio:
		return "simple"
	default:
		return "general"
	}
}
