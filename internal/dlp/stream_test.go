package dlp

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestStreamScanner(t *testing.T) {
	for _, action := range []string{"redact", "block", "flag"} {
		t.Run(action, func(t *testing.T) {
			s := scanner(t, config.DLPConfig{Enabled: true, Action: action, Window: 12, Patterns: map[string]string{"pin": "PIN-[0-9]{4}"}})
			stream := s.Stream(time.Now().Add(-25 * time.Millisecond))
			if _, _, err := stream.Push(t.Context(), "", false); err != nil || stream.TTFT() != 0 {
				t.Fatal("empty delta counted as token")
			}
			parts := []string{"before 多字文本 PIN-", "12", "34 more words", " after"}
			var output strings.Builder
			var findings []string
			var ttft int64
			for i, part := range parts {
				clean, found, err := stream.Push(t.Context(), part, false)
				if i == 0 {
					ttft = stream.TTFT()
					if ttft < 25 || clean == "" {
						t.Errorf("unexpected first token %q TTFT %d", clean, ttft)
					}
				}
				if stream.TTFT() != ttft || !utf8.ValidString(clean) {
					t.Fatal("TTFT changed or multibyte character split")
				}
				output.WriteString(clean)
				findings = append(findings, found...)
				if action == "block" && i == 2 {
					if !errors.Is(err, ErrBlocked) || !slices.Equal(findings, []string{"pin"}) || strings.Contains(output.String(), "PIN") {
						t.Fatal("blocked stream leaked content or missing finding")
					}
					if tail, _, err := stream.Push(t.Context(), "", true); tail != "" || !errors.Is(err, ErrBlocked) {
						t.Fatal("blocked stream released its tail")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			clean, found, err := stream.Push(t.Context(), "", true)
			output.WriteString(clean)
			findings = append(findings, found...)
			want := strings.Join(parts, "")
			if action == "redact" {
				want = strings.ReplaceAll(want, "PIN-1234", "[REDACTED]")
			}
			if err != nil || output.String() != want || !slices.Equal(findings, []string{"pin"}) {
				t.Fatalf("%q %v %v", output.String(), findings, err)
			}
		})
	}
}

func TestLongStreamCredential(t *testing.T) {
	s := scanner(t, config.DLPConfig{Enabled: true, Action: "redact", Window: 16})
	stream := s.Stream(time.Now())
	var output strings.Builder
	for _, p := range []string{"start eyJabc.", strings.Repeat("a", 200), "b.sig", "nature", " end"} {
		clean, _, err := stream.Push(t.Context(), p, false)
		if err != nil {
			t.Fatal(err)
		}
		output.WriteString(clean)
	}
	tail, _, err := stream.Push(t.Context(), "", true)
	output.WriteString(tail)
	if err != nil || output.String() != "start [REDACTED] end" {
		t.Fatalf("JWT escaped: %q %v", output.String(), err)
	}
}
