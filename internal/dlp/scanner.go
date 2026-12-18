// Package dlp inspects model and tool inputs and outputs without returning matched secrets in findings.
package dlp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/pablocaminog/agentgw/internal/config"
)

const redaction = "[REDACTED]"

var ErrBlocked = errors.New("content blocked by DLP")

type detector struct {
	name     string
	re       *regexp.Regexp
	validate func(string) bool
}

var builtin = []detector{
	{"anthropic", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`), nil},
	{"openai", regexp.MustCompile(`sk-[A-Za-z0-9_-]{12,}`), func(s string) bool { return !strings.HasPrefix(s, "sk-ant-") }},
	{"github", regexp.MustCompile(`(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{12,}`), nil},
	{"aws", regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`), nil},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`), nil},
	{"credit_card", regexp.MustCompile(`\b(?:[0-9][ -]?){12,18}[0-9]\b`), luhn},
	{"ssn", regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`), nil},
	{"email", regexp.MustCompile(`(?i)[a-z0-9.!#$%&'*+/=?^_{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+`), nil},
}

func luhn(s string) bool {
	sum, twice := 0, false
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ' ' || s[i] == '-' {
			continue
		}
		n := int(s[i] - '0')
		if twice {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		twice = !twice
	}
	return sum != 0 && sum%10 == 0
}

// Scanner is immutable after construction and safe for concurrent requests.
type Scanner struct {
	action    string
	window    int
	detectors []detector
	guards    []Guardrail
}

func New(c config.DLPConfig) (*Scanner, error) {
	if !c.Enabled {
		return &Scanner{}, nil
	}
	if c.Action == "" {
		c.Action = "block"
	}
	switch c.Action {
	case "block", "redact", "flag":
	default:
		return nil, fmt.Errorf("invalid DLP action %q", c.Action)
	}
	if c.Window < 0 {
		return nil, errors.New("DLP window must be nonnegative")
	}
	if c.Window == 0 {
		c.Window = 128
	}
	s := &Scanner{action: c.Action, window: c.Window, detectors: builtin}
	for _, name := range slices.Sorted(maps.Keys(c.Patterns)) {
		re, err := regexp.Compile(c.Patterns[name])
		if err != nil || name == "" || re.MatchString("") {
			return nil, fmt.Errorf("invalid DLP detector %q", name)
		}
		s.detectors = append(s.detectors, detector{name, re, nil})
	}
	if c.PromptInjection {
		s.guards = append(s.guards, promptInjection{})
	}
	if c.Webhook != "" {
		guard, err := newWebhook(c.Webhook)
		if err != nil {
			return nil, err
		}
		s.guards = append(s.guards, guard)
	}
	return s, nil
}

func (s *Scanner) inspect(ctx context.Context, text string) ([]Finding, error) {
	var hits []Finding
	for _, d := range s.detectors {
		for _, loc := range d.re.FindAllStringIndex(text, -1) {
			if loc[0] == loc[1] || (d.validate != nil && !d.validate(text[loc[0]:loc[1]])) {
				continue
			}
			hits = append(hits, Finding{d.name, loc[0], loc[1]})
		}
	}
	for _, guard := range s.guards {
		found, err := guard.Inspect(ctx, text)
		if err != nil {
			return nil, err
		}
		hits = append(hits, found...)
	}
	slices.SortFunc(hits, func(a, b Finding) int { return a.Start - b.Start })
	return hits, nil
}

func labels(hits []Finding) []string {
	if len(hits) == 0 {
		return nil
	}
	names := make([]string, len(hits))
	for i, h := range hits {
		names[i] = h.Name
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// redact merges overlapping matches and never reconstructs a secret by
// replacing one regex match before evaluating a second detector.
func redact(text string, hits []Finding) string {
	if len(hits) == 0 {
		return text
	}
	var out strings.Builder
	pos := 0
	for _, h := range hits {
		if h.Start >= pos {
			out.WriteString(text[pos:h.Start])
			out.WriteString(redaction)
		}
		pos = max(pos, h.End)
	}
	out.WriteString(text[pos:])
	return out.String()
}

func (s *Scanner) Scan(ctx context.Context, text string) (string, []string, error) {
	if s.action == "" || text == "" {
		return text, nil, nil
	}
	hits, err := s.inspect(ctx, text)
	if err != nil {
		return "", nil, err
	}
	if len(hits) == 0 {
		return text, nil, nil
	}
	switch s.action {
	case "block":
		return "", labels(hits), ErrBlocked
	case "redact":
		text = redact(text, hits)
	}
	return text, labels(hits), nil
}
