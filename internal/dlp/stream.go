package dlp

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// StreamScanner is per response. Hold back the tail for enforcing actions;
// flag-only streams can emit immediately and use the tail only for matching.
type StreamScanner struct {
	s     *Scanner
	start time.Time
	ttft  int64
	tail  string
	seen  []string
	err   error
}

func (s *Scanner) Stream(start time.Time) *StreamScanner {
	return &StreamScanner{s: s, start: start}
}

// TTFT reports the first upstream token's arrival, independent of DLP buffering.
// Zero means that no non-empty token has arrived.
func (ss *StreamScanner) TTFT() int64 { return ss.ttft }

// JWTs can exceed the window before their final dot appears. Keep open
// credential candidates intact until their terminator arrives.
var openCredential = regexp.MustCompile(`(?:eyJ[A-Za-z0-9_.-]*|(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA)[A-Za-z0-9_-]*|[a-zA-Z0-9.!#$%&'*+/=?^_{|}~-]+@[a-zA-Z0-9.-]*)$`)

// Push consumes a decoded delta. Call with final=true to flush the tail.
// Custom patterns need a window at least as long as their partial matches.
func (ss *StreamScanner) Push(ctx context.Context, delta string, final bool) (string, []string, error) {
	if ss.err != nil {
		return "", nil, ss.err
	}
	if delta != "" && ss.ttft == 0 {
		ss.ttft = max(1, time.Since(ss.start).Milliseconds())
	}
	if ss.s.action == "" || (delta == "" && !final) {
		return delta, nil, nil
	}
	text := ss.tail + delta
	if text == "" {
		return "", nil, nil
	}
	hits, err := ss.s.inspect(ctx, text)
	if err != nil {
		ss.err = err
		ss.tail = ""
		return "", nil, err
	}
	var fresh []string
	for _, name := range labels(hits) {
		if !slices.Contains(ss.seen, name) {
			fresh = append(fresh, name)
			ss.seen = append(ss.seen, name)
		}
	}
	if ss.s.action == "block" && len(hits) > 0 {
		ss.tail = ""
		ss.err = ErrBlocked
		return "", fresh, ss.err
	}
	cut := len(text)
	if !final {
		cut = max(0, cut-ss.s.window)
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		if cut > 0 {
			if loc := openCredential.FindStringIndex(text); loc != nil {
				cut = min(cut, loc[0])
			}
		}
		// Walk backwards to include any overlap with a straddling match.
		for i := len(hits) - 1; i >= 0; i-- {
			if hits[i].End > cut {
				cut = min(cut, hits[i].Start)
			}
		}
	}
	// A pathological unbounded regex must not turn an SSE stream into an
	// unbounded buffer. Fail closed rather than emitting an unchecked prefix.
	if len(text)-cut > max(ss.s.window, 1<<20) {
		ss.tail = ""
		ss.err = errors.New("streaming DLP match too long")
		return "", fresh, ss.err
	}
	ss.tail = text[cut:]
	if cut > 0 && len(ss.tail) < len(text)/8 {
		ss.tail = strings.Clone(ss.tail)
	}
	if ss.s.action == "flag" {
		return delta, fresh, nil
	}
	if cut == 0 {
		return "", fresh, nil
	}
	before := 0
	for before < len(hits) && hits[before].Start < cut {
		before++
	}
	return redact(text[:cut], hits[:before]), fresh, nil
}
