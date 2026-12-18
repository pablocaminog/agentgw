package telemetry

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"regexp"
	"strings"
)

const masked = "[REDACTED]"

var normalize = strings.NewReplacer("-", "", "_", "", ".", "", " ", "")

func sensitive(key string) bool {
	key = normalize.Replace(strings.ToLower(key))
	switch key {
	case "key", "cookie", "setcookie", "cfaccessjwtassertion", "passwd", "passwordhash", "xserviceclientid", "cfaccessclientid":
		return true
	}
	for _, suffix := range []string{"authorization", "apikey", "password", "secret", "token", "credential", "credentials", "privatekey", "masterkey"} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

var (
	inlineSecret = regexp.MustCompile(`(?i)(\b(?:[a-z0-9_.-]*(?:authorization|api[_-]?key|password|secret|token|credential)|key|cf-access-jwt-assertion|(?:set-)?cookie)["']?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'[^']*'|(?:bearer\s+|basic\s+)?[^\s,;&]+)`)
	credential   = regexp.MustCompile(`(?i)(?:\b(?:bearer|basic)\s+[a-z0-9._~+/=-]+|sk-[a-z0-9_-]{12,}|(?:gh[pousr]_|github_pat_|\b(?:at|rt|gw)_)[a-z0-9_+/=-]{12,}|(?:akia|asia)[a-z0-9]{16}|eyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+)`)
)

func scrubText(v string) string {
	if inlineSecret.MatchString(v) {
		v = inlineSecret.ReplaceAllString(v, "${1}"+masked)
	}
	if credential.MatchString(v) {
		v = credential.ReplaceAllString(v, masked)
	}
	return v
}

func scrubValue(v any) any {
	switch x := v.(type) {
	case string:
		return scrubText(x)
	case map[string]any:
		for k, value := range x {
			if sensitive(k) {
				x[k] = masked
			} else {
				x[k] = scrubValue(value)
			}
		}
	case []any:
		for i, value := range x {
			x[i] = scrubValue(value)
		}
	}
	return v
}

// Decode into a private tree so redaction cannot mutate caller-owned data.
// Preserve integer precision for payloads with large JSON identifiers.
func scrubJSON(data []byte) (any, error) {
	var value any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return scrubValue(value), nil
}

func redactAttr(groups []string, a slog.Attr) slog.Attr {
	for _, name := range groups {
		if sensitive(name) {
			return slog.String(a.Key, masked)
		}
	}
	if sensitive(a.Key) {
		return slog.String(a.Key, masked)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(scrubText(a.Value.String()))
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case error:
			a.Value = slog.StringValue(scrubText(v.Error()))
		case []byte:
			a.Value = slog.StringValue(masked)
		default:
			data, err := json.Marshal(v)
			if err != nil {
				return slog.String(a.Key, masked)
			}
			clean, err := scrubJSON(data)
			if err != nil {
				return slog.String(a.Key, masked)
			}
			a.Value = slog.AnyValue(clean)
		}
	}
	return a
}
