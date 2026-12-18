package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRouteExplain(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer s.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`version: "1"
storage: {path: example.db, master_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}
ai_gateway:
  providers: {here: {type: openai, base_url: '%s'}}
  policies: [{id: local, subjects: [developer], models: ['auto', 'auto:local']}]
  models: {here/model: {context_window: 16384, local: true}}
  pricing: {here/model: {input: 0, output: 0}}
  auto:
    enabled: true
    classifier: {enabled: true, provider: here, model: model}
`, s.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(subject string, want int) string {
		t.Helper()
		var out, stderr bytes.Buffer
		args := []string{"route", "explain", "--config", cfg, "--model", "auto:local", "--request", "-", "--subject", subject}
		input := `{"messages":[{"role":"user","content":"` + strings.Repeat("private content ", 80) + `"}]}`
		if got := Run(t.Context(), args, strings.NewReader(input), &out, &stderr); got != want || !json.Valid(out.Bytes()) || strings.Contains(out.String(), "private") {
			t.Fatalf("exit=%d: %s %s", got, out.String(), stderr.String())
		}
		return out.String()
	}
	if reply := run("developer", 0); !strings.Contains(reply, "here/model") || !strings.Contains(reply, `"profile":"local"`) {
		t.Fatal(reply)
	}
	if reply := run("denied", 1); !strings.Contains(reply, "model_access_denied") || strings.Contains(reply, "here/model") {
		t.Fatal(reply)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.db")); !errors.Is(err, os.ErrNotExist) || calls.Load() != 0 {
		t.Fatal("explain contacted provider or persisted state")
	}
}
