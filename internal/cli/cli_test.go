package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

func TestCommands(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.yaml")
	run := func(want int, args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		code := Run(t.Context(), append(args, "--config", path, "--output", "json"), strings.NewReader(""), &out, &stderr)
		if code != want {
			t.Fatalf("%v: exit=%d %s %s", args, code, out.String(), stderr.String())
		}
		if want != 0 {
			return stderr.String()
		}
		return out.String()
	}
	result := run(0, "init", "--dir", dir)
	if !json.Valid([]byte(result)) || strings.Contains(result, "gw_") {
		t.Fatal("invalid or unsafe bootstrap output")
	}
	for _, file := range []string{"admin.token", "test.token", "master.key", "gateway.yaml"} {
		info, err := os.Stat(filepath.Join(dir, file))
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatal("unsafe file", file)
		}
	}
	old, _ := os.ReadFile(filepath.Join(dir, "admin.token"))
	run(1, "init", "--dir", dir)
	after, _ := os.ReadFile(filepath.Join(dir, "admin.token"))
	if !bytes.Equal(old, after) {
		t.Fatal("credentials overwritten")
	}
	for _, name := range []string{"validate", "apply", "doctor"} {
		if !json.Valid([]byte(run(0, name))) {
			t.Fatal(name)
		}
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.Open(c.Storage.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rec, err := telemetry.New(db, c.Telemetry)
	if err != nil {
		t.Fatal(err)
	}
	for _, trace := range []string{"excluded", "wanted"} {
		rec.Record(t.Context(), telemetry.Event{Plane: "ai_gateway", Identity: "dev", Status: 200, TraceID: trace})
	}
	rec.Close()
	logs := run(0, "logs", "--plane", "ai_gateway", "--identity", "dev", "--status", "200", "--trace-id", "wanted", "--since", "1h")
	if !strings.Contains(logs, "wanted") || strings.Contains(logs, "excluded") {
		t.Fatal(logs)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	if code := Run(ctx, []string{"logs", "--config", path, "--output", "table", "--follow"}, nil, &out, &out); code != 0 || !strings.Contains(out.String(), "wanted") {
		t.Fatal(code, out.String())
	}
}
