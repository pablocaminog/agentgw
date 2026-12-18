package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/pablocaminog/agentgw/internal/verify"
)

func TestSimulateDoesNotLoadDeployment(t *testing.T) {
	var out, stderr bytes.Buffer
	args := []string{"simulate", "--config", filepath.Join(t.TempDir(), "missing.yaml"), "--requests", "3", "--concurrency", "8", "--rps", "100", "--output", "json"}
	code := Run(t.Context(), args, nil, &out, &stderr)
	var report verify.TrafficReport
	if code != 0 || json.Unmarshal(out.Bytes(), &report) != nil || !report.Passed || report.Completed != 3 {
		t.Fatalf("unexpected paced run: %d %s %s", code, out.String(), stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if Run(t.Context(), []string{"simulate", "--requests", "0"}, nil, &out, &stderr) != 1 || !json.Valid(stderr.Bytes()) || out.Len() != 0 {
		t.Fatalf("invalid request count did not return a CLI error: %s %s", out.String(), stderr.String())
	}
}
