package admin

import (
	"encoding/json"
	"github.com/pablocaminog/agentgw/internal/telemetry"
	"strings"
	"testing"
)

func TestAdminAnalytics(t *testing.T) {
	s := fixture(t)
	s.audit.Record(t.Context(), telemetry.Event{Plane: "mcp_portal", Status: 200, Operation: "tools/call", Tool: "deploy", Payload: json.RawMessage(`{"args":"private data"}`)})
	body := `{"group_by":"tool","filters":{"tool":"deploy"}}`
	rest := requestBody(t, s, "POST", "/admin/v1/analytics", body, 200)
	if strings.Contains(rest, "private data") || !strings.Contains(rest, `"tool_calls":1`) {
		t.Fatal("invalid REST aggregate")
	}
	requestBody(t, s, "POST", "/admin/v1/analytics", `{"group_by":"payload"}`, 400)
	mcp := requestBody(t, s, "POST", "/admin/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"analytics_query","arguments":`+body+`}}`, 200)
	var result struct {
		Result struct{ Content []struct{ Text string } }
	}
	if json.Unmarshal([]byte(mcp), &result) != nil || len(result.Result.Content) != 1 || strings.Contains(mcp, "private data") || !strings.Contains(result.Result.Content[0].Text, `"key":"deploy"`) {
		t.Fatal("invalid agent report")
	}
}
