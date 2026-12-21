#!/usr/bin/env bash
# Read-only readiness check for an installed Agent Gateway deployment.
# Never prints token values.
set -uo pipefail

DIR="${AGENTGW_HOME:-}"
if [[ -z "$DIR" ]]; then
  if [[ -d "$HOME/Library/Application Support/Agent Gateway" ]]; then
    DIR="$HOME/Library/Application Support/Agent Gateway"
  elif [[ -f "./deployment/gateway.yaml" ]]; then
    DIR="$PWD/deployment"
  elif [[ -f "./gateway.yaml" ]]; then
    DIR="$PWD"
  else
    echo "Could not find a deployment. Set AGENTGW_HOME or AGENTGW_CONFIG." >&2
    exit 1
  fi
fi

CFG="${AGENTGW_CONFIG:-$DIR/gateway.yaml}"
if [[ ! -f "$CFG" ]]; then
  echo "Config not found: $CFG" >&2
  exit 1
fi

GATEWAY="${GATEWAY_BIN:-}"
if [[ -z "$GATEWAY" ]]; then
  for candidate in "$DIR/gateway" "$PWD/gateway"; do
    if [[ -x "$candidate" ]]; then GATEWAY="$candidate"; break; fi
  done
fi

hostport() {
  local v="$1"
  v="${v#0.0.0.0}"
  [[ "$v" == :* ]] && v="127.0.0.1$v"
  printf '%s' "$v"
}

DATA_LISTEN="$(awk '$1=="listen:"{print $2; exit}' "$CFG")"
ADMIN_LISTEN="$(awk '$1=="admin_listen:"{print $2; exit}' "$CFG")"
DATA_ADDR="$(hostport "${DATA_LISTEN:-127.0.0.1:8080}")"
ADMIN_ADDR="$(hostport "${ADMIN_LISTEN:-127.0.0.1:8081}")"
DATA_URL="http://$DATA_ADDR"
ADMIN_URL="http://$ADMIN_ADDR"

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
info() { printf '      %s\n' "$*"; }

echo "Deployment: $DIR"
echo "Config:     $CFG"
if [[ -n "$GATEWAY" ]]; then
  version_line="$("$GATEWAY" --version 2>/dev/null | head -1 || true)"
  [[ -n "$version_line" ]] && echo "Version:    $version_line"
fi
echo

if curl -fsS --max-time 5 "$DATA_URL/healthz" >/dev/null 2>&1; then
  pass "data health $DATA_URL/healthz"
else
  fail "data health $DATA_URL/healthz"
fi
if curl -fsS --max-time 5 "$ADMIN_URL/healthz" >/dev/null 2>&1; then
  pass "admin health $ADMIN_URL/healthz"
else
  fail "admin health $ADMIN_URL/healthz"
fi

if [[ -n "$GATEWAY" ]]; then
  if "$GATEWAY" validate --config "$CFG" --output json >/tmp/agentgw-validate.$$ 2>&1; then
    pass "gateway validate"
  else
    fail "gateway validate"
    info "$(head -c 400 /tmp/agentgw-validate.$$)"
  fi
  if "$GATEWAY" doctor --config "$CFG" --output json >/tmp/agentgw-doctor.$$ 2>&1; then
    pass "gateway doctor"
    info "$(cat /tmp/agentgw-doctor.$$)"
  else
    fail "gateway doctor"
    info "$(head -c 400 /tmp/agentgw-doctor.$$)"
  fi
  rm -f /tmp/agentgw-validate.$$ /tmp/agentgw-doctor.$$
  if "$GATEWAY" commands >/dev/null 2>&1; then
    pass "gateway commands (v0.0.2+)"
  else
    info "gateway commands unavailable (pre-v0.0.2 or unsupported)"
  fi
else
  info "gateway binary not found; skipped validate/doctor"
fi

ADMIN_TOKEN_FILE="${AGENTGW_ADMIN_TOKEN_FILE:-$DIR/admin.token}"
TEST_TOKEN_FILE="${AGENTGW_TEST_TOKEN_FILE:-$DIR/test.token}"
READER_TOKEN_FILE="${AGENTGW_READER_TOKEN_FILE:-$DIR/reader.token}"

if [[ -r "$READER_TOKEN_FILE" && -n "$GATEWAY" ]]; then
  if "$GATEWAY" admin config telemetry --token-file "$READER_TOKEN_FILE" >/dev/null 2>&1; then
    pass "config:read live settings"
  else
    fail "config:read live settings"
  fi
  if "$GATEWAY" admin config catalog --token-file "$READER_TOKEN_FILE" >/dev/null 2>&1; then
    pass "config:read live catalog"
  else
    fail "config:read live catalog"
  fi
elif [[ -r "$READER_TOKEN_FILE" ]]; then
  info "reader token found but gateway binary is missing; skipped config:read check"
else
  info "reader token file not found or unreadable; skipped config:read check"
fi

if grep -qE 'config_portal[": ]+true' "$CFG" 2>/dev/null; then
  if curl -fsS --max-time 5 "$ADMIN_URL/admin/config/" >/dev/null 2>&1; then
    pass "config portal $ADMIN_URL/admin/config/"
  else
    fail "config portal $ADMIN_URL/admin/config/"
  fi
fi

if [[ -r "$ADMIN_TOKEN_FILE" ]]; then
  ADMIN_TOKEN="$(cat "$ADMIN_TOKEN_FILE")"
  if catalog="$(curl -fsS --max-time 10 -H "Authorization: Bearer $ADMIN_TOKEN" "$ADMIN_URL/admin/v1/catalog" 2>/dev/null)"; then
    pass "admin catalog reachable"
    if command -v jq >/dev/null 2>&1; then
      echo "$catalog" | jq -r '
        group_by(.server)[] |
        "      \(.[0].server): approved=\([.[]|select(.status=="approved")]|length) disabled=\([.[]|select(.status=="disabled")]|length) tools=\([.[]|select(.kind=="tools")]|length)"'
      echo "$catalog" | jq -r '.[] | select(.status=="approved") | "      approved: \(.server)/\(.kind)/\(.name)"'
    else
      info "catalog returned (install jq for a summary)"
    fi
  else
    fail "admin catalog request"
  fi
else
  info "admin token file not found or unreadable; skipped catalog check"
fi

if [[ -r "$TEST_TOKEN_FILE" ]]; then
  TEST_TOKEN="$(cat "$TEST_TOKEN_FILE")"
  if tools="$(curl -fsS --max-time 10 -H "Authorization: Bearer $TEST_TOKEN" \
      -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -X POST "$DATA_URL/mcp" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null)"; then
    pass "MCP portal tools/list"
    if command -v jq >/dev/null 2>&1; then
      echo "$tools" | jq -r '.result.tools[]?.name | "      tool: \(.)"'
    fi
  else
    fail "MCP portal tools/list"
  fi
else
  info "test token file not found or unreadable; skipped portal check"
fi

echo
if [[ "$failures" -eq 0 ]]; then
  echo "Readiness checks passed."
else
  echo "Readiness checks failed: $failures"
  exit 1
fi
