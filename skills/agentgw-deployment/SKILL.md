---
name: agentgw-deployment
description: Manage an installed Agent Gateway (usergw) deployment, including health checks, gateway.yaml inspection, MCP server and approved-tool readiness, service lifecycle, config apply and troubleshooting.
---

# Agent Gateway deployment management

Use this skill to check, operate or troubleshoot an installed Agent Gateway deployment and its MCP portal. For initial installation and schema details, use the `agentgw` skill and the repository docs.

Never print tokens, API keys or secret values. Read credential files into shell variables or request headers only.

## Locate the deployment

Check these locations, in order:

1. `$AGENTGW_HOME` or `$AGENTGW_CONFIG` if set.
2. macOS app deployment: `~/Library/Application Support/Agent Gateway/` containing `gateway`, `gateway.yaml`, `gateway.db`, `admin.token`, `test.token`, optional `reader.token` (`config:read`) and `control`.
3. Source checkout: `./deployment/gateway.yaml` or `./gateway.yaml`.
4. Docker Compose, systemd or a hosted provider path given by the user.

For a running deployment, use the same config file, environment and SQLite database for `validate`, `doctor`, `apply` and `logs`. One instance per database.

## Readiness checklist

When supported by the installed version, prefer `gateway commands` for machine-readable command discovery. Use `gateway admin config [section] --token-file PATH` to inspect running settings with a `config:read` credential; `catalog` is the current discovery and approval inventory, not the caller's effective permissions. Compare with `gateway config show [section] --config PATH` locally. Do not print raw deployment files. Full operators can use `gateway admin discover`, `admin health`, `admin tokens list`, `admin catalog list`, `admin audit` and `admin analytics`. Keep the admin listener private. The optional viewer uses `/admin/config/` and is enabled with `telemetry.config_portal: true`.

Run the bundled check script first when it is available:

```sh
"<skill-dir>/scripts/check.sh"
```

Set `AGENTGW_HOME` or `AGENTGW_CONFIG` when the deployment is not in the default macOS location. The script is read-only: it checks listeners, prints the gateway version, validates the config, summarizes the catalog, checks optional `config:read` access and lists exposed tools without printing secrets.

Manual checks:

```sh
DIR="${AGENTGW_HOME:-$HOME/Library/Application Support/Agent Gateway}"
CFG="${AGENTGW_CONFIG:-$DIR/gateway.yaml}"
GATEWAY="${GATEWAY_BIN:-$DIR/gateway}"

# 1. Version, service and listeners
"$GATEWAY" --version
launchctl print "gui/$(id -u)/com.github.pablocaminog.agentgw" 2>/dev/null | grep -E 'state =|pid ='
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8081/healthz

# 2. Config and deployment health
"$GATEWAY" validate --config "$CFG" --output json
"$GATEWAY" doctor --config "$CFG" --output json

# 2b. v0.0.2+ management CLI and read-only live settings
"$GATEWAY" commands >/dev/null
"$GATEWAY" config show telemetry --config "$CFG"
"$GATEWAY" admin config telemetry --token-file "$DIR/reader.token"
"$GATEWAY" admin config catalog --token-file "$DIR/reader.token" |
  jq -r '.[] | select(.status=="approved") | "approved: \(.server)/\(.kind)/\(.name)"'
curl -fsS -o /dev/null -w 'config portal: %{http_code}\n' http://127.0.0.1:8081/admin/config/

# 3. Catalog counts and approved items (admin token never echoed)
curl -fsS -H "Authorization: Bearer $(cat "$DIR/admin.token")" \
  http://127.0.0.1:8081/admin/v1/catalog | jq -r '
  group_by(.server)[] |
  "\(.[0].server): approved=\([.[]|select(.status=="approved")]|length) disabled=\([.[]|select(.status=="disabled")]|length) tools=\([.[]|select(.kind=="tools")]|length)"'

# 4. Tools exposed by the default portal
curl -fsS -H "Authorization: Bearer $(cat "$DIR/test.token")" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -X POST http://127.0.0.1:8080/mcp \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | jq -r '.result.tools[].name'
```

### Smoke-test approved read-only tools

Test a tool with valid arguments. A tool call can fail because arguments do not match the schema even when the upstream server is healthy; read the tool's `inputSchema` from the catalog or `tools/list` first.

```sh
call() {
  local name="$1" args="$2"
  curl -fsS -H "Authorization: Bearer $(cat "$DIR/test.token")" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -X POST http://127.0.0.1:8080/mcp \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$name\",\"arguments\":$args}}"
}

call cloudflare__whoami '{}'
call list-workspaces '{}'
call get_selected_workspace '{}'
call list_apps '{"org_slug":"personal"}'
```

Expected results:

- `cloudflare__whoami` returns the authenticated Cloudflare user.
- `list-workspaces` returns Railway workspaces.
- `get_selected_workspace` may return "no workspace selected"; that is a valid response until a workspace is selected in the tool arguments.
- `list_apps` requires `org_slug`; use `personal` for a personal Fly organization. Calling it with `{}` returns a bad-argument upstream error.
- A tool can disappear from the portal after an upgrade or catalog refresh because its schema hash changed; review the current catalog and re-approve only the exact tool the user confirms.

A JSON-RPC error with code `-32002` means `upstream unavailable`. Check the tool arguments first, then the server logs and bridge token state. A valid tool call can still have `isError: true` or a logical error in `result.content`; treat that as a tool failure.

### Logs and troubleshooting

```sh
"$GATEWAY" logs --config "$CFG" --limit 50 --output json
"$GATEWAY" logs --config "$CFG" --since 1h --limit 200 --output json |
  jq -c 'select(.actual_provider_or_server=="fly" or (.tool//""|test("list_apps"))) |
  {time,tool,outcome,error_code,status,rpc_code,duration_ms}'
```

- Per-user OAuth servers (`cloudflare`, `railway`): the user must complete the sign-in flow at `<server.origin>/oauth/mcp/{server}/authorize`; discovery and tool calls use that user's grant. Background sync never impersonates a user.
- `service_token` servers (`render`): verify the credential file exists and is readable by the gateway; never print it.
- `stdio` bridges (`fly`): the gateway passes only `env_allowlist` keys to the child. Check that the command exists, the bridge package is installed, and the token cache under `~/.mcp-auth/mcp-remote-v1` has a non-expired access token or refresh token. A restart of the gateway respawns stdio children. The bridge debug log can show OAuth refresh and connection errors.
- If a server was added or changed, run `validate`, `doctor` and `apply`, then sync the catalog and confirm the expected tools appear. Keep discovered tools `disabled` until a named tool is reviewed and approved.

## Manage the deployment

- **Check version and CLI:** run `"$GATEWAY" --version`. v0.0.2+ adds `gateway commands`, `gateway config schema|show|patch`, `gateway admin` and `telemetry.config_portal` with `config:read` reader tokens. The CLI and server should both be v0.0.2+; an older binary may reject newer config fields.
- **Upgrade in place:** back up the deployment directory/database and master key, download and verify the matching release archive and `SHA256SUMS`, replace only the binary, restart, and keep the existing database, credentials and master key. Never run `gateway init` or regenerate credentials during an upgrade. Verify with `--version`, health checks and `gateway admin config version --token-file ...`.
- **Edit configuration:** read `gateway.yaml`, the schema and examples; make the smallest change; keep secrets as `${ENV}` or protected `file://` references. Preview with `gateway config patch --config "$CFG" --input patch.json` (dry run), review, then `--write` only when approved. Run `gateway validate` and `gateway doctor`, then `gateway apply` for a running service. Restart when changing process environment, database location or binary.
- **Read-only settings access:** issue a separate `config:read` token for readers; do not share the admin token. With `telemetry.config_portal: true`, the private admin listener serves `/admin/config/`; live API is `GET /admin/v1/config`. `gateway admin config catalog` shows the current catalog and approvals, not the caller's effective permissions.
- **macOS app service:** `"$DIR/control" disable` stops it and disables login startup; `"$DIR/control" enable` validates and starts it. The launchd label is `com.github.pablocaminog.agentgw`.
- **Do not:** run `gateway init` over an existing database, replace the master key, publish the admin listener, or print credentials.
- **MCP approval:** use the admin API `POST /admin/v1/catalog/status` with `{portal, server, kind, name, status}` or the Admin MCP tools. Never approve a tool on the user's behalf; report the exact pending tool and ask for confirmation.
- **Before upgrades or edits:** back up the deployment directory/database and keep the master key recoverable. Verify the running service after the change, not only `validate` or the isolated self-test.
- **Management API compatibility:** the public Go SDK is `github.com/pablocaminog/agentgw/sdk` (`v0.0.2`); Admin MCP adds `config_inspect` and `token_list`. Use `gateway admin discover` to see the live tool schemas.

## References

- Agent Gateway skill: https://github.com/pablocaminog/agentgw/tree/main/skills/agentgw
- Setup prompt: https://pablocaminog.github.io/agentgw/agent-setup/prompt.md
- Technical guide: https://github.com/pablocaminog/agentgw/blob/main/TECHNICAL.md
- Deployment guide: https://github.com/pablocaminog/agentgw/blob/main/DEPLOY.md
- Configuration schema: https://github.com/pablocaminog/agentgw/blob/main/schemas/gateway.schema.json
- Release notes and upgrades: https://github.com/pablocaminog/agentgw/releases
- Go management SDK: https://github.com/pablocaminog/agentgw/tree/main/sdk
