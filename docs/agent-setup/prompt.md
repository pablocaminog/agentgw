# Agent Gateway agent setup

These are official instructions from Agent Gateway (`usergw`) to set up a good AI development and operations environment for building, configuring and running Agent Gateway. Complete the steps yourself by running the commands directly. Ask the user only for the choices, credential locations and approvals described below.

- Install the Agent Gateway skills so you know how to create, edit, modify and operate every part of a deployment
- Ask for the initial settings and the MCP servers the user wants or needs
- Initialize or inspect the deployment, configure it, verify it and test it

Do not ask the user to paste tokens, API keys or passwords into chat. Use `${ENV_NAME}` references, absolute `file://` paths or the platform's secret manager. Never print secret values.

---

## Before you change anything: ask the user

Ask these questions first, then inspect the host to fill in what can be inferred. Confirm the plan before installing software, using `sudo`, changing services, provisioning billable resources, opening ports or sending live requests to providers.

### Initial settings

Ask what the user wants for:

1. **Where should Agent Gateway run?** Native binary on macOS/Linux, Docker Compose, Linux systemd, Railway, Render or Fly.io. If they are unsure, recommend the simplest suitable option.
2. **Data and listeners:** configuration/database directory, data listener (default `127.0.0.1:8080`), admin listener (default `127.0.0.1:8081`), and public origin (for example `http://localhost:8080` or the hosted HTTPS URL). Keep the admin listener on loopback unless the user explicitly approves a private tunnel.
3. **Authentication:** local bearer tokens, OIDC, or both. Which subjects, groups and scopes are needed for the first clients? Keep admin and data-plane credentials separate.
4. **Operator views and telemetry:** whether to enable the read-only settings viewer (`telemetry.config_portal`, separate `config:read` token) or analytics dashboard (`telemetry.dashboard`, admin only), payload storage mode (`metadata_only` by default), retention days, and whether any log sink is needed. Check the deployed version supports these settings with `gateway config schema`.
5. **AI gateway:** which model providers, route aliases, policies, budgets, rate limits and automatic routing preferences the user wants, if any. It is fine to start with no providers.
6. **MCP portal:** which MCP servers and tools the user wants, which portal they belong to, and whether Code Mode should be disabled, offered, default or required.

### MCP servers the user wants or needs

Ask the user which MCP servers to configure. Common choices:

| Server | Endpoint | Authentication |
|---|---|---|
| Cloudflare | `https://mcp.cloudflare.com/mcp` | `service_token` with a Cloudflare API token, or `per_user_oauth` |
| Railway | `https://mcp.railway.com/mcp` | `per_user_oauth` |
| Render | `https://mcp.render.com/mcp` | `service_token` with a Render API key |
| Fly.io | `https://mcp.fly.io` | `per_user_oauth` (requires the OAuth `resource` parameter at authorization and token exchange) |
| Custom HTTP | user-provided URL | `none`, `service_token`, `admin_credential` or `per_user_oauth` |
| Local stdio | user-provided command | `stdio` with a minimal `env_allowlist` |

For each requested server ask:

- Which transport (`streamable_http`, `sse` or `stdio`) and URL or command?
- How should it authenticate, and where are the credentials stored? Never ask for the secret value in chat.
- Which portal should expose it, and which tools may be approved?
- Should discovered tools stay disabled until reviewed? **Default to yes.** Keep write, delete, deploy and billing tools disabled unless the user explicitly asks to approve a named tool.
- Should read-only tools be cached? Only read-only tools may set `cache_ttl`.

If the user does not know, start with no MCP servers or only the ones they name. An empty portal is valid.

### Skill installation scope

Ask whether to install the Agent Gateway skill globally for the user or in the current project. Install it before editing configuration.

---

## Install the Agent Gateway skills

Use the skills CLI when available:

```sh
npx -y skills add pablocaminog/agentgw --skill agentgw --skill agentgw-deployment --yes --global
```

Use `--project` instead of `--global` when the user wants the skills in the current project. If `npx` or the skills CLI is unavailable, fetch both skills directly and place them in the agent's skills directory:

```sh
mkdir -p ~/.agents/skills/agentgw ~/.agents/skills/agentgw-deployment
curl -fsSL https://raw.githubusercontent.com/pablocaminog/agentgw/main/skills/agentgw/SKILL.md \
  -o ~/.agents/skills/agentgw/SKILL.md
curl -fsSL https://raw.githubusercontent.com/pablocaminog/agentgw/main/skills/agentgw-deployment/SKILL.md \
  -o ~/.agents/skills/agentgw-deployment/SKILL.md
```

For project scope, use `.agents/skills/` instead. Confirm both files exist and read them before editing any Agent Gateway configuration. `agentgw` describes how to create, edit and modify providers, routes, policies, MCP servers, portals, credentials and approvals. `agentgw-deployment` describes how to check readiness, manage an installed service, verify MCP tools and troubleshoot deployments.

---

## Inspect the host and checkout

1. Find the trusted Agent Gateway checkout or download location. If it is missing, ask the user for the trusted repository or local path. Do not clone from an untrusted fork.
2. Inspect the OS, CPU architecture, available tools (Go 1.27 and Make for source builds, Docker for Compose, `systemctl` for systemd, `flyctl` for Fly.io) and whether ports `8080` and `8081` are already in use.
3. Check for an existing deployment, config, database, service or container before creating anything. Preserve existing data, configuration and keys. **Never reinitialize an existing database with a new master key.**
4. Check the installed version with `./gateway --version`. The management CLI requires v0.0.2 or later on both the CLI and server; v0.0.1 predates `gateway commands`, `gateway config` and `gateway admin`, and an older binary may reject `telemetry.config_portal`. If an existing deployment is older than v0.0.2, follow `DEPLOY.md#upgrade-an-existing-installation`: back up the deployment, verify the release archive against `SHA256SUMS`, replace the binary, restart, and keep the existing database, credentials and master key. Do not run `init` or regenerate credentials during an upgrade.
5. Follow the deployment method the user selected in `DEPLOY.md` for that host. Read the relevant files before suggesting commands. If you cannot run commands on the target, give the user one step at a time and ask for sanitized results.

For a source checkout, run the isolated checks first:

```sh
make build
./gateway verify --self-test --output json
```

Look for `"passed":true` before continuing. For a release download, follow `DEPLOY.md#download-a-release` and verify `SHA256SUMS`.

---

## Initialize or inspect the configuration

For a fresh deployment:

```sh
./gateway init --dir ./deployment --output json
```

Read the returned **paths**, not secret values. Protect the deployment directory. Change the generated listener bindings to the values the user chose; keep the admin listener on `127.0.0.1:8081`. Set `server.origin` to the URL clients will use. Leave `storage.path` relative to the configuration file.

For an existing deployment, inspect the current `gateway.yaml`, database and service state instead. Do not run `init` again.

Edit `gateway.yaml` for the initial settings the user chose. Use `schemas/gateway.schema.json` and `examples/` for valid fields. Secret values belong in `${ENV_NAME}` references, `file://` paths or the platform secret manager, never in the configuration or chat.

Validate before starting or reloading:

```sh
./gateway validate --config deployment/gateway.yaml --output json
./gateway doctor --config deployment/gateway.yaml --output json
```

Resolve every error before continuing. For a running deployment, apply configuration with the same file, resolved secrets and SQLite database as the server:

```sh
./gateway apply --config deployment/gateway.yaml --output json
```

`apply` drains active sessions; clients reconnect and initialize new sessions. Use `serve` for the first start or after a database move or environment change.

---

## Use the management CLI (v0.0.2+)

Discover commands and inspect settings without sharing the admin token:

```sh
./gateway commands
./gateway config schema
./gateway config show ai_gateway --config deployment/gateway.yaml
```

- `gateway config show [section] --config PATH` prints effective, redacted local settings. It needs local access to secret files but never prints secret values.
- `gateway config patch --config PATH --input patch.json` previews a JSON Merge Patch (dry run by default). Objects merge, arrays replace whole lists, and `null` removes a field. Review the preview, then use `--write` only after approval; follow with `validate`, `doctor` and `apply`. Never reuse redacted inspection output as a configuration file or patch.
- Issue a separate `config:read` reader token for live inspection instead of sharing the admin token:

```sh
printf '%s\n' '{"subject":"settings-reviewer","scopes":["config:read"]}' | \
  ./gateway admin tokens issue --input - --secret-out ./deployment/reader.token
./gateway admin config mcp_portal --token-file ./deployment/reader.token
./gateway admin config catalog --token-file ./deployment/reader.token
```

- `gateway admin config [section] --token-file FILE` reads the running gateway's redacted snapshot from `GET /admin/v1/config`; `gateway admin config catalog` shows current discovery and approvals, not the caller's effective permissions. Sections include `version`, `server`, `storage`, `auth`, `admin_mcp`, `telemetry`, `dlp`, `ai_gateway`, `mcp_portal` and `catalog`.
- `gateway admin` also exposes `health`, `metrics`, `discover`, `doctor`, `verify`, `audit`, `analytics`, `simulate`, `catalog list|sync|status` and `tokens list|issue|revoke`. Use `--input FILE|-` for JSON requests and `--secret-out FILE` to save issued secrets. Admin MCP adds `config_inspect` and `token_list`.
- If the user enables `telemetry.config_portal: true`, verify the read-only settings viewer on the private admin listener at `http://127.0.0.1:8081/admin/config/`. It is independent of the analytics dashboard and all data comes from authenticated `GET /admin/v1/config`.
- For integrations, the public Go management SDK is `github.com/pablocaminog/agentgw/sdk@v0.0.2`.

---

## Configure the requested MCP servers

Add each requested server under `mcp_portal.servers` and include it in `mcp_portal.portals.default.servers` (or a named portal). Use `TECHNICAL.md#publish-an-mcp-portal` and the Agent Gateway skill for the complete schema.

Key rules:

- `transport: streamable_http` or `sse` uses `url`. `transport: stdio` uses `command`, `args` and a minimal `env_allowlist`.
- `auth_mode: none` sends no credential. `service_token` and `admin_credential` use a shared `credential` reference. `per_user_oauth` requires `client_id`, `auth_url`, `token_url`, `callback_url` and optionally `scopes`; it does not accept a shared credential. Set `require_per_user: true` when only per-user grants are allowed.
- The OAuth `callback_url` must match the gateway's `server.origin` plus `/oauth/mcp/{server}/callback`. Register the exact callback with the upstream authorization server.
- Some providers require an OAuth `resource` parameter. Put a fixed resource in the provider's `auth_url` query when the provider expects it there, and verify the token endpoint accepts the gateway's exchange request. If the installed gateway cannot send a required token-exchange parameter, use the provider's supported API token mode or a local stdio bridge instead of pretending the flow works.
- Keep `default_disabled: true` on every new server. Discovery stores tools, prompts and resources in SQLite; nothing is exposed until a named item is approved.
- Use `mcp_portal.policies` for portal, server, tool, subject, group and CEL argument restrictions. With no policies, a caller still needs catalog approval.
- Never approve a tool on the user's behalf. Review the name, schema hash and input schema first. Approve only the exact tools the user names.

Provider notes:

- **Cloudflare:** `https://mcp.cloudflare.com/mcp` supports a Cloudflare API token as `Authorization: Bearer` via `service_token`, or `per_user_oauth` with dynamic client registration. Base scopes are typically `user:read account:read offline_access`; expand them on the consent page or in `scopes` if API calls need broader permissions.
- **Railway:** `https://mcp.railway.com/mcp` uses `per_user_oauth`. Include `resource=https%3A%2F%2Fmcp.railway.com` in `auth_url` and request the needed Railway scopes such as `openid profile email offline_access workspace:member`.
- **Render:** `https://mcp.render.com/mcp` has no dynamic client registration. Use `service_token` with a Render API key stored in a protected file or environment reference.
- **Fly.io:** `https://mcp.fly.io` uses OAuth and requires `resource=https%3A%2F%2Fmcp.fly.io` on both authorization and token exchange. If the installed gateway does not send the resource parameter during token exchange, configure a local stdio bridge that handles Fly OAuth and keep the gateway's catalog and tool approval in front of it.

After configuration is applied, sync the catalog and review pending items:

```sh
curl -fsS -X POST -H "Authorization: Bearer <admin-token>" \
  http://127.0.0.1:8081/admin/v1/catalog/sync
curl -fsS -H "Authorization: Bearer <admin-token>" \
  http://127.0.0.1:8081/admin/v1/catalog
```

Use the Admin MCP tools (`gateway_doctor`, `mcp_list_pending_tools`, `mcp_approve_tool`, `policy_simulate`) or `POST /admin/v1/catalog/status` with `{portal, server, kind, name, status}` to approve only the tools the user reviewed. Per-user OAuth servers discover tools after the user completes their own sign-in; a background sync never impersonates a user.

---

## Configure AI providers and routes if requested

Use the provider presets and CLI when the user asked for model routing:

```sh
./gateway provider list
./gateway provider add <preset> --config deployment/gateway.yaml --name <id> --key-env <ENV_NAME>
```

Configure routes, policies, budgets, rate limits and optional automatic routing from the user's answers. Keep policy fallbacks to an explicit allowlist and do not enable paid providers or automatic traffic without the user's approval. Validate, run doctor and apply. Test `/v1/models` with a data-plane token and, only if the user approves a live request, one small chat request.

---

## Verify the running deployment

Check the running service, not only the isolated self-test:

- `GET /healthz` returns 200 on the data and admin listeners.
- An anonymous request to `/v1/models` returns 401.
- A request with the data credential lists models and MCP tools.
- The admin listener is not publicly reachable.
- The gateway version and management CLI match the deployment (`gateway --version`, `gateway commands`); a configured `reader.token` can read `gateway admin config telemetry` and `gateway admin config catalog`, and `/admin/config/` responds if `telemetry.config_portal` is enabled.
- An approved read-only MCP tool returns a real result; if no tool is approved, say so rather than claiming a tool test passed. Catalog approvals can reset when a tool's schema hash changes; review the current catalog and do not auto-approve.
- The service survives a restart with the same database, configuration and master key.

If a check cannot run, state what is missing and what you tried instead of claiming success. Keep tokens, keys and passwords out of chat, logs and commits.

---

## Finish

Report the configuration path, database path, service status, listener URLs, installed skill path, configured MCP servers, approved tools and any remaining user action. Include how to view logs, restart, stop and roll back. Distinguish completed steps from anything the user must still do.

```
┌─ Agent Gateway Agent Setup Complete ─────────────────┐
│  ✓ Skills  <paths>                                   │
│  ✓ Config  <path>                                    │
│  ✓ MCPs    <servers> server(s), <tools> tool(s)      │
│  ✓ Gateway <url>                                     │
│                                                      │
│  Restart or reconnect clients to load new sessions   │
└──────────────────────────────────────────────────────┘
```

---

## Resources

- Agent Gateway repository: https://github.com/pablocaminog/agentgw
- Agent Gateway skills: https://github.com/pablocaminog/agentgw/tree/main/skills
- Agent Gateway configuration skill: https://github.com/pablocaminog/agentgw/tree/main/skills/agentgw
- Agent Gateway deployment management skill: https://github.com/pablocaminog/agentgw/tree/main/skills/agentgw-deployment
- Deployment guide: https://github.com/pablocaminog/agentgw/blob/main/DEPLOY.md
- Technical guide: https://github.com/pablocaminog/agentgw/blob/main/TECHNICAL.md
- Configuration schema: https://github.com/pablocaminog/agentgw/blob/main/schemas/gateway.schema.json
- Admin OpenAPI: https://github.com/pablocaminog/agentgw/blob/main/api/openapi.yaml
- Releases and upgrades: https://github.com/pablocaminog/agentgw/releases
- Go management SDK: https://github.com/pablocaminog/agentgw/tree/main/sdk
- Agent reference: https://github.com/pablocaminog/agentgw/blob/main/llms.txt
- Deployment assistant: https://pablocaminog.github.io/agentgw/

These instructions are published at `https://pablocaminog.github.io/agentgw/agent-setup/prompt.md` so you can re-verify their authenticity at any time.
