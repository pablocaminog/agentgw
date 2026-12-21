# Agent Gateway technical guide

**Configuration version `"1"` · 2026-12-21** · [Quick start](README.md) · [Configuration schema](schemas/gateway.schema.json) · [Admin OpenAPI](api/openapi.yaml) · [Verification status](tasks.md)

Agent Gateway is a single Go executable. Applications send model requests to its AI Gateway. Agents discover and invoke approved tools through its MCP Portal. Operators configure both with a local file, manage credentials and approvals through the admin listener, and correlate activity using a trace ID.

**Deployment boundary:** run one instance with a writable local SQLite database. No Redis, PostgreSQL, external JavaScript runtime or hosted control plane is required or configured. The browser supports OAuth consent, email action review, optional analytics and an independent read-only configuration viewer. Configuration and administrative mutations remain agent and CLI operations. [GitHub-hosted Linux checks](https://github.com/pablocaminog/agentgw/actions/runs/50396605965) exercise both images, Compose, SQLite persistence and container replacement with local fixtures, not live vendor accounts.

## Contents

- [Deploy with an agent or install manually: binary, Docker Compose, systemd](DEPLOY.md)

- [Run a working example](#run-a-working-example)
- [Test the product and simulate traffic](#test-the-product-and-simulate-traffic)
- [Configure a deployment](#configure-a-deployment)
- [Manage the gateway from a terminal](#manage-the-gateway-from-a-terminal)
- [Read-only configuration portal](#read-only-configuration-portal)
- [Go management SDK](#go-management-sdk)
- [Authenticate clients](#authenticate-clients)
- [Route and govern model requests](#route-and-govern-model-requests)
- [Choose upstream credentials](#choose-upstream-credentials)
- [Automatic model selection](#automatic-model-selection)
- [Publish an MCP portal](#publish-an-mcp-portal)
- [Identity and human action review](#identity-and-human-action-review)
- [Analytics and HTTP delivery](#analytics-and-http-delivery)
- [Inspect content and export audit events](#inspect-content-and-export-audit-events)
- [Operate and troubleshoot](#operate-and-troubleshoot)

## Run a working example

From the repository root, use Go 1.27, Make and curl. `jq` is useful for inspecting JSON. The isolated self-test needs no keys or network services:

```sh
make build
./gateway verify --self-test --output json
```

Look for `passed: true` and 18 passing checks. This does **not** test your deployment. To make real requests to a local gateway without vendor accounts, start the bundled test upstreams in terminal A:

```sh
go run ./cmd/fixtures
```

The fixture listener on `:8090` is unauthenticated. Use an isolated development network and stop it after testing. In terminal B, create a fresh deployment. The generated starter has no providers or upstream tools. Adapt the [Compose example](examples/compose.yaml) to local paths and ports without changing the original:

```sh
./gateway init --dir ./demo
sed -e "s|/data/|$PWD/demo/|g" -e 's|http://fixtures:|http://127.0.0.1:|g' \
  examples/compose.yaml > demo/smoke.yaml
./gateway validate --config demo/smoke.yaml
./gateway doctor --config demo/smoke.yaml
./gateway serve --config demo/smoke.yaml
```

In terminal C, define two clients. Keep the admin credential out of applications and agent prompts. These shell functions are for the local demo; use your client's secret store for deployments.

```sh
DATA=http://127.0.0.1:8080
ADMIN=http://127.0.0.1:8081
api() { curl -sS -H "Authorization: Bearer $(cat demo/test.token)" -H 'Content-Type: application/json' -H 'X-Trace-Id: demo-001' "$@"; }
ops() { curl -sS -H "Authorization: Bearer $(cat demo/admin.token)" -H 'Content-Type: application/json' "$@"; }
api "$DATA/v1/models"
api -i "$DATA/v1/chat/completions" -d '{"model":"coder","messages":[{"role":"user","content":"Hello"}]}'
api "$DATA/mcp" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
api "$DATA/mcp" -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_public","arguments":{}}}'
ops "$ADMIN/admin/v1/audit?trace_id=demo-001"
```

The chat and tool both return `verify-ok`. Repeat the chat request within two minutes: `X-Gateway-Cache` changes from `MISS` to `HIT`. The portal exposes `verify_public`, not `verify_private` or `verify_pending`. The audit query shows separate requests under one trace. Use a new trace ID per application workflow. Stop both servers with Ctrl-C.

## Test the product and simulate traffic

Run `make suite` from the repository root with the Go race toolchain installed. This runs `go vet`, uncached package tests with `-race`, a static build, the isolated acceptance checklist and a concurrent traffic run. A failing stage returns a nonzero exit status. No test gateway needs to be running. This does not build containers or call a live provider.

| Stage | Coverage |
|---|---|
| `make test` | Configuration, SQLite migrations, vault, authentication and OAuth, CIDR and mTLS, model adapters, policy and limits, caches, DLP, audit exporters, MCP transports and sessions, sandbox, admin operations and CLI tests. |
| `make verify` | End-to-end checks for model admission, spend denial, fallback, two MCP users, catalog approval, attribution, DLP and audit, streaming TTFT, revocation and recovery. |
| `make traffic` | Overlapping HTTP requests to the real gateway handlers, with synthetic upstreams and an isolated in-memory database. Verifies each response and reports latency. |

To pace a run over roughly eight seconds, use `make traffic REQUESTS=320 CONCURRENCY=8 RPS=40`. The same variables work with `make suite`. To save **only** the traffic JSON, run the binary directly after `make build`:

```sh
./gateway simulate --requests 320 --concurrency 8 --rps 40 --output json > traffic.json
jq '.scenarios[] | select(.failed > 0)' traffic.json
jq '.scenarios | sort_by(.latency_ms.p95) | reverse' traffic.json
```

| Flag | Default | Meaning |
|---|---:|---|
| `--requests` | 160 | 1–10,000 measured client requests. Use a multiple of 19 for even coverage. |
| `--concurrency` | 8 | 1–64 workers, capped at the request count. |
| `--rps` | 0 | Aggregate target starts per second (1–10,000); zero runs as fast as workers allow. Slow requests can reduce achieved throughput. |

Each cycle dispatches 19 scenarios in fixed order. A partial cycle runs only the first scenarios. One cold-cache request must return `MISS` before timing starts. Catalog sync, warm-up, internal upstream attempts and cleanup are not counted as measured requests.

| Order | Scenarios | Expected behavior |
|---|---|---|
| 1–4 | `chat`, `public_tool`, `stream_redaction`, `model_denied` | Valid chat and MCP responses, redaction across SSE deltas, then a model-policy `403`. |
| 5–8 | `cache_hit`, `tool_denied`, `anthropic_translation`, `budget_exhausted` | Warm `HIT`, restricted tool RPC `-32003`, translated Messages response, spend `429`. |
| 9–12 | `filtered_discovery`, `approved_fallback`, `tool_redaction`, `gemini_translation` | User-specific tool list, approved backup after primary failure, sanitized tool text, translated Gemini response. |
| 13–16 | `rate_limited`, `code_mode`, `admin_policy`, `invalid_token` | Token-rate `429`, JavaScript tool execution, allowed admin simulation, `401` OAuth challenge. |
| 17–19 | `auto_model_discovery`, `auto_ranking`, `auto_fallback` | Discover permitted profiles, choose the cheap model and verify fallback under a quality strategy. |

A `403` or `429` counts as success only in its expected scenario. A tool denial must contain the correct JSON-RPC error even though the HTTP status is `200`. `passed` requires a complete run with zero mismatches. `completed` includes failed attempts; `failed` counts unexpected outcomes, not intentional rejections. Each failing scenario includes its first error. A canceled measured run returns a partial report with `canceled: true` and exit status 1. Invalid settings and setup failures are reported on stderr.

`requests_per_second` uses total measured wall time including pacing. Global and per-scenario `latency_ms` use nearest-rank p50, p95 and p99 of client request durations, including response checks and full stream consumption, excluding queue time. These are not TTFT. The local fixture deliberately delays the first stream token and uses synthetic prices and limits. Increase the sample count before comparing percentiles; these measurements do not predict vendor performance.

`simulate` never reads a deployment configuration or accepts a target URL. Its temporary SQLite state is discarded, so `gateway logs` on your normal deployment will not show these requests. Use the working example above for interactive log inspection.

## Configure a deployment

Start with `./gateway init --dir ./deployment`. It writes `gateway.yaml`, `master.key`, `admin.token` and `test.token` with private file permissions and prints paths, not secrets. `--if-missing` accepts an existing valid configuration without rotating its credentials. For a real deployment, replace the starter test identity and review the [multi-provider example](examples/gateway.yaml). Its upstream names, URLs, credentials and prices are examples, not provisioned resources.

The loader accepts one YAML or JSON document, rejects unknown fields and checks the schema before resolving secrets. Use quoted version `"1"`, duration strings (`30s`, `5m`, `24h`) and RFC 3339 expiration timestamps. The following is a complete loopback-only configuration; subsequent YAML examples are **sections to merge**, not additional documents. Do not repeat a top-level key.

```yaml
version: "1"
server:
  listen: 127.0.0.1:8080
  admin_listen: 127.0.0.1:8081
  origin: http://127.0.0.1:8080
storage:
  path: gateway.db
  master_key: ${GATEWAY_MASTER_KEY}
  cache_size: 256
auth:
  tokens:
    - {id: ops, subject: operator, scopes: [admin], secret: '${GATEWAY_ADMIN_TOKEN}'}
    - {id: dev, subject: developer, groups: [engineering], scopes: [ai, mcp], secret: '${GATEWAY_TEST_TOKEN}'}
admin_mcp: {enabled: true}
```

| Setting | Default or behavior |
|---|---|
| `server.listen` | `:8080` on all interfaces. Override for local-only use. |
| `server.admin_listen` | `127.0.0.1:8081`. Non-loopback requires TLS and a configured admin credential. |
| `server.origin` | `http://localhost:8080`. Set the public scheme, host and port exactly; used for OAuth and MCP browser Origin checks. |
| `server.cert_file`, `key_file`, `client_ca`, `require_client_cert` | Certificate and key enable TLS on both listeners. A client CA verifies presented certificates. Requiring certificates also affects health probes and OAuth clients. |
| `storage.path` | Required. `init` writes `gateway.db`. Relative database and TLS paths resolve from the configuration directory. `:memory:` loses state on exit and cannot coordinate separate CLI processes. |
| `storage.master_key` | Required. Standard Base64 encoding of 32 random bytes. Keep the same key for the database lifetime. |
| `storage.cache_size` | 256 hot entries shared by both planes. Zero disables the memory tier, not SQLite caching. |
| `admin_mcp.enabled` | `true`. Turning it off disables HTTP and stdio Admin MCP, not REST. |

**Secret references** must occupy the entire field. `${NAME}` reads a nonempty environment variable; `file:///absolute/path` reads a local file and strips trailing line endings. Supported fields include the master key, token and client secrets, password hashes, OIDC and upstream OAuth client secrets, provider API keys, MCP credentials and export header values. This is not general string interpolation. Moving an initialized directory requires updating its absolute file references.

SQLite holds hashed gateway credentials, OAuth state, encrypted provider and upstream OAuth credentials, spend reservations, the catalog, cached responses and audit history. AES-256-GCM protects vault entries, **not the whole database**. Restrict database and backup access. Use a consistent SQLite backup or stop the service before copying the database and its WAL state. Store the matching key separately. A different master key is not a rotation procedure.

### Apply changes

```sh
CFG=deployment/gateway.yaml
./gateway validate --config "$CFG"
./gateway doctor --config "$CFG"
./gateway apply --config "$CFG"
```

`validate` checks local configuration and CEL expressions. `doctor` checks SQLite integrity, vault compatibility, configured OIDC signing keys, static-key preset model lists and MCP discovery using a disposable catalog. It does not perform paid inference or prove that every user has an upstream OAuth grant. It can contact upstreams and launch configured stdio programs; only load trusted files.

`serve` reads the file at startup. Editing it alone does not reload a running instance. `apply` reconciles managed tokens and catalog settings and publishes a fingerprint to SQLite. The server polls once per second, rereads the file, drains listeners and restarts them. Clients should reconnect and initialize new sessions. Use the same file, resolved secrets and database for both processes. A fingerprint mismatch stops the server rather than serving stale policy. Restart for database moves or changed process environment. If apply fails, inspect tokens and catalog before retrying: reconciliation is not a single transaction across all subsystems.

## Manage the gateway from a terminal

Use the current source build for both the CLI and server. The v0.0.1 release predates these interfaces. `gateway commands` lists available terminal operations, arguments, flag types and required flags in JSON. `gateway config schema` emits the full JSON Schema without a configuration file. CLI output goes to stdout, command errors to stderr, exit code 1 on failure. Inspect `allowed`, `passed` or `written` in the result rather than equating a completed query with approval.

### Inspect the right source

| Question | Command | What it reads |
|---|---|---|
| What would this file load? | `gateway config show [section] --config PATH` | Validated local YAML/JSON with defaults, preset expansion and secret presence, not raw values. Needs local access to the referenced secrets. |
| What is the process using? | `gateway admin config [section]` | Snapshot taken by the running gateway at startup or reload. No local deployment files required. |
| What is currently approved? | `gateway admin config catalog` | Current discovery metadata and status, not just declarative tool settings. Identity and action approvals still apply. |
| What can Admin MCP do? | `gateway admin discover` | Live `tools/list` and input schemas. Requires admin and enabled Admin MCP. |

Omit `section` for the full view. Choose `ai_gateway`, `mcp_portal`, `auth`, `server`, `storage`, `dlp`, `telemetry`, `admin_mcp` or `version`; `catalog` is live only. Use `jq` for nested inspection. The reader sees identifiers, group and policy selectors, model names, hosts and other operational metadata. Treat these as sensitive and upstream labels as untrusted. Omitted information includes credential values, local file paths, header contents, URL paths and queries, subprocess arguments, raw CEL and DLP patterns. Resource identifiers in the live catalog are redacted. The snapshot is **not** a backup or a valid replacement for `gateway.yaml`.

### Preview, write, then apply

For an initialized deployment using the current binary, run from the checkout in an operator terminal. A service using an older binary must be upgraded and restarted first. This example enables the viewer without changing the analytics setting.

```sh
CFG=./deployment/gateway.yaml
export GATEWAY_ADMIN_TOKEN_FILE=./deployment/admin.token
./gateway config show telemetry --config "$CFG"
printf '%s\n' '{"telemetry":{"config_portal":true}}' > ./deployment/viewer-patch.json
./gateway config patch --config "$CFG" --input ./deployment/viewer-patch.json
# Review the redacted result. After approval:
./gateway config patch --config "$CFG" --input ./deployment/viewer-patch.json --write
./gateway doctor --config "$CFG"
./gateway apply --config "$CFG"
```

`patch` accepts a JSON Merge Patch object (file or `--input -`, up to 4 MiB). Objects merge, `null` deletes a field and arrays replace **the entire list**. Do not copy redacted output into a patch. Use `${NAME}` or `file:///absolute/path` references for any new credentials. Preview validates without replacing the file and returns `written:false`. `--write` validates again and atomically replaces a regular file, rejecting YAML aliases, merges and detected concurrent edits. Use the file owner's account, check service permissions after replacement and back up the original before applying changes. A dry run still needs write access to the directory to stage validation. Editing the local file does not authorize changing a remote server. Use the same database and environment as `serve` for `apply`; it drains sessions. Never give an untrusted agent write access to this file: it controls network destinations and subprocesses.

### Read-only configuration portal

With `telemetry.config_portal: true`, open `http://127.0.0.1:8081/admin/config/` on the private admin listener. The UI is disabled by default and independent of `telemetry.dashboard`. The public shell contains no configuration. All data comes from authenticated `GET /admin/v1/config` (optionally `?section=ai_gateway`). No web edits or config uploads exist. Use HTTPS or loopback; keep the listener private.

Issue a reader token from the operator terminal after the gateway is running. The CLI writes the secret once to a **new** private file (0600) and prints only its ID and file path. It refuses to overwrite an existing file. If the connection fails mid-issuance, inspect the inventory before retrying.

```sh
printf '%s\n' '{"subject":"settings-reviewer","scopes":["config:read"]}' | \
  ./gateway admin tokens issue --input - --secret-out ./deployment/reader.token
./gateway admin config ai_gateway --token-file ./deployment/reader.token | jq '.routes'
./gateway admin config catalog --token-file ./deployment/reader.token | jq 'map(select(.status == "disabled"))'
```

Supply the reader credential privately to the operator. On macOS, `pbcopy < ./deployment/reader.token` copies it without printing it. Search across settings, expand entries or switch to the JSON view. **Refresh** checks the server again; **Disconnect** clears the token and the visible data. The browser stores no token in URLs, cookies or local storage. The `config:read` scope alone authorizes only the configuration GET on the admin listener. It cannot call Admin MCP, analytics, logs, token inventory, inference, catalog mutations or tools. Admin tokens can also read configuration but still have full privileges. A reader must not have access to an admin token, the source configuration or its secret files.

### Operate the running instance

`--admin-url` or `GATEWAY_ADMIN_URL` selects the admin origin (default `http://127.0.0.1:8081`). Non-loopback addresses require HTTPS. Redirects are refused. Authenticate via `--token-file`, `GATEWAY_ADMIN_TOKEN_FILE` or `GATEWAY_ADMIN_TOKEN` in that order. Use a dedicated operator credential only where necessary. The admin listener and local `--config` are independent. CLI requests are bounded at 1 MiB, responses at 32 MiB. JSON input comes from `--input PATH` or `--input -` for stdin.

| `gateway admin` command | Behavior |
|---|---|
| `health`, `metrics` | Check admin health or retrieve Prometheus text in the JSON `prometheus` field. |
| `discover`, `doctor`, `verify` | Use Admin MCP for live schemas, preflight (can contact upstreams) or isolated acceptance on the server. |
| `catalog list`, `catalog sync` | Read full untrusted schemas or contact upstream servers to update discovery. |
| `catalog status --input -` | Set one reviewed entry with `portal`, `server`, `kind`, raw `name` and `status`. This does not approve a specific write. |
| `tokens list`, `tokens issue --input - --secret-out PATH`, `tokens revoke ID` | Inventory managed and dynamically issued keys, mint one or revoke by ID. Never print the saved secret. |
| `simulate --input -` | Evaluate AI or MCP policy without executing. Not the standalone `gateway simulate` traffic generator. |
| `analytics [--input -]`, `audit` | Summarize usage and delivery health or retrieve metadata. Audit flags: `--trace-id`, `--plane`, `--status`, `--identity`, `--since` (RFC 3339), `--limit`, `--after-id`. |

```sh
./gateway admin health
./gateway admin tokens list
printf '%s\n' '{"plane":"mcp","subject":"developer","portal":"default"}' | ./gateway admin simulate --input -
printf '%s\n' '{"group_by":"tool","plane":"mcp_portal"}' | ./gateway admin analytics --input -
```

The Admin MCP equivalents `config_inspect` (optional `section`) and `token_list` work over the existing admin-only transport, including trusted local stdio. `config_inspect` on stdio reflects the file loaded by that process; use the running instance over HTTP to detect drift.

### Go management SDK

The [public `sdk` package](sdk) uses only the Go standard library. Import `github.com/pablocaminog/agentgw/sdk` from a revision with the new commands. Pass the origin, a bearer token and an optional trusted `http.RoundTripper` for custom TLS. Use context deadlines. API responses use `json.RawMessage` matching the [OpenAPI contract](api/openapi.yaml); `Metrics` returns text and `Issue` returns the ID and secret separately. Never log either the client or the secret. Non-2xx failures expose `*sdk.HTTPError` with the status, not the response body.

```go
client, err := sdk.New(os.Getenv("GATEWAY_ADMIN_URL"), os.Getenv("GATEWAY_ADMIN_TOKEN"), nil)
if err != nil { return err }
settings, err := client.Config(ctx, "mcp_portal")
if err != nil { return err }
var portal struct { Servers map[string]json.RawMessage `json:"servers"` }
if err := json.Unmarshal(settings, &portal); err != nil { return err }
fmt.Printf("%d configured MCP servers\n", len(portal.Servers))
```

Use `Health`, `Metrics`, `Catalog`, `Sync`, `SetStatus`, `Tokens`, `Issue`, `Revoke`, `Simulate`, `Analytics`, `Audit`, `Discover`, `Doctor` and `Verify` for the corresponding operator actions. SDK methods perform no implicit retries of mutations.

## Authenticate clients

Gateway credentials establish a subject, groups, token ID, scopes and client IP. Caller-supplied identity headers such as `X-User-Id` do not grant access. Scopes are independent: `ai` for inference, `mcp` for the portal and `admin` for control operations. **Admin does not imply data access.** A scope permits entry to a plane, not every operation on it.

| Client | Credential sent to the gateway |
|---|---|
| OpenAI-compatible SDK, MCP or OAuth client | `Authorization: Bearer <gateway token or verified JWT>` |
| Anthropic or Gemini SDK | `x-api-key` or `x-goog-api-key` with a gateway token. Gemini `?key=` requires `auth.allow_query_key: true`; avoid URL secrets. |
| Provider-native passthrough | `cf-aig-authorization: Bearer <gateway token>` takes precedence over other credentials. See upstream credentials below. |
| Automation | Both `X-Service-Client-Id` and `X-Service-Client-Secret`, or both `CF-Access-Client-Id` and `CF-Access-Client-Secret`. |
| External identity | Bearer JWT or `Cf-Access-Jwt-Assertion` signed by the configured issuer. |

For a service credential add this entry to `auth.tokens`:

```yaml
- id: build-runner
  method: service_token
  client_id: ci
  secret: ${CI_GATEWAY_SECRET}
  subject: build-bot
  groups: [engineering]
  scopes: [ai]
  allowed_cidrs: [10.20.0.0/16]
  expires_at: '2027-06-01T00:00:00Z'
```

`allowed_cidrs` restricts an otherwise valid key. `auth.ip_keys` instead authenticates by network alone, using entries such as `{match: 10.20.0.0/16, subject: sandbox, scopes: [mcp]}`. Leave it empty outside controlled networks. Only list sanitizing proxy CIDRs in `auth.trusted_proxies`; otherwise forwarded IP headers are ignored. `auth.mtls` uses the same binding shape with a verified SAN, CN or `sha256:` certificate fingerprint as `match`. Use narrowly scoped identities and avoid overlapping bindings.

### OAuth and external identity

Discovery is public at `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`. A missing credential returns a Bearer challenge pointing to resource metadata. Choose the flow by client:

| Use case | How to connect |
|---|---|
| Interactive agent | Register a redirect URI via `POST /oauth/register` or provision `auth.clients`. Use `/oauth/authorize` with `response_type=code`, exact redirect URI, state and PKCE `S256`. Exchange the code and verifier at `POST /oauth/token`. |
| Headless terminal | Request a code at `POST /oauth/device/code`, open `/oauth/device`, confirm the matching code and poll `/oauth/token` at the advertised interval using `urn:ietf:params:oauth:grant-type:device_code`. |
| Machine client | Configure a confidential client with `client_credentials`; authenticate at `/oauth/token` using HTTP Basic and form fields `grant_type=client_credentials&scope=ai`. Dynamic registration cannot grant machine or admin access. |
| Token lifecycle | Use the new refresh token after each rotation. Use `POST /oauth/introspect` and `POST /oauth/revoke` for OAuth grants, not the admin API-key endpoint. |

The starter has no interactive login method. Add local users with **bcrypt hashes**, or configure OIDC federation. Example fields under `auth`:

```yaml
users:
  - {subject: developer, password_hash: '${DEV_BCRYPT_HASH}', groups: [engineering], scopes: [ai, mcp]}
clients:
  - {id: build-client, subject: build-bot, secret: '${BUILD_CLIENT_SECRET}', grant_types: [client_credentials], scopes: [ai]}
oidc:
  issuer: https://id.example.org
  audience: gateway-api
  client_id: gateway-web
  client_secret: ${OIDC_CLIENT_SECRET}
  redirect_url: https://gateway.example.org/oauth/oidc/callback
  scopes: [profile, email, mcp]
```

For JWT verification alone set `issuer` and `audience`; optionally set `jwks_url` instead of discovering signing keys. For browser federation register the callback with the IdP and set `server.origin` accordingly. The verifier reads `sub`, `groups`, `email`, `jti`, `scope` and `scp`. Only `ai` and `mcp` are accepted from external identities. Configured OIDC scopes supply defaults when the token contains no scopes; a token carrying only unrelated scopes does not gain access.

### Multiple identity providers and workload assertions

Use either the legacy `auth.oidc` object or `auth.idps`, not both. See [enterprise-auth.yaml](examples/enterprise-auth.yaml). Each list entry needs a unique issuer and name (defaults to the preset or issuer). `preset: okta` requires the exact tenant authorization-server issuer. `preset: google_workspace` defaults to `https://accounts.google.com`. Configure `audience` for API tokens, or use `client_id` as its default. Trusted signing keys come from that issuer's `jwks_url` or discovery. An unknown issuer cannot trigger discovery. Each entry with a `client_id` adds a browser login option. Register the public `/oauth/oidc/callback` URI with each identity provider.

`groups_claim` selects a JSON array of group names and `email_claim` a string; defaults are `groups` and `email`. `hosted_domain` compares the signed `hd` claim, not the email suffix. Google Workspace does not automatically include directory group membership. List identities use `base64url(issuer):sub` (unpadded) and qualify token IDs the same way to isolate personal credentials and policy. Legacy `auth.oidc` preserves plain subjects. When migrating, update subject selectors and reauthorize personal grants.

For headless OAuth, add `workloads` to the trusted issuer. Each mapping has a unique `client_id`, exact IdP `external_subject`, gateway `subject`, local `groups` and allowed `scopes`. Do not duplicate that client in `auth.clients`. The JWT must be signed, unexpired and include a unique `jti` and the exact public gateway token endpoint as `aud`. Replay is rejected. Claims cannot elevate the mapping. Submit a form-encoded POST to `/oauth/token` using one of these profiles:

| Profile | Fields in addition to `client_id` and optional `scope` |
|---|---|
| JWT bearer grant | `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and `assertion` containing the signed JWT |
| JWT client authentication | `grant_type=client_credentials`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, and `client_assertion`. JWT `sub` must also match `client_id`. |

The returned gateway access token has no refresh token. Ordinary `client_credentials` with client secrets remains available for separately provisioned clients.

## Route and govern model requests

Point the SDK at the gateway rather than the vendor. For the demo, set the OpenAI base URL to `http://127.0.0.1:8080/v1`, use the test token as API key and choose `coder`. Anthropic and Gemini clients should use the server origin and their native request format.

| Client wire format | Routes |
|---|---|
| OpenAI | `GET /v1/models`; `POST /v1/chat/completions`, `/v1/responses`, `/v1/embeddings` |
| Anthropic | `POST /v1/messages` |
| Gemini | `GET /v1beta/models` or `/v1beta/models/{model}`; `POST /v1beta/models/{model}:generateContent`, `:streamGenerateContent`, `:countTokens`, `:embedContent`, `:batchEmbedContents` |

Prefix calls with `/gw/{id}/openai`, `/gw/{id}/anthropic` or `/gw/{id}/google-ai-studio` to identify a gateway, for example `/gw/team-a/openai/v1/chat/completions`. The prefix selects the client format, not an upstream permission. A route's `gateways: [team-a]` restricts that alias to matching prefixed requests. A path ID is not proof of identity.

```yaml
ai_gateway:
  providers:
    primary: {type: openai, base_url: 'https://api.openai.com', auth_mode: byok, api_key: '${OPENAI_API_KEY}'}
    backup: {type: anthropic, base_url: 'https://api.anthropic.com', auth_mode: byok, api_key: '${ANTHROPIC_API_KEY}'}
  routes:
    coder:
      targets:
        - {provider: primary, model: gpt-4.1, priority: 0, weight: 1}
        - {provider: backup, model: claude-sonnet-4-5, priority: 1}
      retries: 1
      cache_ttl: 2m
  policies:
    - id: engineering
      groups: [engineering]
      providers: [primary, backup]
      models: [coder]
      rpm: 30
      tpm: 100000
      budget_usd: 50
      window: 24h
      alerts: [0.8, 0.95]
  pricing:
    primary/gpt-4.1: {input: 2, output: 8}
    backup/claude-sonnet-4-5: {input: 3, output: 15}
```

Prices are illustrative USD per million tokens. Replace them with your contract rates. Provider names are local IDs; `type` is `openai`, `anthropic` or `gemini`. Set `base_url` to the upstream API root, without credentials, query or fragment.

**Upstream credentials:** `byok` loads `api_key` into the vault. `standard` uses the configured key directly if present and supports local unauthenticated servers. `passthrough` requires a distinct `X-Gateway-Upstream-Key`, or a native provider key when `cf-aig-authorization` authenticates the gateway request. Never send the gateway token as the upstream key.

### How a request is decided

1. Resolve the alias, explicit `provider/model` or unambiguous native provider. The model list shows accessible configured aliases, not every remote model. Configure policy even if aliases are your intended entry point.
2. Evaluate each candidate. With no AI policies, authenticated `ai` callers may use configured providers. Once any policy exists, unmatched requests receive `403`. Nonempty `subjects`, `groups`, `tokens`, `providers` and `models` selectors must all match; lists use exact alternatives. `tokens` means token IDs. `models` matches alias **or** resolved model. First matching policy wins.
3. Prefer lower `priority`, then choose by relative `weight` within that tier. Fallback stays within the selected policy ID. Retries use backoff and jitter for transport failures, `429` and `5xx`. Unsupported conversions can skip a candidate. Native and translated conversational responses support SSE; not all vendor-specific content translates. Model metadata and token counting require Gemini; embedding conversion is limited to compatible OpenAI/Gemini text inputs.
4. Inspect content and check the exact response cache. Enable it with a positive route `cache_ttl`. Streaming bypasses the cache. `Cache-Control: no-cache` bypasses it; `X-Gateway-Cache-TTL` may shorten, not extend, the configured lifetime. A hit still requires authorization and inspection and records zero new model cost. No semantic index is enabled by YAML.
5. On a miss, reserve rate and spend capacity before upstream I/O. `rpm` and `tpm` use the last minute; `budget_usd` uses a fixed epoch-aligned window (default 24 hours). Zero disables that limit. Callers sharing a policy ID share limits. A missing price on a budgeted candidate fails closed. Set an explicit output limit: without one the estimate uses 4,096 output tokens. Reported usage settles the reservation; estimates are not a guarantee against billing overruns. Optional policy `webhook` receives threshold alerts once per window.

Inspect `X-Gateway-Requested-Model`, `X-Gateway-Provider`, `X-Gateway-Model`, `X-Gateway-Fallback-Chain` and `X-Gateway-Cache` to see what served a request. For streaming chat, send `"stream":true` and use `curl -N`.

### Set up a provider preset

Run `./gateway provider list` to check which default key variables are populated, without revealing values. For an existing deployment, set `CFG=./deployment/gateway.yaml`, then choose the relevant command:

```sh
./gateway provider add openai --config "$CFG" --name primary --route assistant --model gpt-4.1
./gateway provider add cloudflare --config "$CFG" --account-id "$CF_ACCOUNT_ID" --gateway-id default
./gateway provider add bedrock --config "$CFG" --region us-east-1
./gateway validate --config "$CFG"
```

`--key-env NAME` writes an explicit `${NAME}` reference and requires that variable to be set. Without this flag, missing implicit keys allow staging a preset but do not permit authenticated inference. The CLI does not grant policy access or reload a running gateway. Review the changes before `apply`.

| Preset | Default API root | Key environment variable |
|---|---|---|
| `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| `anthropic` | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta` | `GEMINI_API_KEY` |
| `xai` | `https://api.x.ai/v1` | `XAI_API_KEY` |
| `deepseek` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| `vercel` | `https://ai-gateway.vercel.sh/v1` | `AI_GATEWAY_API_KEY` |
| `cloudflare` | `https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1` | `CLOUDFLARE_API_TOKEN` |
| `bedrock` | `https://bedrock-runtime.{region}.amazonaws.com/openai/v1` | `AWS_BEARER_TOKEN_BEDROCK` |

Explicit fields override defaults. Only use trusted API roots: credentials go there. Cloudflare sends `cf-aig-gateway-id` when configured; `@cf/` models require it. Bedrock short-term keys last at most 12 hours. Rotate and reload, or use SigV4. `doctor` treats 404/405/501 on model lists as unsupported and skips dynamic credentials.

## Choose upstream credentials

Gateway authentication and provider authentication are separate. Define each entry under `ai_gateway.providers`. Use a [preset](README.md#provider-presets) or supply `type` and `base_url`. Keep an existing `auth_mode` **or** use `auth.mode`, never both. Paths in `auth` resolve from the configuration directory. Only trust configuration from operators: it can set outbound endpoints, file sources and signing roles.

| `auth.mode` | Source and behavior |
|---|---|
| `api_key` | Provider `api_key` or populated default preset environment variable. Legacy `auth_mode: byok` uses the vault instead. |
| `passthrough` | Caller supplies a distinct native key via `X-Gateway-Upstream-Key`. OAuth-like `at_` values and JWT-shaped strings are rejected here. |
| `oauth_passthrough` | Caller supplies a signed access token in `X-Gateway-Upstream-Token` (or configured `subject_token_header`). Set exact `issuer`, `audience`, required `scopes`, optionally `jwks_url`. Only verified tokens are sent as Bearer credentials. |
| `per_user_oauth` | `auth.oauth` holds `client_id`, optional `client_secret`, `auth_url`, `token_url`, `callback_url`, `scopes`. Each subject authorizes independently. Do not supply a shared key as a fallback. |
| `aws_sigv4` | Use `preset: bedrock` with `region`. The AWS default chain supplies credentials; optional `auth.role_arn` assumes another role. Requests are signed for service `bedrock`. |
| `gcp_adc` | Use Google Application Default Credentials (including metadata) or set `credentials_file` to a trusted service-account or external-account configuration. The default scope is `https://www.googleapis.com/auth/cloud-platform`. The destination must accept Google Bearer tokens. |
| `oidc_exchange` | Exchange an external assertion for a short-lived credential. Configure exactly one of `subject_token_env` (environment variable name), `subject_token_file` or `subject_token_header` (dedicated X- header). Use an issuer-approved identity binding at the exchange server. |
| `vercel_oidc` | Validate the deployment JWT against `issuer` and `audience` before using it directly. Default source: `VERCEL_OIDC_TOKEN`, then `X-Vercel-OIDC-Token`. See [Vercel AI Gateway authentication](https://vercel.com/docs/ai-gateway/authentication-and-byok/oidc). |
| `mtls` | HTTPS provider using `cert_file` and `key_file`. Optional `ca_file` pins the trust bundle for this upstream only. Independent of inbound client certificates. |

**Exchange settings:** each example below describes fields inside `auth` in addition to `mode: oidc_exchange` and one assertion source. Never put an assertion or secret in `exchange_params`.

| Destination | Required binding |
|---|---|
| Bedrock | `role_arn` and provider region, via STS `AssumeRoleWithWebIdentity`. |
| Gemini protocol | `audience` set to the Google workload identity provider resource. Uses Google STS; optional `scopes`. |
| [OpenAI](https://developers.openai.com/api/reference/workload-identity-federation) | `exchange_params` with `identity_provider_id` and `service_account_id`. |
| [Anthropic](https://platform.claude.com/docs/en/manage-claude/wif-reference) | `exchange_params` with `federation_rule_id` and `organization_id`. |
| [OpenRouter](https://openrouter.ai/docs/api/api-reference/oauth/exchange-a-workload-identity-token) | `exchange_params` with `federation_policy_id` or `resource`. |
| [Vercel built-in apps](https://vercel.com/docs/oidc/policies) | `client_id` and `exchange_params.team_id_or_slug`. Not a general AI Gateway client ID; for direct AI Gateway calls choose `vercel_oidc`. |
| Other OpenAI-compatible broker | `token_url` for RFC 8693; optional `audience`, `scopes`, `client_id`, `client_secret`. |

An access token sent as the gateway `Authorization` header is not automatically the upstream credential. Choose an explicit mechanism above. Keep audience, issuer and minimum scopes specific to the provider. Use HTTPS outside loopback. Audit `upstream_auth_mode` and `upstream_identity` to distinguish subject-scoped and deployment credentials. Do not log assertions or token responses.

For AI `per_user_oauth`, register `/oauth/ai/{provider}/callback`. Begin with an `ai`-authenticated GET to `/oauth/ai/{provider}/authorize` in a browser that preserves the flow cookie. Grants are separate from MCP grants, including for identically named servers and providers.

## Automatic model selection

Enable `ai_gateway.auto.enabled` and declare `ai_gateway.models` keyed by **provider ID / concrete model**. Only the first slash separates them. See [the complete example](examples/auto-routing.yaml) for local Ollama plus cloud targets. Its environment references are mandatory. Verify model capabilities and pricing against your deployment; they are not discovered from the vendor. Mark each capability explicitly: `vision`, `audio`, `tools`, `json_schema`, `stream`. Use a positive `context_window` and quality ratings from 0 to 1 by tier. Set explicit zero prices for free models in budgeted policies.

Send `"model":"auto"` in an OpenAI or Anthropic request, or call `/v1beta/models/auto:cheap:generateContent` for Gemini. Enabled routing reserves `auto` and the `auto:` namespace. `GET /v1/models` shows aliases visible to the caller under policy, not a promise that every request fits. Non-auto aliases still use priority and weighted ordering.

| Requested model | Optional `X-AGW-Auto-Strategy` equivalent | Preference |
|---|---|---|
| `auto` | Omit | `default_profile`, normally `balanced` |
| `auto:cheap` | `cost` | Estimated input and maximum output price |
| `auto:fast` | `latency` | Recent first-token latency |
| `auto:best` | `quality` | Operator quality score for this task |
| `auto:local` | `local_first` | Bonus for `local: true`; **not a data residency guarantee** |

The header overrides the scoring profile, not the requested alias used for policy. To forbid cloud fallback, restrict the provider allowlist or tier pools. The client does not control `quality`, `cost`, `latency`, `error` or `local_first` weights. Setting a custom profile replaces its weights rather than merging individual defaults.

1. Inspect the request and classify it as `extract`, `vision`, `code`, `reasoning`, `long_context`, `simple` or `general`. A missing tier falls back to the `general` pool, then the sorted catalog. By default this uses no classifier service.
2. Filter by policy, operation, required capabilities, estimated input plus requested output limit, health cooldown and available budget. Unknown pricing cannot qualify for a budgeted route. `403 model_access_denied` means no policy match; `422 auto_no_eligible_model` includes rejection reasons for allowed candidates. Check `context_window` and the default 4,096 output allowance first. Missing required prices can yield `503 pricing_unavailable`.
3. Rank eligible models by quality minus normalized cost, latency and error penalties, plus any locality bonus. Recent samples contribute 20% of the moving average. Three consecutive failures trigger a 30-second cooldown by default. Startup replays up to 1,000 AI audit events. At `budget_downgrade_at` (default 0.8), cost weighs more. The admission reservation still enforces the cap, including concurrent usage.
4. Try the ranked targets within one policy. Set `auto.retries` and `auto.cache_ttl` separately from static routes. A committed stream never switches providers. Inspect `X-AGW-Resolved-Provider`, `X-AGW-Resolved-Model`, `X-AGW-Route-Reason` and `X-Gateway-Fallback-Chain`. Audit events add `auto_tier`, `auto_profile`, `auto_candidates`, `estimated_cost_usd` and `estimated_savings_usd` relative to the best-quality candidate; estimates are not actual billed cost.

Optional `auto.classifier` runs only for ambiguous general requests, using a permitted `local: true` model on a loopback OpenAI-compatible `standard` provider. Enable it only if inspected prompt text may be sent there. Default timeout 75 ms, maximum 100 ms. Timeouts, errors and unknown labels preserve the heuristic tier.

```sh
./gateway route explain --config examples/auto-routing.yaml --model auto --request request.json \
  --subject developer --strategy quality --endpoint /v1/chat/completions
```

Use `--request -` for stdin and `--groups` or `--token-id` to simulate selectors. The first ranked `candidates` entry is the proposed choice. This is not authorization: no live credential validation, network classifier, DLP webhook, upstream call or budget reservation occurs. It reads persisted audit and budget state, not the serving process's live counters. A changing health window, translation, missing credentials or an upstream error can change the eventual provider.

## Publish an MCP portal

Use `POST /mcp` for the `default` portal or `/portals/{id}/mcp` for a named portal. A Streamable HTTP client initializes the connection, retains `Mcp-Session-Id`, sends `notifications/initialized`, then uses JSON-RPC. `GET` opens session SSE and `DELETE` closes the session. Legacy clients connect to `/sse` or `/portals/{id}/sse` and post to the announced message URL. Authenticate every request.

```yaml
mcp_portal:
  sync_interval: 5m
  portals:
    default: {servers: [docs], code_mode: offer, timeout: 3s, max_calls: 8}
  servers:
    docs:
      transport: streamable_http
      url: https://docs.example.org/mcp
      auth_mode: service_token
      credential: ${DOCS_TOKEN}
      upstream_identity: docs-reader
      default_disabled: true
      tools:
        read: {alias: read_doc, status: approved, read_only: true, cache_ttl: 30s}
  policies:
    - groups: [engineering]
      portals: [default]
      servers: [docs]
      tools: [read]
      expression: 'args.path.startsWith("/workspace/")'
```

This example assumes a reviewed upstream `read` tool. Clients call `read_doc`, but policy and catalog changes use the **raw name** `read`. A CEL predicate checks arguments on invocation, not discovery. A listed tool can therefore reject a particular call. A failed predicate does not fall through to a broader rule. With no portal policies, callers with `mcp` scope still need catalog approval.

### Upstream connections

- `streamable_http` and legacy `sse` use `url` and optionally `proxy`. `auth_mode: none` sends no credential. `service_token` and `admin_credential` use a shared configured credential. Set `upstream_identity` so audit events distinguish the upstream account from the calling subject.
- `stdio` runs a managed local process. Set `command`, `args` and a minimal `env_allowlist`, for example `{transport: stdio, command: /opt/tools/docs-server, args: [--stdio], env_allowlist: [LANG]}`. HTTP credentials are not supported for stdio. The process runs with the gateway OS user's permissions; environment filtering is not process isolation.
- For per-user access replace the shared server credentials with the following fields. Register the exact callback with the upstream authorization server:

```yaml
auth_mode: per_user_oauth
require_per_user: true
oauth:
  client_id: gateway-docs
  client_secret: ${DOCS_OAUTH_SECRET}
  auth_url: https://id.example.org/authorize
  token_url: https://id.example.org/token
  callback_url: https://gateway.example.org/oauth/mcp/docs/callback
  scopes: [docs.read]
```

A missing grant returns an authorization error with `login_url`. Start the flow with an `mcp`-authenticated GET to `/oauth/mcp/docs/authorize` in a browser context that retains the binding cookie through the redirect. The callback stores encrypted credentials for the subject and server; the broker refreshes expiring grants. Background discovery cannot impersonate users. Initial discovery may require an authorized user's grant. `require_per_user` prevents substituting shared credentials.

### Review and approve a tool

Discovery stores tools, prompts and resources (including `skill://` URIs) in SQLite. New items default to `disabled`; `default_disabled: false` opts into automatic approval. Review names, schema hashes and input schemas before approving. Collisions can change exposed aliases; use the returned catalog and `tools/list`, not guessed names.

Using the demo's `ops` helper:

```sh
ops -X POST "$ADMIN/admin/v1/catalog/sync"
ops "$ADMIN/admin/v1/catalog"
ops "$ADMIN/admin/v1/catalog/status" -d '{"portal":"default","server":"verify","kind":"tools","name":"verify_pending","status":"approved"}'
api "$DATA/mcp" -d '{"jsonrpc":"2.0","id":3,"method":"tools/list"}'
ops "$ADMIN/admin/v1/catalog/status" -d '{"portal":"default","server":"verify","kind":"tools","name":"verify_pending","status":"disabled"}'
```

Use `kind` of `tools`, `prompts` or `resources`; statuses are `approved`, `disabled` and `blocked`. Only approved, policy-allowed entries appear and execute. A changed approved schema returns to the server default on periodic sync. Explicit tool status in configuration is applied on first sync of a runtime or new discovery, so update the file too when changing a declarative approval. Discovery refresh defaults to five minutes; `sync_interval: 0s` disables periodic refresh.

Tool-result caching requires both `read_only: true` and a positive `cache_ttl`. The operator is responsible for confirming read-only behavior. Keys include portal, server, tool, schema, authentication mode, upstream identity and arguments. Per-user OAuth results are separated by subject. Shared credentials can produce shared cache hits; do not use them for user-private results.

### Identity and human action review

[governance.yaml](examples/governance.yaml) combines three independent controls. First, verify the caller and `mcp` scope. Then require every configured `identity` rule along the portal → server → raw tool path, in addition to ordinary policy, catalog status and CEL. Finally, require permission to perform this individual action. Changing a catalog status to `approved` does **not** approve a write.

`identity` supports `subjects`, `groups`, `tokens` (IDs only), `issuers` (exact signed `iss`) and `auth_methods` (e.g. `api_key`, `service_token`, `oidc_jwt`, `oauth2`, `mtls`). Entries within a list are alternatives. Every populated list must match. Absent rules add no restriction. A local API key cannot satisfy an issuer restriction. Use the qualified identity from the audit event for multi-IdP contacts. The portal guard runs before session access; denied entries are hidden from discovery and rechecked on every call, including Code Mode. `policy_simulate` accepts `issuer` and can check just `portal`, `portal` plus `server`, or all three with `tool` and `arguments`. It never sends mail or grants approval.

```yaml
mcp_portal:
  approvals:
    ttl: 10m
    contacts: {alice: alice@example.org}
    smtp: {addr: 'smtp.example.org:587', from: reviews@example.org, username: reviews@example.org, password: '${SMTP_PASSWORD}'}
  portals:
    default:
      servers: [docs]
      identity: {groups: [engineering]}
  servers:
    docs:
      transport: streamable_http
      url: https://docs.example.org/mcp
      identity: {auth_methods: [api_key], tokens: [alice-dev]}
      tools:
        read: {status: approved, read_only: true, approval: {mode: auto}}
        write: {status: approved, identity: {subjects: [alice]}, approval: {mode: self}}
        delete: {status: approved, approval: {mode: third_party, email: manager@example.org}}
```

For every invocation on a server (tools, prompts and resource reads), place `approval: {mode: third_party, email: manager@example.org}` directly under that server instead. Discovery is not an action. A server-level human rule cannot be weakened or redirected at tool level. When no human rule applies, `auto` is the default; this does not enable disabled catalog entries.

1. **Request:** after identity, catalog, CEL and DLP checks, the gateway resolves `self` to the configured subject contact or `third_party` to the designated different address. Both modes require a trusted subject contact. Missing contacts, matching requester/reviewer mailboxes or delivery failure do not authorize the call. Use separate controlled mailboxes; aliases or shared inboxes are not proof of independent people.
2. **Review:** RPC `-32008` returns `approval_id`, `mode` and `state` under `error.data`, never the link. The reviewer opens the emailed link at `server.origin/approvals/review`, checks requester, destination and exact post-inspection arguments and selects **Approve once** or **Deny**. Opening the page does not execute or approve anything. This is mailbox-based authorization, not another login. Protect links like credentials, suppress query strings in proxy logs and keep agents out of reviewer mailboxes. Never put secrets in tool arguments. An email link holder can view those arguments even with audit payloads disabled.
3. **Retry:** after human confirmation the same caller retries the exact action. Current policies still apply. Approval is consumed atomically before execution, not after success. No cached response substitutes for a reviewed action. A change to caller, credential ID, issuer, roles, portal, upstream, tool, schema or inspected arguments needs a new approval. Identical pending retries reuse the request. `-32009` means denied; `-32010` means unavailable. Stop rather than retrying in a loop. For Code Mode, isolate a write in a single call; rerunning a multi-action script may repeat earlier effects.
4. **Expiry:** default 10 minutes, maximum one hour. Denials hold until expiry. Pending reviews and unused authorizations live in memory and are invalidated by restart or reload. No action runs in the background. Use `approval_id` across initial request, `approval/decision` and retry to investigate. Review counts in analytics are historical events, not a live inbox.

Set the exact external `server.origin` using HTTPS (HTTP only for loopback). SMTP requires verified STARTTLS or `implicit_tls: true` for direct TLS. The sole plaintext exception is an unauthenticated local preview on a literal loopback IP without STARTTLS. The alert contains the link, not the proposed arguments. Neither the reviewer address nor link belongs in agent logs.

### Code Mode

| `code_mode` | Exposed tool interface |
|---|---|
| `disabled` or omitted | Individual approved tools |
| `offer` | Individual tools unless `X-MCP-Code-Mode: true` |
| `default` | Code Mode unless `X-MCP-Code-Mode: false` |
| `required` | Code Mode regardless of the header |

Code Mode exposes `search` and `execute`. Search returns up to 25 permitted tool descriptions and schemas. Execute accepts either a single structured call or JavaScript. Try these against the demo:

```sh
code() { api -H 'X-MCP-Code-Mode: true' "$DATA/mcp" -d "$1"; }
code '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search","arguments":{"query":"public"}}}'
code '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"execute","arguments":{"tool":"verify_public","arguments":{}}}}'
code '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"execute","arguments":{"code":"() => mcp.call(\"verify_public\", {})"}}}'
```

The Goja runtime exposes `mcp.listTools()` and `mcp.call(name, args)`, not host file, environment or network APIs. Every tool invocation goes through normal policy, credential, inspection and audit checks. Default execution limits are three seconds and 16 calls. Time and call limits are not OS-level memory isolation.

## Inspect content and export audit events

```yaml
dlp:
  enabled: true
  action: redact
  window: 128
  prompt_injection: true
  patterns: {internal_id: 'ACCT-[0-9]{8}'}
telemetry:
  format: json
  payload_storage: metadata_only
  retention_days: 30
  sinks:
    - {type: jsonl_file, path: gateway.jsonl, max_bytes: 10485760}
    - type: http_batch
      url: https://logs.example.org/events
      headers: {Authorization: '${LOG_AUTH_HEADER}'}
      batch_size: 100
      payload_storage: none
```

DLP is off until enabled. Built-ins recognize OpenAI, Anthropic, GitHub and AWS key patterns, JWTs, Luhn-valid card numbers, SSNs and email addresses. `patterns` adds named Go regular expressions. `flag` records matches without changing content, `redact` substitutes `[REDACTED]`, and `block` (default when enabled) stops processing. Prompt injection detection is heuristic. Streaming enforcement buffers a trailing byte window across decoded deltas. Size it for partial custom matches. Already delivered output cannot be recalled; `ttft_ms` measures first upstream token arrival, not client display latency.

An optional `dlp.webhook` receives inspected text via `POST {"text":"..."}` and must return a successful JSON response such as `{"blocked":false}` within five seconds. A positive decision marks the entire segment for the configured action. Classifier errors fail inspection. This sends text outside the gateway independently of log retention; use a trusted destination.

Runtime access logs go to stderr (`json` or `text`). Audit events include verified identity, requested and actual targets, upstream authentication, status, cache outcome, usage, cost, timing and DLP findings. `payload_storage` controls **audit payloads**, not response caching:

| Mode | What is retained with the event |
|---|---|
| `none` | Event fields without payload or payload byte count |
| `metadata_only` (default) | Event fields and available payload size, not content |
| `full` | Available inspected payload data; not a complete wire capture |

Each sink inherits the storage mode unless overridden. `stdout` writes JSON lines; `jsonl_file` rotates to `.1` at `max_bytes` (default 10 MiB); `http_batch` sends batches; `otlp_http` sends logs to the supplied path or `/v1/logs`. Header secret references must contain the **entire** header value, including any Bearer prefix. Async exports have bounded queues; do not assume guaranteed delivery. `retention_days: 0` disables SQLite audit pruning, not logging. Exported files need separate retention controls.

### Analytics and HTTP delivery

Set `telemetry.dashboard: true`, then open `/admin/analytics/` on the private admin listener. Only static assets and the sign-in form load without a token. The dashboard queries the same admin-only API as agents. Use a trusted browser and loopback or HTTPS: the interface is read-only, **the admin token is not**. It stays in tab memory, not the URL or browser storage. Disconnect or reload to clear it. On a remote host, use a private tunnel to the admin listener rather than exposing the port. A separate `simulate` run writes only to its isolated fixture; send actual requests to the running gateway to populate its history.

```yaml
telemetry:
  dashboard: true
  payload_storage: metadata_only
  retention_days: 30
  sinks:
    - type: http
      url: https://collector.example.org/events
      headers: {Authorization: '${LOG_AUTH_HEADER}'}
      retries: 3
      payload_storage: none
```

`http` posts one JSON event. `http_batch` posts an array; set `batch_size` (default 100, max 1,000) and `flush_interval` (default 1s, max 1m). `otlp_http` wraps the event JSON in OTLP log records. Use trusted HTTPS endpoints; keep credentials in secret-backed headers, never query strings. Sinks export **audit events**, not process stderr, raw access logs or the SQLite backlog. Event IDs are local to one database. Accept with any 2xx. Redirects are not followed. For transient network errors and HTTP 408, 429 or 5xx, `retries` (default 0, maximum 5) enables exponential delays from 100 ms or `Retry-After`, capped at two seconds. Deduplicate using `Idempotency-Key`, stable for one delivery and its retries. HTTP attempts time out after five seconds. Each independent 256-event memory queue can drop events under pressure; no durable replay is implied. Delivery totals are per running process, not per time filter. `queued` excludes active batches. `delivered`, `failed` and `dropped` count events; `retries` counts additional POSTs. Check the latest status and success/failure timestamps before trusting a collector.

**Fields and privacy.** Existing audit history includes timing, correlation, subject, upstream identity, cache, tokens, cost, DLP and fallback chain. New events distinguish the client operation, verified token ID (not secret), issuer, gateway, policy, stream, route reason, network attempts, upstream status, usage source and stable failure reason. MCP adds portal, server, raw tool, transport, JSON-RPC code, Code Mode, nested calls and action-review state. A tool result with `isError: true` is a logical error even over HTTP 200. Admission failures appear without request bodies. Use `X-Trace-Id` for a workflow and optional `X-AGW-App` for a non-sensitive client label (1–64 ASCII letters, digits, dot, underscore, colon or dash). These labels are untrusted and never authorize access. Metadata can still identify people and projects. Keep export policies at `none` or `metadata_only` unless explicitly approved. The dashboard and admin APIs never return stored prompts, responses or tool arguments.

```sh
ops "$ADMIN/admin/v1/analytics" -d '{"plane":"mcp_portal","group_by":"tool","rank_by":"errors","filters":{"portal":"default"},"limit":20}'
```

Use the same JSON arguments for `analytics_query` via Admin MCP. The report spans `[since, until)` in RFC 3339 (default last 24h, maximum 31 days). `previous` uses the preceding equal interval of retained events. History is not sampled: `limit` (1–100, default 25) limits only groups and recent rows. `series` has 24 equal buckets for normal ranges. Rank by `requests`, `cost`, `tokens`, `latency` (P95), or `errors`. Select `plane`, `trace_id`, `outcome` or exact string `filters`. Group or filter by `provider` (also MCP server), `model`, `target`, `identity`, `token_id`, `issuer`, `app`, `gateway`, `portal`, `tool`, `operation`, `transport`, `policy`, `tier`, `profile`, `auth_mode`, `cache`, `status`, `error`, `outcome`, `stream`, `code_mode`, `dlp`, `usage_source`, `approval_id`, `approval_mode`, `approval_state` or `plane`. Narrow the range if more than 10,000 groups match or the 20-second query deadline expires. The web view exports displayed aggregate rows as CSV. Select an event to follow its trace across both planes in the selected range.

`requests` counts data-plane audit events including discovery, denials and human decisions. Nested Code Mode calls are excluded unless `include_nested: true`. `errors` excludes denials, limits, DLP blocks and pending reviews; each counts separately. DLP counts affected events, not matches. Gateway cache rate is hits / (hits + misses), excluding bypass. Provider cached and reasoning tokens are details, not extra billable totals. Spend uses configured rates and available usage; missing prices do not imply free inference. TTFT uses only positive samples. Older rows lack new dimensions and infer outcome from known status; earlier unrecorded requests cannot be reconstructed.

Design references: [OpenRouter Activity](https://openrouter.ai/docs/guides/features/activity) for shared filters, ranked usage, trend and exports; [Cloudflare AI Gateway](https://developers.cloudflare.com/ai-gateway/observability/analytics/) for costs, requests, errors and caching; [Vercel AI Gateway](https://vercel.com/docs/ai-gateway/observability-and-spend/observability) for latency and key attribution. Agent Gateway applies those views to local AI and MCP events, not vendor invoices.

## Operate and troubleshoot

For **live acceptance** use a dedicated deployment matching [the fixture contract](internal/verify/runner.go) and [test configuration](internal/verify/fixture.go). Supply distinct `GATEWAY_ADMIN_TOKEN`, `GATEWAY_TEST_TOKEN`, `GATEWAY_OTHER_TOKEN` and `GATEWAY_BUDGET_TOKEN` through the environment. Run `gateway verify --target https://fixture.example.org --admin-url https://admin.fixture.example.org --output json`. Do not run alongside catalog writers. The runner calls upstreams, temporarily approves a tool, and issues and revokes short-lived credentials.

The admin listener serves REST and stateless MCP. `GET /healthz` is available on both listeners without authentication. It checks database reachability, not upstream availability. `gateway healthcheck --url URL` probes it. Use the admin scope for these operations:

| Operation | REST under `/admin/v1` | Admin MCP tool |
|---|---|---|
| Inspect loaded settings and catalog metadata | `GET /config` | `config_inspect` |
| List, issue or revoke a gateway credential | `GET /tokens`, `POST /tokens`, `DELETE /tokens/{id}` | `token_list`, `token_issue`, `token_revoke` |
| Review or change catalog | `GET /catalog`, `POST /catalog/sync`, `POST /catalog/status` | `mcp_list_pending_tools`, `mcp_approve_tool` |
| Evaluate policy without spending | `POST /simulate` | `policy_simulate` |
| Read event metadata | `GET /audit` | `audit_query` |
| Analyze activity and delivery | `POST /analytics` | `analytics_query` |
| Check health and metrics | `GET /health`, `GET /metrics` | `gateway_doctor` runs a broader preflight |
| Run isolated acceptance | CLI `verify --self-test` | `gateway_verify` |

Point a trusted operator client at `http://127.0.0.1:8081/admin/mcp` with admin Bearer auth, or launch `./gateway admin-mcp --config deployment/gateway.yaml` on local stdio. Stdio trusts the launching user; never expose it as an unauthenticated network bridge. Send `tools/list` for exact input schemas.

### Issue, simulate and revoke

Use a fresh ID for recovery. Store the issuance response securely: it contains the only returned copy of the generated secret. The following uses the local demo and `jq`:

```sh
umask 077
issued=$(mktemp)
ops "$ADMIN/admin/v1/tokens" -d '{"subject":"developer","scopes":["ai"]}' > "$issued"
id=$(jq -er .id "$issued")
ops "$ADMIN/admin/v1/simulate" -d '{"plane":"ai","subject":"developer","provider":"mock","model":"verify-ok","alias":"coder"}'
ops -i -X DELETE "$ADMIN/admin/v1/tokens/$id"
rm "$issued"
```

A successful deletion returns `204`. Simulation checks policy only, not authentication, catalog approval, DLP, quota or connectivity. Managed credentials removed from configuration are reconciled on apply; explicit revocations survive reapplication. Rotate by issuing a replacement, updating clients and revoking the old ID.

### Diagnose a request

```sh
./gateway logs --config demo/smoke.yaml --trace-id demo-001 --output json
./gateway logs --config demo/smoke.yaml --plane mcp_portal --identity developer --since 1h --follow --output table
ops "$ADMIN/admin/v1/audit?status=403&limit=50"
```

CLI logs support `--status`, `--limit` (1–1000), RFC 3339 or duration `--since`, and newline-delimited JSON. Admin queries omit payloads and accept an exclusive `after_id` cursor. Use `ai_gateway` or `mcp_portal` for audit planes; simulation instead uses `ai` or `mcp`.

| Symptom | Check first |
|---|---|
| `401` | Missing, expired or revoked credential; issuer, audience and signing keys; `WWW-Authenticate` metadata URL. |
| `403` | Plane scope, CIDR, gateway restriction, alias/provider allowlist, DLP result or MCP Origin. |
| `429` | `X-Gateway-Limit-Reason` distinguishes `rate_limited` from `budget_exhausted`. Honor `Retry-After`. |
| `503 pricing_unavailable` | Add `provider/model` prices for all eligible budgeted targets. |
| Empty discovery or RPC `-32003` | Verify portal membership, catalog status, raw name versus alias, identity selectors and CEL arguments. HTTP `200` can contain a JSON-RPC error. |
| RPC `-32001` | Complete the upstream authorization flow for this user. |
| Script `-32005` or `-32006` | Reduce work or calls before adjusting portal timeout or call limit. |
| Server stops after apply | Check file path, environment, database, master key and listener permissions. Restore the intended configuration and restart. |

Commands exit `0` on success and `1` on failure. Inspect stderr for command errors and stdout for diagnostic reports. Do not use `verify --target` as a routine production health probe.
