# Agent Gateway

[Technical guide: available features, configuration, client integration and operations](TECHNICAL.md)

One Go binary for model inference and curated MCP access. The two data planes share authentication, inspection, storage and trace IDs, **not authorization**. SQLite is local state, not a distributed rate limiter. No external database, JavaScript runtime or Docker daemon is needed to run the binary.

## Deploy Agent Gateway

**[Open the deployment assistant](docs/index.html)** · [Manual installation](DEPLOY.md)

Open `docs/index.html` in a browser, choose a method or leave **Help me choose** selected, then click **Copy deployment prompt**. Paste it into a coding agent with access to your checkout. It will inspect prerequisites, ask before changing your machine, and guide you through installation and verification. Copying the prompt runs nothing.

GitHub displays HTML as source. Download the file and open it locally, or, from this checkout, run `open docs/index.html` (macOS) or `xdg-open docs/index.html` (Linux desktop). No web server or account required.

| Choose | When | Start here |
|---|---|---|
| [Native binary](DEPLOY.md#native-binary) | Try it locally without Docker | `make build` |
| [Docker Compose](DEPLOY.md#docker-compose) | Keep the gateway and its SQLite volume together | `docker compose config --quiet` |
| [Linux systemd](DEPLOY.md#linux-systemd) | Start on boot under a dedicated user | [Review the unit](deploy/agentgw.service) |

The starter has no paid providers or approved tools. After [checking the running service](DEPLOY.md#verify-the-running-gateway), configure a provider below or [try local mock upstreams](TECHNICAL.md#run-a-working-example). The examples below use the native binary and `CFG` path from the installation guide.

### Deploy a container

[**Railway**](docs/index.html#railway) · [**Render**](docs/index.html#render) · [**Fly.io**](docs/index.html#fly) · [**Docker Compose**](docs/index.html#docker)

Open the [assistant](docs/index.html) locally for one-click prompt copying. For a native Render launch, use the button below **after this checkout's `render.yaml` and cloud image files are on the linked repository's default branch**. For a fork, enter its repository URL in the assistant instead. Render asks for confirmation and bills for the service and disk.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/pablocaminog/agentgw)

[Hosting instructions and prerequisites](DEPLOY.md#hosted-containers) · A Railway native badge needs a tested template ID. Fly.io uses `fly launch`; Docker Compose runs locally. No agent button itself provisions resources.

## Configure

Use [the schema](schemas/gateway.schema.json) and [worked example](examples/gateway.yaml). YAML and JSON accept duration strings such as `5m`. Secret fields accept `${ENV_NAME}` or `file:///absolute/path`; `storage.master_key` is 32 random bytes encoded with standard Base64. Back up the master key separately from the SQLite database. Use `validate`, then `apply --config PATH` against the same path, database and secret environment used by `serve`. Apply reconciles managed tokens and tool approvals, then publishes a configuration fingerprint to SQLite. The single-instance server drains sessions and reloads within the polling interval. Change storage locations with a controlled restart. A revoked ID stays revoked across config reloads. Never use an untrusted config: it controls upstream URLs, file reads and stdio subprocesses.

- **Auth:** Bearer, `x-api-key`, `x-goog-api-key`, `cf-aig-authorization`, verified `Cf-Access-Jwt-Assertion`, or paired `X-Service-Client-Id`/`X-Service-Client-Secret` (also `CF-Access-*`). Query keys, `ip_keys` and client certificate bindings are opt-in. Only configure `trusted_proxies` for proxies that sanitize forwarded addresses. Configure `server.origin` to the externally visible origin. Use TLS for remote deployment (`cert_file`, `key_file`, optionally `client_ca` and `require_client_cert`). Keep admin on loopback.
- **OAuth:** configure `auth.users` with `subject`, bcrypt `password_hash`, `groups` and data `scopes`, or `auth.oidc` with issuer, audience, client ID/secret and `/oauth/oidc/callback`. DCR clients cannot receive admin or client-credentials grants; provision machines in `auth.clients`. Device users visit `/oauth/device`. Configure each per-user server's OAuth callback as `/oauth/mcp/{server}/callback`; start browser authorization with an authenticated request to `/oauth/mcp/{server}/authorize`. Do not substitute service credentials for missing grants.
- **Models:** `byok` encrypts the provider key in the vault, `standard` suits local unauthenticated servers, and `passthrough` accepts an explicit `X-Gateway-Upstream-Key` separate from gateway auth. Native provider calls and cross-provider conversational translations use configured aliases. Unsupported conversions are rejected. Lower target priority runs first; weight chooses within a tier. Fallback stays within the selected policy. Once AI policies exist, unmatched calls are denied. Policy IDs share rolling RPM/TPM and fixed-window USD budgets across matched identities. Set contracted USD per million input/output tokens for every budgeted provider/model. Reservations use estimates, then settle actual reported usage; upstream billing may exceed estimates. HTTP 429 distinguishes `budget_exhausted` and `rate_limited`.
- **Tools:** new items are disabled unless explicitly configured otherwise. Review `/admin/v1/catalog` before approving. Match policies against upstream names, not aliases. `code_mode: offer` honors `X-MCP-Code-Mode: true`; `required` forces `search`/`execute`. Execute either `{"tool":"read_doc","arguments":{"path":"/workspace/a"}}` or `{"code":"() => mcp.listTools()"}`. The JS runtime has no host filesystem or network API, with call and time limits; it is not OS memory isolation. Keep Code Mode disabled for untrusted workloads without a separate resource boundary. Only explicitly `read_only` tools with positive `cache_ttl` cache results. Restrict `env_allowlist` for local child processes.
- **Privacy:** default audit storage is metadata-only. Configure each export sink's payload mode independently. Protect SQLite and exported files: response caches and full payloads may contain sensitive content. `Cache-Control: no-cache` bypasses inference caching. Set the DLP streaming window at least as large as partial custom matches. Propagate `X-Trace-Id` across model/tool calls, then query `gateway logs --trace-id ID`.

## Provider presets

Run `./gateway provider list` to see each default key variable and whether it is set. The command never prints its value. To add a provider and optionally a route to an existing configuration:

```sh
./gateway provider add openai --config "$CFG" --name primary --route assistant --model gpt-4.1
./gateway provider add cloudflare --config "$CFG" --account-id "$CF_ACCOUNT_ID" --gateway-id default
./gateway provider add bedrock --config "$CFG" --region us-east-1
./gateway validate --config "$CFG"
```

`--key-env NAME` writes an explicit `${NAME}` reference and requires that variable to be set. Without this flag, missing implicit keys allow staging a preset, but do not permit authenticated inference. The CLI does not grant policy access or reload a running gateway. Review the changes before `apply`. See [all nine preset examples](examples/providers-presets.yaml).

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

Anthropic and Gemini use their native protocols; the rest use OpenAI-compatible requests. Explicit `type`, `base_url`, `api_key` and `extra_headers` override preset defaults. Only point `base_url` at a trusted destination: preset credentials go there. Extra headers accept secret references and preset templates, not overrides of credentials, Host or hop-by-hop headers. Cloudflare sends `cf-aig-gateway-id` when configured; `@cf/` models require it. Bedrock short-term API keys last **at most 12 hours**. Rotate the secret and reload, or use SigV4. `doctor` probes static-key model lists, treats 404/405/501 as unsupported and skips dynamic credentials.

## Enterprise auth and automatic routing

[Enterprise configuration](examples/enterprise-auth.yaml) separates inbound Okta and Google Workspace identities from upstream credentials. [Automatic routing](examples/auto-routing.yaml) ranks permitted catalog models by task, capabilities, cost, latency, health and budget. Existing static aliases keep their priority and weight behavior. Use `model: auto` or `auto:cheap`, `auto:fast`, `auto:best`, `auto:local` in an enabled deployment.

```sh
printf '%s\n' '{"messages":[{"role":"user","content":"Review src/main.go"}]}' | \
  ./gateway route explain --config "$CFG" --model auto:cheap --request - --subject developer
```

This reads local policy, budget and audit state, without sending the prompt to a provider. It requires `ai_gateway.auto.enabled: true` and resolved config secrets. See [the routing guide](TECHNICAL.md#automatic-model-selection) for scoring, strategies and diagnostics.

## Verify and operate

Run **`make suite`** to vet the code, run all package tests with the race detector and test caching disabled, build the static binary, run the acceptance checks, then simulate 160 mixed requests with eight workers. No deployed gateway, Docker or provider credentials are needed. The race detector requires a working Go race toolchain, including a C compiler.

For traffic alone, run `make traffic REQUESTS=320 CONCURRENCY=8 RPS=40` or use the built binary:

```sh
./gateway simulate --requests 320 --concurrency 8 --rps 40 > traffic.json
jq '{passed, completed, failed, requests_per_second, latency_ms}' traffic.json
```

The simulator uses **only a disposable loopback gateway**. It checks response content and expected denials, not just HTTP success. See [traffic scenarios and report fields](TECHNICAL.md#test-the-product-and-simulate-traffic). Results measure the local fixture, not production capacity.

`make test` runs the race suite; `make schema`, `make lint`, `make docker`, and `make verify` regenerate contracts, vet, package, and run acceptance. See [tasks.md](tasks.md), [Admin OpenAPI](api/openapi.yaml), [operator workflow](AGENTS.md) and [endpoint index](llms.txt).

For live verification use a **dedicated acceptance deployment** matching [the fixture contract](internal/verify/runner.go) and [configuration](internal/verify/fixture.go). Set distinct `GATEWAY_ADMIN_TOKEN`, `GATEWAY_TEST_TOKEN`, `GATEWAY_OTHER_TOKEN` and `GATEWAY_BUDGET_TOKEN` in the environment, then run `gateway verify --target https://fixture.example.org --admin-url https://admin.fixture.example.org --output json`. Live verification makes upstream calls, temporarily approves/restores `verify_pending`, and issues and revokes short-lived recovery tokens. Do not run alongside catalog writers. Inspect `passed` and each item in `checks`; exit 1 indicates failure.

Licensed under [Apache-2.0](LICENSE).
