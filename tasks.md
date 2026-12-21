# Agent Gateway implementation checklist

Check each box only after its command passes.

### Phase 1: Foundation, Config & Storage
- [x] **T01** — Bootstrap Go `1.27` module (`github.com/pablocaminog/agentgw`), `LICENSE` (Apache-2.0), `Makefile`, `.gitignore`. *Check:* `go mod tidy`
- [x] **T02** — Implement declarative YAML/JSON `Config`, `${ENV}` / `file://` secret resolution, and semantic `Validate()` (`internal/config`). *Check:* `go test -race ./internal/config/...`
- [x] **T03** — Generate `schemas/gateway.schema.json` from Go config structs (`cmd/schemagen`). *Check:* `make schema`
- [x] **T04** — Define storage interfaces & implement pure-Go SQLite store + `001_init.sql` migrations (`internal/storage`, `internal/storage/sqlite`). *Check:* `go test -race ./internal/storage/...`
- [x] **T05** — Implement AES-256-GCM encrypted secret vault for BYOK & per-user OAuth tokens (`internal/auth/vault.go`). *Check:* `go test -race ./internal/auth -run TestVault`

### Phase 2: Multi-Method Authentication & OAuth 2.1
- [x] **T06** — Implement `VerifiedIdentity` & multi-harness credential extractors (`Bearer`, `x-api-key`, `x-goog-api-key`, `cf-aig-authorization`, service token pairs, `Cf-Access-Jwt-Assertion`, `allowed_cidrs`, opt-in `ip_key`, opt-in mTLS) (`internal/auth`). *Check:* `go test -race ./internal/auth -run TestExtractor`
- [x] **T07** — Implement hashed API/service token manager with immediate revocation, expiry & CIDR checks (`internal/auth/tokens.go`). *Check:* `go test -race ./internal/auth -run TestTokenLifecycle`
- [x] **T08** — Implement external OIDC / JWKS JWT verifier (`internal/auth/jwt.go`). *Check:* `go test -race ./internal/auth -run TestOIDCVerifier`
- [x] **T09** — Implement built-in OAuth 2.1 Authorization Server (RFC 9728/8414 discovery, RFC 7591 DCR, Auth Code + PKCE `S256` with OIDC federation + HTML login/consent UI, RFC 8628 Device Flow, `client_credentials`, refresh rotation, `401 WWW-Authenticate`) (`internal/auth/oauth_server.go`). *Check:* `go test -race ./internal/auth -run TestOAuthServer`
- [x] **T10** — Implement per-user upstream MCP OAuth PKCE broker & auto-refresh (`internal/auth/oauth_broker.go`). *Check:* `go test -race ./internal/auth -run TestOAuthBroker`

### Phase 3: Policy, Budgets, DLP, Logs & Caching Core
- [x] **T11** — Implement AI Gateway fail-closed policy evaluator (`403` unmatched) (`internal/policy/aigw.go`). *Check:* `go test -race ./internal/policy -run TestAIGWPolicy`
- [x] **T12** — Implement independent RPM/TPM rate limiter & atomic USD spend cap tracker (`429` + one-shot webhook alerts) (`internal/policy/budget.go`). *Check:* `go test -race ./internal/policy -run TestBudgetAndRateLimit`
- [x] **T13** — Implement MCP Portal admission, per-policy tool filtering & `cel-go` argument rules (`internal/policy/mcp.go`). *Check:* `go test -race ./internal/policy -run TestMCPPolicy`
- [x] **T14** — Implement DLP scanner, SSE sliding-window `StreamScanner` (with TTFT tracking), and prompt-injection Guardrails (`internal/dlp`). *Check:* `go test -race ./internal/dlp/...`
- [x] **T15** — Implement `log/slog` structured logger (secret redaction), SQLite `AuditEvent` store, `payload_storage` modes, retention pruner, and async `stdout`/`jsonl_file`/`http_batch`/`otlp_http` exporters (`internal/telemetry`). *Check:* `go test -race ./internal/telemetry/...`
- [x] **T16** — Implement shared `CacheStore` (in-memory LRU + SQLite backend) (`internal/cache`). *Check:* `go test -race ./internal/cache/...`

### Phase 4: AI Gateway Data Plane
- [x] **T17** — Implement OpenAI, Anthropic, and Gemini provider adapters + cross-provider request/stream translation (`internal/aigw/providers`). *Check:* `go test -race ./internal/aigw/providers/...`
- [x] **T18** — Implement model aliases, dynamic weighted/priority router, retries & allowlist-verified fallback (`internal/aigw/router.go`). *Check:* `go test -race ./internal/aigw -run TestRouter`
- [x] **T19** — Implement AI Gateway HTTP handler (`/v1/*`, `/gw/{id}/*`), response caching (`X-Gateway-Cache`), streaming DLP & audit wiring (`internal/aigw`). *Check:* `go test -race ./internal/aigw/...`

### Phase 5: MCP Portal Data Plane & Code Mode
- [x] **T20** — Implement upstream MCP transports: `streamable_http`, legacy `sse`, and env-isolated `stdio` subprocess pool (`internal/mcpportal/transport_*.go`). *Check:* `go test -race ./internal/mcpportal -run TestTransports`
- [x] **T21** — Implement catalog sync (`tools`/`prompts`/`resources`/`skill://`), `default_disabled: true`, tool aliases & discovery cache invalidation (`internal/mcpportal/catalog.go`). *Check:* `go test -race ./internal/mcpportal -run TestCatalog`
- [x] **T22** — Implement Sandboxed MCP Code Mode (`disabled|offer|default|required`, `search` + `execute` single-call & `goja` JS sandbox with policy/OAuth/DLP checks per `mcp.call`) (`internal/mcpportal/codemode.go`). *Check:* `go test -race ./internal/mcpportal -run TestCodeMode`
- [x] **T23** — Implement MCP Portal Streamable HTTP + legacy SSE server, read-only tool cache (per-user OAuth isolated), upstream credential attribution & DLP (`internal/mcpportal`). *Check:* `go test -race ./internal/mcpportal/...`

### Phase 6: Control Plane, Admin MCP & CLI
- [x] **T24** — Implement Admin REST API (`/admin/v1/...`) & `api/openapi.yaml` (`internal/admin/api.go`). *Check:* `go test -race ./internal/admin -run TestAdminAPI`
- [x] **T25** — Implement built-in Admin MCP Server (`/admin/mcp` + `gateway admin-mcp` stdio) (`internal/admin/mcp.go`). *Check:* `go test -race ./internal/admin -run TestAdminMCP`
- [x] **T26** — Implement CLI (`init`, `validate`, `serve`, `apply`, `doctor`, `logs --follow`, `admin-mcp`, `--output json`) (`cmd/gateway`, `internal/cli`). *Check:* `go test -race ./internal/cli/...`

### Phase 7: Acceptance Checklist & Packaging
- [x] **T27** — Implement automated Production Acceptance Checklist runner (`gateway verify --self-test` & `--target`) (`internal/verify`). *Check:* `go test -race ./internal/verify/...`
- [x] **T28** — Add `AGENTS.md`, `llms.txt`, `README.md`, `examples/*.yaml`, `Dockerfile`, `docker-compose.yml` & run full build/container/verify smoke checks. *Check:* `CGO_ENABLED=0 go build ./cmd/gateway && docker build -t gateway:test .`

  - [x] Write the runbooks, examples, Dockerfile and Compose stack.
  - [x] Build static native and Linux/arm64 binaries; run the native example with local mock upstreams and `gateway verify --self-test --output json` (15/15 passed).
  - [x] On a Docker host, run `docker build -t gateway:test .`, `docker run --rm gateway:test doctor --help` and `docker compose --profile smoke config --quiet`. [Deployment and persistence checks](https://github.com/pablocaminog/agentgw/actions/runs/50396605965).

### Phase 8: Milestone A — Provider Presets & Super-Simple Hookups
- [x] **T29** — Add optional provider preset field with built-in defaults for openai, anthropic, gemini, xai, deepseek, openrouter, vercel, cloudflare and bedrock (type, base_url, default key env var, default headers); explicit fields override; existing configs stay valid (internal/config/presets.go, types.go). *Check:* `go test -race ./internal/config -run TestPresets`
- [x] **T30** — Add region, account_id and gateway_id template fields substituted into preset base_url and headers, with clear errors for missing required values (internal/config). *Check:* `go test -race ./internal/config -run TestPresetTemplates`
- [x] **T31** — Add per-provider extra_headers map (${ENV} / file:// values allowed); reject overrides of auth, Host and hop-by-hop headers; send after the fixed allowlisted headers (internal/config, internal/aigw/request.go). *Check:* `go test -race ./internal/aigw -run TestExtraHeaders`
- [x] **T32** — Cloudflare AI Gateway preset on the REST API https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1 with Bearer token; send cf-aig-gateway-id when gateway_id is set (required for @cf/ Workers AI models) (internal/config/presets.go). *Check:* `go test -race ./internal/aigw -run TestCloudflarePreset`
- [x] **T33** — AWS Bedrock preset using a Bedrock API key as Authorization: Bearer against https://bedrock-runtime.{region}.amazonaws.com/openai/v1; document the 12-hour short-term key limit (internal/config/presets.go). *Check:* `go test -race ./internal/aigw -run TestBedrockPreset`
- [x] **T34** — Make gateway doctor tolerate upstreams without GET /models (for example bedrock-runtime returns 404) and report preset resolution (internal/gateway preflight). *Check:* `go test -race ./internal/gateway -run TestDoctorPresets`
- [x] **T35** — Add gateway provider add <preset> [--name] [--region|--account-id|--gateway-id] [--key-env] that writes the provider block and optional route without exposing secrets; detect known provider env vars and list them (internal/cli). *Check:* `go test -race ./internal/cli -run TestProviderAdd`
- [x] **T36** — Regenerate schemas/gateway.schema.json, add examples/providers-presets.yaml and docs for all 9 presets (cmd/schemagen, examples, README.md). *Check:* `make schema && GATEWAY_MASTER_KEY="$(openssl rand -base64 32)" go run ./cmd/gateway validate --config examples/providers-presets.yaml`

### Phase 9: Milestone B — Enterprise Multi-IdP (Okta & Google Workspace) & Non-Token Upstream Auth
- [x] **T37** — Add auth.idps list with okta and google_workspace presets; verify JWTs from any configured issuer via its JWKS; keep auth.oidc as a single-entry alias (internal/config, internal/auth/jwt.go). *Check:* `go test -race ./internal/auth -run TestMultiIDP`
- [x] **T38** — Add per-IdP groups_claim, email_claim and hosted_domain checks; show one login button per IdP in the federated login UI (internal/auth/oauth_login.go). *Check:* `go test -race ./internal/auth -run TestIDPClaims`
- [x] **T39** — Add RFC 7523 JWT bearer client authentication / grant for headless agents using IdP-issued workload tokens mapped to a configured subject, groups and scopes; keep existing client_credentials (internal/auth/oauth_tokens.go). *Check:* `go test -race ./internal/auth -run TestJWTBearer`
- [x] **T40** — Add outbound provider auth block (mode: api_key | passthrough | oauth_passthrough | per_user_oauth | oidc_exchange | aws_sigv4 | gcp_adc | vercel_oidc | mtls); map existing auth_mode values unchanged (internal/config, internal/aigw). *Check:* `go test -race ./internal/config -run TestProviderAuthBlock`
- [x] **T41** — Implement aws_sigv4 signing (service bedrock) from the AWS default credential chain or assumed role, and oidc_exchange via STS AssumeRoleWithWebIdentity with credential caching until shortly before expiry (internal/aigw/upstreamauth). *Check:* `go test -race ./internal/aigw/upstreamauth -run TestAWS`
- [x] **T42** — Implement gcp_adc (metadata server / credentials file) and Google Workload Identity Federation exchange; send Google OAuth tokens as Authorization: Bearer (internal/aigw/upstreamauth). *Check:* `go test -race ./internal/aigw/upstreamauth -run TestGCP`
- [x] **T43** — Implement oidc_exchange for OpenAI, Anthropic, OpenRouter and Vercel workload identity federation, plus vercel_oidc from the environment or request header (internal/aigw/upstreamauth). *Check:* `go test -race ./internal/aigw/upstreamauth -run TestOIDCExchange`
- [x] **T44** — Implement oauth_passthrough with strict issuer/audience/scope checks and per_user_oauth for AI providers by reusing the MCP OAuth broker and vault; add upstream mTLS client certificates (internal/aigw, internal/auth/oauth_broker.go). *Check:* `go test -race ./internal/aigw -run TestOAuthPassthrough`
- [x] **T45** — Enforce token-forwarding guardrails: never forward IdP ID tokens or gateway at_ tokens upstream unless explicitly configured and audience-matched; audit upstream auth mode; add examples/enterprise-auth.yaml (internal/aigw/request.go, examples). *Check:* `go test -race ./internal/aigw -run TestNoBlindTokenForwarding`

### Phase 10: Milestone C — auto Model Router
- [x] **T46** — Add model capability catalog ai_gateway.models (capabilities, context_window, local, per-tier quality) with validation that catalog keys reference configured providers (internal/config). *Check:* `go test -race ./internal/config -run TestModelCatalog`
- [x] **T47** — Extract request signals from OpenAI, Anthropic and Gemini bodies: images/audio, tools, JSON schema, reasoning settings, estimated input tokens, max output, stream (internal/aigw/signals.go). *Check:* `go test -race ./internal/aigw -run TestSignals`
- [x] **T48** — Implement Layer 1 filter: capabilities, context fit, policy allowlist, health cooldown and budget fit; return 422 auto_no_eligible_model with reasons when empty (internal/aigw/auto.go). *Check:* `go test -race ./internal/aigw -run TestAutoFilter`
- [x] **T49** — Implement deterministic tier classifier (extract, code, vision, simple, reasoning, long_context, general), reserved aliases auto and auto:cheap|fast|best|local, and X-AGW-Auto-Strategy header (internal/aigw/auto.go). *Check:* `go test -race ./internal/aigw -run TestAutoClassifier`
- [x] **T50** — Add optional local semantic classifier hook with strict timeout (default off) and instant fallback to the heuristic tier (internal/aigw/auto_classifier.go). *Check:* `go test -race ./internal/aigw -run TestAutoSemanticClassifier`
- [x] **T51** — Add in-memory per provider/model EWMA TTFT, latency and error-rate tracker with cooldown, seeded from SQLite audit events; add policy budget-usage readout for downgrades (internal/aigw/health.go, internal/policy/budget.go). *Check:* `go test -race ./internal/aigw -run TestHealthTracker`
- [x] **T52** — Implement convenience scorer with profile weights, local_first bonus and budget downgrade; feed the ranked list into the existing retry/fallback loop; keep non-auto routes unchanged (internal/aigw/auto.go, handler.go). *Check:* `go test -race ./internal/aigw -run TestAutoScorer`
- [x] **T53** — Add explain headers (X-AGW-Resolved-Provider, X-AGW-Resolved-Model, X-AGW-Route-Reason), audit fields for tier/profile/candidates/estimated savings, gateway route explain, auto entries in /v1/models, examples/auto-routing.yaml, and simulate/verify acceptance checks (internal/aigw, internal/cli, internal/verify). *Check:* `go test -race ./... && go run ./cmd/gateway verify --self-test --output json`

### Phase 11: Audit delivery and agent observability

- [x] **T54** — Review audit fields and reference analytics; capture verified key ID, app label, outcome and pre-handler data-plane failures without credentials or duplicate events. *Check:* `go test -race ./internal/gateway -run TestAnalytics`
- [x] **T55** — Record AI operation, policy, streaming, attempts, usage detail, upstream status and failure reason. *Check:* `go test -race ./internal/aigw -run TestAIAnalytics`
- [x] **T56** — Record MCP discovery, tools, Code Mode children and logical errors independently of HTTP success. *Check:* `go test -race ./internal/mcpportal -run TestMCPAnalytics`
- [x] **T57** — Add single-event HTTP POST alongside batch and OTLP, bounded retry, flush tuning and delivery counters. *Check:* `go test -race ./internal/telemetry -run TestHTTPDelivery`
- [x] **T58** — Aggregate time series, comparisons, usage, cost, latency, cache, guardrails and ranked dimensions across retained metadata. *Check:* `go test -race ./internal/telemetry -run TestAnalytics`
- [x] **T59** — Expose metadata-only analytics to agents via protected REST and Admin MCP, with trace drill-down and export health. *Check:* `go test -race ./internal/admin -run TestAdmin`
- [x] **T60** — Embed optional admin web analytics for AI and MCP. *Check:* browser sign-in, filters, trend, event details, CSV, mobile and sign-out.
- [x] **T61** — Document log contract, retention, HTTP receiver setup and analytics. *Check:* `make schema && make suite`

### Phase 12: MCP identity and human action approval

- [x] **T62** — Check verified subjects, groups, token IDs, issuers and authentication methods at portal, server and tool level in addition to policy. *Check:* `go test -race ./internal/policy -run TestMCPIdentityLevels`
- [x] **T63** — Configure automatic, self and independent third-party approvals, with trusted contacts and no weakening of server requirements. *Check:* `go test -race ./internal/config -run TestApprovalConfig`
- [x] **T64** — Send expiring review links through SMTP, fail closed on mail errors. *Check:* `go test -race ./internal/approval -run TestApprovalSMTP`
- [x] **T65** — Review an exact action, explicitly approve or deny, expire decisions and consume approvals atomically. *Check:* `go test -race ./internal/approval -run TestActionReview`
- [x] **T66** — Enforce before execution and caching, including nested Code Mode calls; audit pending and final outcomes. *Check:* `go test -race ./internal/mcpportal -run TestActionApproval` and browser review.

### Phase 13: Agent management and read-only configuration

- [x] **T67** — Share an explicit, secret-safe snapshot between local inspection, live REST and Admin MCP. *Check:* `go test -race ./internal/config ./internal/admin`
- [x] **T68** — Isolate `config:read`, expose the live catalog and provide an admin-only token inventory. *Check:* `go test -race ./internal/auth ./internal/gateway`
- [x] **T69** — Provide a reusable Go management SDK and JSON CLI for live operations. *Check:* `go test -race ./sdk ./internal/cli`
- [x] **T70** — Support schema discovery, local inspection and validated, preview-first configuration patches. *Check:* `go test -race ./internal/cli`
- [x] **T71** — Provide an opt-in, read-only configuration portal. *Check:* browser sign-in, navigation, search, refresh, mobile layout and disconnect.
- [x] **T72** — Document agent workflows, API, scopes and container packaging. *Check:* `make schema && make suite` and CLI smoke checks.

