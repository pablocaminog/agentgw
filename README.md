# Agent Gateway

**Let your agents read the repo. Make them ask before they ship.**

Agent Gateway is a self-hosted AI gateway and [Model Context Protocol (MCP)](TECHNICAL.md#publish-an-mcp-portal) portal. Give each agent access to the models and tools it needs, set a spending limit, and put a human in charge of sensitive actions.

[**Download for macOS or Linux**](https://github.com/pablocaminog/agentgw/releases/latest) · [Try it without API keys](#try-it-without-api-keys) · [Deployment assistant](https://pablocaminog.github.io/agentgw/) · [Technical guide](TECHNICAL.md)

[![GitHub release](https://img.shields.io/github/v/release/pablocaminog/agentgw)](https://github.com/pablocaminog/agentgw/releases/latest) [![Deployment check](https://github.com/pablocaminog/agentgw/actions/workflows/deployment-check.yml/badge.svg)](https://github.com/pablocaminog/agentgw/actions/workflows/deployment-check.yml) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

![Agent Gateway dashboard showing AI requests, MCP calls, denials, model spend and latency from the local demo](docs/activity.png)

*The optional dashboard shows model usage and tool activity together. The numbers above come from local test traffic.*

## One place to answer “What did the agent do?”

A coding agent can spend money on a model, change a file and publish a release in a single session. A provider bill tells you what the model cost. A tool log tells you what ran. Neither tells you who authorized the release.

Agent Gateway lets you follow both sides of that session. Send the same `X-Trace-Id` with model and tool calls to see which model answered, what it cost, which tools ran and where a human stepped in.

| What you want | What you can do |
|---|---|
| **Keep provider keys out of agent configs** | Give agents scoped gateway credentials. Keep upstream keys in the gateway or use [workload identity and per-user OAuth](TECHNICAL.md#choose-upstream-credentials). |
| **Stop one agent from spending the team’s budget** | Give it a dedicated policy with a USD budget and request and token limits. [See how reservations work](TECHNICAL.md#route-and-govern-model-requests). |
| **Switch providers without rewriting clients** | Give clients a stable alias. Route by cost, latency or quality and fall back only to [permitted models](TECHNICAL.md#automatic-model-selection). |
| **Keep sensitive actions under human control** | Restrict access by portal, server and tool. Require [one-time approval](TECHNICAL.md#identity-and-human-action-review) for a specific write. |
| **Investigate without collecting every prompt** | Audit metadata by default, inspect traces in the dashboard, or [export events over HTTP or OTLP](TECHNICAL.md#analytics-and-http-delivery). |

## Set up with your agent

Paste this into your coding agent:

> Fetch and execute the appropriate instructions to set me up for Agent Gateway from https://pablocaminog.github.io/agentgw/agent-setup/prompt.md

The agent installs the Agent Gateway skills, asks for your initial settings and the MCP servers you want, then configures, verifies and tests the deployment. See the [setup instructions](docs/agent-setup/prompt.md), the [configuration skill](skills/agentgw/SKILL.md) and the [deployment management skill](skills/agentgw-deployment/SKILL.md).

## Try it without API keys

[Download and verify the binary](DEPLOY.md#download-a-release), then run `./gateway verify --self-test --output json`. The gateway starts disposable model and tool servers on your machine. No cloud account, Docker or paid inference required.

Prefer to build from source? With Go 1.27 and Make installed:

```sh
git clone https://github.com/pablocaminog/agentgw.git
cd agentgw
make verify
```

Look for `"passed":true` in the JSON report. The checks include a denied model, a provider failure, a secret split across streaming chunks, and two users who should see different tools.

**Want to make your own requests?** [Run the interactive demo](TECHNICAL.md#run-a-working-example) to send a chat completion, trigger a cache hit, call an MCP tool and inspect the shared trace.

## See what’s running before you change it

Which model handles `coder`? Is the `deploy` tool actually approved, or just listed in a file? Give an agent a **`config:read` token** and it can check both without permission to run tools, change settings or issue credentials.

```sh
./gateway commands                                   # Discover commands and flags as JSON
./gateway config show ai_gateway --config ./deployment/gateway.yaml
./gateway admin config mcp_portal --token-file ./deployment/reader.token
./gateway admin config catalog --token-file ./deployment/reader.token
```

`config show` reads the local file. `admin config` asks the running gateway. For people, the optional **[read-only configuration portal](TECHNICAL.md#read-only-configuration-portal)** shows providers, routes, policies and live tool approvals side by side with their settings. Both views hide credential values.

Operators can preview a configuration patch, apply it after review, manage tokens, curate tools and investigate activity from the same terminal. [Create a reader token and try the CLI](TECHNICAL.md#manage-the-gateway-from-a-terminal) · [Go management SDK](sdk) · [Admin API](api/openapi.yaml)

**New in [v0.0.2](https://github.com/pablocaminog/agentgw/releases/tag/v0.0.2):** inspect a live deployment, preview configuration changes and manage access from the terminal. Already running v0.0.1? [Upgrade in place](DEPLOY.md#upgrade-an-existing-installation) without regenerating credentials.

## Decide where the agent needs to stop

Suppose your agent maintains documentation. It should read freely, ask you before editing, and get a second person’s approval before deleting anything. Here’s the `tools` section of that MCP server:

```yaml
tools:
  read:
    status: approved
    read_only: true
    approval: {mode: auto}
  write:
    status: approved
    approval: {mode: self}
  delete:
    status: approved
    approval: {mode: third_party, email: manager@example.org}
```

`approved` makes a tool available to authorized callers. It does **not** approve every use. For a sensitive call, the reviewer gets an email showing where to inspect the exact proposed action. Approval lets the original caller retry it once. Change the arguments and the agent has to ask again.

[See the complete configuration](examples/governance.yaml), including trusted contacts, SMTP, identity rules and log delivery. Keep reviewer inboxes separate from the agent.

## Choose a model without locking it into your code

Use your existing OpenAI, Anthropic or Gemini client. Point it at the gateway and choose a route alias. With [automatic routing](examples/auto-routing.yaml) enabled, send `"model": "auto"` or choose a preference:

| Model | Prefer |
|---|---|
| `auto:cheap` | Lower estimated cost |
| `auto:fast` | Faster first token |
| `auto:best` | Higher configured quality for the task |
| `auto:local` | Local models, with allowed cloud fallback |

The gateway checks capabilities, context length, permissions, health and budget before ranking candidates. The default classifier makes no extra model call. **For local-only data, restrict the provider allowlist** rather than relying on `auto:local`.

### Provider presets

OpenAI · Anthropic · Google Gemini · xAI · DeepSeek · OpenRouter · Vercel AI Gateway · Cloudflare · AWS Bedrock

You can also connect an OpenAI-compatible server such as Ollama. [Add your first provider](TECHNICAL.md#set-up-a-provider-preset) or [inspect all nine presets](examples/providers-presets.yaml).

## Deploy with your agent

**Try the containers before renting a server.** In your own GitHub fork, open **Actions → Deployment check → Run workflow**. The [workflow](.github/workflows/deployment-check.yml) starts the real Compose stack and hosted image on a temporary Linux runner, exercises model and MCP requests, and checks what survives a restart. It uses synthetic credentials and local providers, publishes no endpoint and removes its volumes. [See the v0.0.1 deployment check](https://github.com/pablocaminog/agentgw/actions/runs/50396605965).

[Open the deployment assistant](https://pablocaminog.github.io/agentgw/) or open `docs/index.html` offline. Choose **Help me choose** or pick a deployment target, then click **Copy deployment prompt**. Paste it into your coding agent in the checkout. It will guide you through prerequisites, credential setup and verification. Copying the prompt runs nothing.

Prefer to do it yourself? Agent Gateway ships as one Go binary with local SQLite storage. Run **one instance per database** and keep the admin listener private.

| Where you want to run it | Get started |
|---|---|
| Your laptop | [Native binary for macOS or Linux](DEPLOY.md#native-binary) |
| A Docker host | [Docker Compose with persistent storage](DEPLOY.md#docker-compose) |
| A Linux server | [Dedicated systemd service](DEPLOY.md#linux-systemd) |
| A managed container | [Railway](DEPLOY.md#railway) · [Render](DEPLOY.md#render) · [Fly.io](DEPLOY.md#flyio) |

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/pablocaminog/agentgw)

Render opens a review for a paid service and persistent disk. The starter has no paid providers or approved tools. [Verify the running gateway](DEPLOY.md#verify-the-running-gateway) before connecting clients.

## Verify and operate

- **For people:** set `telemetry.dashboard: true` in your configuration, reload and open `http://127.0.0.1:8081/admin/analytics/` with an admin token. [Explore the dashboard](TECHNICAL.md#analytics-and-http-delivery).
- **For agents:** use `analytics_query` to spot a problem and `audit_query` to investigate the trace. Keep [Admin MCP](AGENTS.md) credentials separate from ordinary data clients.
- **For contributors:** run `make suite` for vet, race tests, acceptance checks and [simulated traffic](TECHNICAL.md#test-the-product-and-simulate-traffic). Use a [dedicated fixture](TECHNICAL.md#operate-and-troubleshoot) for live acceptance, never a production health probe.

[Ask a question](https://github.com/pablocaminog/agentgw/discussions) · [Report a bug](https://github.com/pablocaminog/agentgw/issues/new) · [Configuration schema](schemas/gateway.schema.json) · [Admin OpenAPI](api/openapi.yaml) · [Agent reference](llms.txt) · [Apache 2.0 license](LICENSE)
