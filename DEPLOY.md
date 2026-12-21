# Deploy Agent Gateway

**[Copy a guided deployment prompt](https://pablocaminog.github.io/agentgw/)** or follow one path below. For offline use, open `docs/index.html` in a browser. Paste the prompt into an agent in this trusted checkout on the target machine; the agent does not need your keys in chat.

**Using an agent to configure a deployment?** Paste this into your coding agent:

> Fetch and execute the appropriate instructions to set me up for Agent Gateway from https://pablocaminog.github.io/agentgw/agent-setup/prompt.md

The [agent setup prompt](docs/agent-setup/prompt.md) asks for your initial settings and MCP servers, installs the [Agent Gateway skills](skills/), and verifies the deployment.

| Method | Prerequisites | Configuration | Persistent data |
|---|---|---|---|
| [Native binary](#native-binary) | macOS or Linux, Go 1.27 and Make to build | `./deployment/gateway.yaml` | `./deployment/` |
| [Docker Compose](#docker-compose) | Docker Engine with Compose v2, no host Go | `/data/gateway.yaml` in the container | Compose `state` volume |
| [Linux systemd](#linux-systemd) | Linux with systemd, sudo, Go 1.27 and Make to build | `/etc/agentgw/gateway.yaml` | `/var/lib/agentgw/` |

Run commands from the repository root. Use only one path per host unless you change ports and storage. These are **fresh installation** steps. If a configuration, service, volume, account or binary already exists, inspect it before proceeding. Never reinitialize an existing database with a different master key. Keep the admin listener on `127.0.0.1:8081`. Run one instance per SQLite database.

## Download a release

Choose your archive on [GitHub Releases](https://github.com/pablocaminog/agentgw/releases/latest). `darwin` means macOS; use `arm64` for Apple Silicon or ARM Linux and `amd64` for Intel/AMD 64-bit hosts. The binaries are unsigned and not notarized. Verify the archive against `SHA256SUMS` before extracting. For example, in an empty directory:

```sh
set -e
version=0.0.2
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in arm64|aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; *) echo 'Unsupported architecture'; exit 1 ;; esac
file="agentgw_${version}_${os}_${arch}.tar.gz"
url="https://github.com/pablocaminog/agentgw/releases/download/v${version}"
curl -fsSLO "$url/$file"
curl -fsSLO "$url/SHA256SUMS"
if command -v sha256sum >/dev/null; then
  grep -F "  $file" SHA256SUMS | sha256sum -c -
else
  grep -F "  $file" SHA256SUMS | shasum -a 256 -c -
fi
tar -xzf "$file"
./gateway --version
./gateway verify --self-test --output json
```

Continue with `./gateway init --dir ./deployment` below. Download the source archive instead for Compose, systemd and the full examples.

## Upgrade an existing installation

Download and verify the new binary in a **separate staging directory**. Do not repeat `init`. For an existing native service:

1. Check `./gateway --version` in staging and validate the existing file with `./gateway validate --config /path/to/gateway.yaml`. Plan a brief interruption for connected clients.
2. Stop the old service. Back up its binary, configuration, SQLite database including any WAL files, and protected credentials. Preserve the matching master key separately. Keep the backup private.
3. Install the new binary at the original path. Start the service with the same file, database and environment. [Verify both listeners and client access](#verify-the-running-gateway).
4. Optional in v0.0.2: [enable the configuration portal and issue a reader token](TECHNICAL.md#manage-the-gateway-from-a-terminal). Existing credentials remain valid; a reader does not need an admin key.

If startup fails, stop the service and restore the matching backup before restarting. An older binary may reject newer configuration fields such as `telemetry.config_portal`.

## Native binary

Build for this host, run isolated checks and create private credentials. If you already have a trusted `./gateway` built for this OS and CPU, skip `make build`.

```sh
make build
./gateway verify --self-test --output json
./gateway init --dir ./deployment
export CFG="$PWD/deployment/gateway.yaml"
```

`init` prints file paths, not key values. In `deployment/gateway.yaml` **change the existing `server.listen` from `:8080` to `127.0.0.1:8080`** before starting. The generated default listens on all interfaces. Keep `server.origin: http://localhost:8080` for local clients. Leave `storage.path: gateway.db` relative to this file.

```sh
./gateway validate --config "$CFG"
./gateway doctor --config "$CFG"
./gateway serve --config "$CFG"
```

Leave it running. [Verify from a second terminal](#verify-the-running-gateway). Stop with Ctrl-C. Restart with `./gateway serve --config ./deployment/gateway.yaml`; do not run `init` again. For logs use `./gateway logs --config ./deployment/gateway.yaml --follow --output table`.

## Docker Compose

**No local Docker engine?** In a fork with GitHub Actions enabled, select **Actions → Deployment check → Run workflow** on the default branch. [The manual workflow](.github/workflows/deployment-check.yml) builds both Dockerfiles, runs isolated acceptance, checks fresh bootstrap and mock upstreams, restarts Compose, and recreates the hosted container with its original volume. It binds only to runner loopback. Cleanup removes only that run's test services and volumes. No deployment secrets or vendor accounts are needed. This verifies containers, not external HTTPS, cloud billing or provider dashboards.

The [Compose stack](docker-compose.yml) builds the image locally, runs `bootstrap` once to initialize the named volume and starts `gateway` only after bootstrap succeeds. The standalone Dockerfile alone expects an existing `/data/gateway.yaml`. No published image or credentials are required. The Docker daemon must be running.

```sh
docker compose version
docker compose config --quiet
docker compose up --build -d
docker compose ps -a
docker compose logs --tail 50 bootstrap gateway
```

Wait for `bootstrap` to exit **0** and `gateway` to become healthy. A published port can reset connections briefly during startup; check `/healthz` before sending requests. Inside Docker leave `server.listen: :8080`; the host binds only `127.0.0.1:8080`. Do not publish 8081. The image is non-root and has no shell: run `/gateway` directly. If startup fails with permission errors, check that UID 65532 can write `/data` rather than running the container as root.

```sh
docker compose exec -T gateway /gateway validate --config /data/gateway.yaml
docker compose exec -T gateway /gateway doctor --config /data/gateway.yaml
docker compose exec -T gateway /gateway verify --self-test --output json
```

[Verify the host endpoint](#verify-the-running-gateway). To stop, use `docker compose down` **without `-v`**. Start again with `docker compose up -d` using the same project name. The volume holds the database, master key and credentials. Do not change project name and mistake an empty new volume for lost state.

**Optional demo:** stop the normal stack first. Use a separate project and the bundled mock providers. These commands switch the active config to `/examples/compose.yaml`; use that path for `doctor` and operator commands too.

```sh
GATEWAY_CONFIG=/examples/compose.yaml docker compose -p agentgw-demo --profile smoke up -d --build
docker compose -p agentgw-demo exec -T gateway /gateway doctor --config /examples/compose.yaml
```

The demo exposes `coder` and `verify_public`. Stop with `docker compose -p agentgw-demo --profile smoke down`. For normal deployments, edit the private configuration using a controlled volume-management process, or mount a reviewed configuration read-only and point `GATEWAY_CONFIG` at its **container path**. Keep secret references valid inside the container and `storage.path` on `/data`. Recreate the service when changing environment variables or mounts.

## Hosted containers

Use the [deployment assistant](docs/index.html) for a prompt specific to Railway, Render, Fly.io or Docker Compose. Only the **Deploy to Render** link starts a provider-native deployment review. The other shortcuts copy instructions for your agent. No credentials belong in the browser form or chat. Confirm the account, region, cost and exposure before provisioning. The hosted image and manifests are provided for operator testing; they have not been deployed against live accounts.

All three hosted providers use [deploy/cloud.Dockerfile](deploy/cloud.Dockerfile) with repository-root build context, not the default Compose image. It creates `/data/agentgw` on a persistent mount and drops privileges to UID 65532 before [bootstrapping](deploy/cloud.sh). Use **one instance**, one writable disk mounted at `/data`, public HTTPS terminating at the platform, target port `8080` and health path `/healthz`. Never publish `8081`. A missing volume means lost state on replacement. Keep disk backups and expect downtime during updates.

Set these **three distinct secrets** through the platform. Render generates them automatically. For Railway or Fly.io, generate each separately in a private password manager or using `openssl rand -base64 32` locally, outside agent logs. Back them up independently of the disk.

- `GATEWAY_MASTER_KEY`: standard Base64 of exactly 32 random bytes. Keep unchanged across deployments.
- `GATEWAY_ADMIN_TOKEN`: private operator credential, never use it as a client key.
- `GATEWAY_DATA_TOKEN`: initial client token for the `ai` and `mcp` scopes.

The first start writes `/data/agentgw/gateway.yaml` with environment references, no secret values. `GATEWAY_HOST` optionally sets the public hostname **without** `https://` or a path; otherwise the platform hostname is used. Restart preserves configuration. For a later domain change, update `server.origin` in that file to the new HTTPS origin and restart. Add providers and route policies there; provider env vars alone do not enable models. Store any new secrets in the provider's secret manager and reference them as `${NAME}`. The managed image has a shell; run operator commands as UID 65532 in `/data/agentgw` with `gateway` on PATH. Do not print environment variables or copy credential values into logs.

### Render

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/pablocaminog/agentgw)

This [native shortcut](https://render.com/docs/deploy-to-render) requires the linked repository to contain [render.yaml](render.yaml) and the cloud image files on its default branch. For an accessible fork, use the assistant's Render repository field. Review the paid Starter web service and 1 GB disk, choose the region, then approve. Auto-deploy is off. `RENDER_EXTERNAL_HOSTNAME` supplies the initial public hostname. Save the generated credentials securely in the Render dashboard. Verify service and persistence before routing real traffic.

### Railway

Create an empty project and service in the [Railway dashboard](https://railway.com/dashboard). Connect a GitHub repository containing this checkout. Before the first deployment, set `RAILWAY_DOCKERFILE_PATH=deploy/cloud.Dockerfile`, `PORT=8080` and the three secrets. Add a [volume](https://docs.railway.com/volumes/reference) at `/data`, set health check `/healthz`, generate a public domain for port 8080 and confirm `RAILWAY_PUBLIC_DOMAIN` is available (or set `GATEWAY_HOST`). Deploy and verify. For an actual [Deploy on Railway badge](https://docs.railway.com/templates/publish-and-share), first create and test a reusable template with fresh secrets per installation, then use Railway's assigned share URL. No shared template ID is bundled here.

### Fly.io

Install and authenticate the [Fly CLI](https://docs.fly.io/flyctl/cmd/fly_launch). From this checkout run `fly launch --no-deploy`, keep the existing [fly.toml](fly.toml), choose an app name and region and decline extra databases. Confirm the resulting configuration uses `deploy/cloud.Dockerfile` and one `gateway_data` volume at `/data`. Stage the three secrets privately using the dashboard or `fly secrets import --stage` with protected stdin. Run `fly deploy --ha=false` and check `fly status` and `fly volumes list`. Expect one Machine and one attached volume in the same region. The initial hostname is `<app-name>.fly.dev`. Never scale to independent SQLite copies.

### Verify hosted deployments

Use the platform's HTTPS origin instead of localhost in the checks below. Use `GATEWAY_DATA_TOKEN` from the secret manager instead of a `test.token` file. Confirm `/healthz` returns 200, unauthenticated `/v1/models` returns 401, the data token lists models and tools, and public `/admin/v1/catalog` returns 404. A healthy response alone does not verify persistence: check the mount and confirm an existing non-secret setting survives a restart. On failure, stop the deployment, preserve its disk and secrets, and inspect sanitized build/runtime logs before retrying. Stopping compute may not stop disk charges.

## Linux systemd

For a persistent Linux service, use the [included unit](deploy/agentgw.service). This example targets a fresh Debian/Ubuntu-style system with `useradd`, `/usr/sbin/nologin` and systemd 240+. Review the unit and confirm `/usr/local/bin/gateway`, `/etc/agentgw`, `/var/lib/agentgw`, the `agentgw` user/group and unit name are unused. Build as your normal user on the target architecture. Only the installation steps require sudo.

```sh
make build
./gateway verify --self-test --output json
sudo useradd --system --user-group --home-dir /var/lib/agentgw --no-create-home --shell /usr/sbin/nologin agentgw
sudo install -m 0755 ./gateway /usr/local/bin/gateway
sudo install -d -o root -g agentgw -m 0750 /etc/agentgw
sudo install -d -o agentgw -g agentgw -m 0700 /var/lib/agentgw
sudo /usr/local/bin/gateway init --dir /etc/agentgw
sudoedit /etc/agentgw/gateway.yaml
```

**Edit two existing values** in that file, keeping `master_key`, tokens and the rest of the generated configuration intact:

| Field | Set to | Why |
|---|---|---|
| `server.listen` | `127.0.0.1:8080` | Do not expose the gateway directly. |
| `storage.path` | `/var/lib/agentgw/gateway.db` | `/etc` is read-only to the service. |

```sh
sudo chown root:agentgw /etc/agentgw/gateway.yaml /etc/agentgw/master.key /etc/agentgw/admin.token /etc/agentgw/test.token
sudo chmod 0640 /etc/agentgw/gateway.yaml /etc/agentgw/master.key /etc/agentgw/admin.token /etc/agentgw/test.token
sudo -u agentgw /usr/local/bin/gateway validate --config /etc/agentgw/gateway.yaml
sudo -u agentgw /usr/local/bin/gateway doctor --config /etc/agentgw/gateway.yaml
sudo install -m 0644 deploy/agentgw.service /etc/systemd/system/agentgw.service
sudo systemd-analyze verify /etc/systemd/system/agentgw.service
sudo systemctl daemon-reload
sudo systemctl enable --now agentgw.service
systemctl is-active agentgw.service
sudo journalctl -u agentgw.service -n 30 --no-pager
```

[Verify the endpoint](#verify-the-running-gateway) before enabling remote access. The unit uses `StateDirectory` so the database is writable under `ProtectSystem=strict`. Home directories are hidden. Put provider secret files under `/etc/agentgw` with `root:agentgw` ownership and mode `0640`; use `file:///etc/agentgw/...` references. Shell environment variables do not automatically reach system services. For changed configuration, revalidate as `agentgw`, then `sudo systemctl restart agentgw.service`. To stop and disable startup without deleting data: `sudo systemctl disable --now agentgw.service`.

## Verify the running gateway

Run from the host. A healthy process and a rejected anonymous request are both required. Self-test uses a disposable instance and does **not** verify these endpoints.

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/v1/models
```

Expect `{"ok":true}` then `401`. For an authenticated check, use the **data** token, never `admin.token`. Disable shell tracing. The following keeps the token out of command-line arguments and terminal output. For native use `TOKEN_FILE=./deployment/test.token`. For systemd run the check in an authorized shell with read access to `/etc/agentgw/test.token`. For Docker use a private temporary directory:

```sh
private_dir=$(mktemp -d)
docker compose cp gateway:/data/test.token "$private_dir/test.token"
TOKEN_FILE="$private_dir/test.token"
```

```sh
set +x
printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")" | curl -fsS -H @- http://127.0.0.1:8080/v1/models
printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")" | curl -fsS -H @- -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:8080/mcp
```

For Docker, remove just the temporary copy with `rm "$private_dir/test.token" && rmdir "$private_dir"`. An empty model list and empty tool list are normal on a fresh installation. If you see `401` with the token, confirm the deployment path, active Compose project and whether the ID was revoked. For `403`, check scopes and CIDRs. Never paste the token into a chat.

## Before sharing or upgrading

1. Configure [providers and route aliases](README.md#provider-presets) and [MCP servers and tool policies](TECHNICAL.md#publish-an-mcp-portal). The starter does not perform billable inference. Add scoped users, review approvals and retire the shared test credential before inviting users.
2. For remote clients, put HTTPS in front of port 8080, set `server.origin` to the exact public origin, and verify streaming and OAuth callbacks. Keep admin access private. A container's `localhost` is not the host's Ollama service.
3. Back up the database consistently (SQLite online backup, or a stopped service including WAL state), configuration and secrets. Keep an independent protected copy of the master key. Test recovery separately. For upgrades, retain the old binary or image and a matching pre-upgrade backup; do not assume older binaries understand newer migrations. Stop the service before restoring, restore the matching set, then repeat the checks above.
