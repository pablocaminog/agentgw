#!/usr/bin/env bash
# Run only on the disposable Actions host. Never attach to a user's Compose volume.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && $COMPOSE_PROJECT_NAME == "gateway-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" ]]
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=http://127.0.0.1:8080

ready() {
  # Docker can accept TCP and reset the socket before the gateway is listening.
  # Retry only this idempotent readiness probe, never a tool or inference request.
  curl --retry 12 --retry-all-errors --retry-delay 1 --max-time 4 -fsS "$base/healthz" -o "$work/health.json"
  jq -e '.ok == true' "$work/health.json" >/dev/null
  [[ $(curl -sS -o /dev/null -w '%{http_code}' "$base/v1/models") == 401 ]]
  [[ $(curl -sS -o /dev/null -w '%{http_code}' "$base/admin/v1/catalog") == 404 ]]
  echo 'Healthy; anonymous inference rejected; admin endpoint not exposed'
}

api() {
  curl -fsS --max-time 10 -H "@$work/header" -H 'Content-Type: application/json' "$@"
}

empty_catalog() {
  api "$base/v1/models" | jq -e '.data == []' >/dev/null
  api "$base/mcp" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq -e '.result.tools == []' >/dev/null
  echo 'Authenticated empty model and MCP catalogs passed'
}

echo '::group::Fresh Compose deployment'
docker compose up --no-build -d bootstrap gateway
ready
docker compose cp gateway:/data/test.token "$work/data.token"
printf 'Authorization: Bearer %s\n' "$(cat "$work/data.token")" > "$work/header"
empty_catalog
docker compose exec -T gateway /gateway admin config telemetry --token-file /data/admin.token | jq -e '.config_portal == false' >/dev/null
docker compose down
echo '::endgroup::'

echo '::group::Recreate with local providers and original credentials'
export GATEWAY_CONFIG=/examples/compose.yaml
docker compose up --no-build -d fixtures
docker compose up --no-build -d gateway
ready
docker compose exec -T gateway /gateway doctor --config "$GATEWAY_CONFIG" | jq -e 'all(.[]; . == true)' >/dev/null
api "$base/v1/models" | jq -e 'any(.data[]; .id == "coder")' >/dev/null
api "$base/mcp" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq -e '[.result.tools[].name] == ["verify_public"]' >/dev/null
api "$base/mcp" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"verify_public","arguments":{}}}' | jq -e '.result.content[0].text == "verify-ok"' >/dev/null
api "$base/v1/chat/completions" -H 'X-Trace-Id: deployment-check' -d '{"model":"coder","messages":[{"role":"user","content":"hello"}]}' | jq -e '.choices[0].message.content == "verify-ok"' >/dev/null
docker compose exec -T gateway /gateway admin config catalog --token-file /data/admin.token | jq -e 'any(.[]; .name == "verify_public" and .status == "approved")' >/dev/null
echo 'Model listing, policy-filtered MCP discovery, tool execution and chat passed'
docker compose restart gateway
ready
docker compose exec -T gateway /gateway logs --config "$GATEWAY_CONFIG" --trace-id deployment-check | jq -se 'any(.[]; .status == 200 and .plane == "ai_gateway")' >/dev/null
echo 'SQLite audit event survived restart'
docker compose down
echo '::endgroup::'

echo '::group::Hosted Dockerfile with persistent disk'
name=$COMPOSE_PROJECT_NAME-hosted
volume=$COMPOSE_PROJECT_NAME-data
docker volume create "$volume" >/dev/null
for key in GATEWAY_MASTER_KEY GATEWAY_ADMIN_TOKEN GATEWAY_DATA_TOKEN; do
  value=$(openssl rand -base64 32)
  echo "::add-mask::$value"
  export "$key=$value"
done
printf 'Authorization: Bearer %s\n' "$GATEWAY_DATA_TOKEN" > "$work/header"
for domain in first.example.org replacement.example.org; do
  docker run -d --name "$name" -p 127.0.0.1:8080:8080 -v "$volume:/data" \
    -e GATEWAY_MASTER_KEY -e GATEWAY_ADMIN_TOKEN -e GATEWAY_DATA_TOKEN \
    -e RENDER_EXTERNAL_HOSTNAME="$domain" gateway:hosted >/dev/null
  ready
  empty_catalog
  docker exec --user 65532:65532 "$name" gateway admin config server | jq -e '.origin == "https://first.example.org"' >/dev/null
  docker exec --user 65532:65532 "$name" grep -Fq 'origin: https://first.example.org' /data/agentgw/gateway.yaml
  docker stop "$name" >/dev/null
  docker rm "$name" >/dev/null
done
echo 'Hosted configuration survived container replacement'
echo '::endgroup::'
