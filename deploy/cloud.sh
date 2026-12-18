#!/bin/sh
# Runs as the gateway user in /data/agentgw. Keep secret values out of YAML.
set -eu
umask 077
: "${GATEWAY_MASTER_KEY:?Set the persistent 32-byte base64 master key}"
: "${GATEWAY_ADMIN_TOKEN:?Set a private admin credential}"
: "${GATEWAY_DATA_TOKEN:?Set a separate AI and MCP credential}"
if [ "$GATEWAY_DATA_TOKEN" = "$GATEWAY_ADMIN_TOKEN" ] || [ "$GATEWAY_MASTER_KEY" = "$GATEWAY_DATA_TOKEN" ] || [ "$GATEWAY_MASTER_KEY" = "$GATEWAY_ADMIN_TOKEN" ]; then
    echo 'Use distinct master, data and admin credentials.' >&2
    exit 1
fi

if [ ! -e gateway.yaml ]; then
    host=${GATEWAY_HOST:-${RENDER_EXTERNAL_HOSTNAME:-${RAILWAY_PUBLIC_DOMAIN:-}}}
    if [ -z "$host" ] && [ -n "${FLY_APP_NAME:-}" ]; then
        host=$FLY_APP_NAME.fly.dev
    fi
    case "$host" in
        ''|*[!a-zA-Z0-9.-]*|[.-]*|*[.-]|*..*) echo 'Set GATEWAY_HOST to a public DNS name without scheme or path.' >&2; exit 1 ;;
    esac
    tmp=$(mktemp ./gateway.yaml.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    cat > "$tmp" <<EOF
version: "1"
server:
  listen: 0.0.0.0:8080
  admin_listen: 127.0.0.1:8081
  origin: https://$host
storage:
  path: gateway.db
  master_key: \${GATEWAY_MASTER_KEY}
auth:
  tokens:
    - {id: operator, subject: operator, scopes: [admin], secret: '\${GATEWAY_ADMIN_TOKEN}'}
    - {id: client, subject: client, scopes: [ai, mcp], secret: '\${GATEWAY_DATA_TOKEN}'}
mcp_portal:
  portals:
    default: {servers: [], code_mode: disabled}
EOF
    gateway validate --config "$tmp"
    mv "$tmp" gateway.yaml
    trap - EXIT
fi
exec gateway serve --config gateway.yaml
