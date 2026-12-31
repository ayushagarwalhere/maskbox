#!/bin/bash
# Lay out /data (the Fly volume) so the MCP user can read aliases and token hashes
# but never the vault, then run all three processes. Exit if any of them stops.
set -euo pipefail

mkdir -p /data/vault /data/aliases /data/audit /data/access
chown vault:maskbox /data/vault /data/aliases /data/access
chmod 700 /data/vault
chmod 755 /data/aliases /data/access
chown mcp:maskbox /data/audit
chmod 2775 /data/audit
umask 002

export MASKBOX_DATA_DIR=/data/aliases
export MASKBOX_VAULT_DB=/data/vault/vault.db
export MASKBOX_ALIASES_DB=/data/aliases/aliases.db
export MASKBOX_AUDIT_LOG=/data/audit/mcp_audit.jsonl
export MASKBOX_ACCESS_FILE=/data/access/mcp_access.json

setpriv --reuid=vault --regid=maskbox --init-groups \
  uvicorn vault_api.main:app --host 127.0.0.1 --port 8000 &
setpriv --reuid=mcp --regid=maskbox --init-groups \
  env -u MASKBOX_VAULT_DB -u MASKBOX_OWNER_PASSWORD_HASH \
  python mcp_server/server.py --transport streamable-http --host 127.0.0.1 --port 8001 &
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile &

wait -n
exit 1
