#!/bin/bash
# Lay out /data (the Fly volume) and run Caddy, the vault API and the MCP server
# as three separate unix users. Exit if any of them stops.
#
#   /data/vault    vault:maskbox 0700  files 0600  MCP user cannot even list it
#   /data/aliases  vault:maskbox 0750  files 0640  MCP user reads, cannot write
#   /data/access   vault:maskbox 0750  files 0640  MCP user reads, cannot write
#   /data/audit    mcp:maskbox   2770  files 0660  MCP appends the log; vault reads/clears it
set -euo pipefail

mkdir -p /data/vault /data/aliases /data/audit /data/access /data/caddy
chown -R vault:maskbox /data/vault /data/aliases /data/access
chmod 0700 /data/vault
chmod 0750 /data/aliases /data/access
find /data/vault -type f -exec chmod 0600 {} +
find /data/aliases /data/access -type f -exec chmod 0640 {} +
chown -R mcp:maskbox /data/audit
chmod 2770 /data/audit
find /data/audit -type f -exec chmod 0660 {} +
chown -R web:web /data/caddy
chmod 0700 /data/caddy

export MASKBOX_DATA_DIR=/data/aliases
export MASKBOX_VAULT_DB=/data/vault/vault.db
export MASKBOX_ALIASES_DB=/data/aliases/aliases.db
export MASKBOX_AUDIT_LOG=/data/audit/mcp_audit.jsonl
export MASKBOX_ACCESS_FILE=/data/access/mcp_access.json
# Fly's edge proxy sets Fly-Client-IP and overwrites any value the client sent.
export MASKBOX_TRUSTED_IP_HEADER="${MASKBOX_TRUSTED_IP_HEADER:-Fly-Client-IP}"

# umask 027: vault files come out 0640, so the maskbox group (the MCP user) can read, not write.
(umask 027 && exec setpriv --reuid=vault --regid=maskbox --init-groups \
  uvicorn vault_api.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers) &
# umask 007: audit and proposal files come out 0660 for the vault API to read and clear.
(umask 007 && exec setpriv --reuid=mcp --regid=maskbox --init-groups \
  env -u MASKBOX_VAULT_DB -u MASKBOX_OWNER_PASSWORD_HASH \
  python mcp_server/server.py --transport streamable-http --host 127.0.0.1 --port 8001) &
# Caddy runs unprivileged on :8080; Fly terminates TLS in front of it.
(exec setpriv --reuid=web --regid=web --init-groups \
  env -i PATH="$PATH" HOME=/data/caddy XDG_DATA_HOME=/data/caddy XDG_CONFIG_HOME=/data/caddy \
  MASKBOX_SITE_ADDRESS="$MASKBOX_SITE_ADDRESS" MASKBOX_VAULT_UPSTREAM="$MASKBOX_VAULT_UPSTREAM" \
  MASKBOX_MCP_UPSTREAM="$MASKBOX_MCP_UPSTREAM" \
  caddy run --config /etc/caddy/Caddyfile --adapter caddyfile) &

wait -n
exit 1
