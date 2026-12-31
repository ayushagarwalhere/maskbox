# Hosting maskbox

Hosted mode puts the dashboard, the vault API, the OAuth endpoints and the MCP endpoint behind one HTTPS domain, for example `https://maskbox.example.com`:

| Path | Goes to |
| --- | --- |
| `/mcp`, `/.well-known/oauth-protected-resource[/mcp]` | MCP server (resource server) |
| everything else (`/`, `/api/*`, `/oauth/*`, `/.well-known/oauth-authorization-server`, `/owner/*`) | vault API (dashboard + authorization server) |

One origin means the widget's **Unmask in maskbox** link works on a phone, and ChatGPT can connect with OAuth.

## What the server can and cannot see

- `vault.db` holds only ciphertext, salts, IVs and the wrapped key. Real values are encrypted and decrypted in your browser; your vault passphrase never reaches the server. Someone with full access to the server sees ciphertext, not your landlord's name.
- `aliases.db` holds the AI-safe side in plaintext: alias tokens, packs, safe notes, ratio labels, expiry. That is by design, it's what the MCP server serves to your AI apps. Keep safe notes vague (the dashboard's linter helps).
- The MCP server still has no access to `vault.db` and no crypto code (`tests/test_isolation.py`). In Docker it has no vault volume at all.
- Token storage: manual tokens, OAuth access tokens and refresh tokens are stored as SHA-256 hashes only.
- A hosted server you don't control could serve you modified JavaScript that leaks values as you decrypt them. Zero-knowledge storage does not protect against a malicious host. Host it yourself, or trust whoever hosts it.

## The owner login

Before this, the dashboard had no login: anyone who could reach port 8000 could read the ciphertext, change aliases, issue MCP tokens or wipe the vault. That was fine on localhost and is not fine on the internet. With `MASKBOX_HOSTED=1`:

- Every `/api/*` route and the dashboard page need an owner session. Without one the API answers `401 {"login_required": true}` and `/` redirects to `/owner/login`.
- The OAuth consent screen also needs the owner session, so only you can approve an app.
- The MCP server never runs in "open local mode"; every `/mcp` request needs a valid token.
- The vault API refuses to start without `MASKBOX_OWNER_PASSWORD_HASH` or with a non-HTTPS `MASKBOX_PUBLIC_URL` (fail closed).

Design:

- **A separate owner password, not the vault passphrase.** The passphrase must never reach the server, or zero-knowledge is gone. Use a different, long password (a password manager entry).
- **Only a hash is configured.** `python -m vault_api.oauth hash-password` prompts twice and prints `scrypt:32768:8:1:<salt>:<hash>` (scrypt, 32 MiB, random 16-byte salt). Put that in `MASKBOX_OWNER_PASSWORD_HASH`. It uses `:` separators so docker compose and shells do not expand it.
- **Session cookie.** On success the server sets `__Host-maskbox_owner`: 32 random bytes, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, 12 hours. Only its SHA-256 is stored (`owner_sessions` in `vault.db`). `Lax` rather than `Strict` because the consent page is reached by a top-level redirect from ChatGPT; writes are still CSRF-protected by the `X-Maskbox` header check and the Origin check.
- **Rotation ends sessions.** Each session records a fingerprint of the configured hash. Change the password hash and restart, and every existing session stops working.
- **Brute force.** scrypt makes each guess slow, and 10 failed attempts from one client IP within 15 minutes lock that IP out for the rest of the window.
- **Sign out:** `POST /owner/logout` deletes the session row.

This is one owner per deployment. There are no user accounts and no sign-up.

## Option A: a VPS with docker compose (best isolation)

Needs a Linux box with Docker, a domain whose A/AAAA record points at it, and ports 80 and 443 open.

```bash
git clone <your fork> maskbox && cd maskbox
pip install fastapi pydantic   # only for the hash helper; or run it inside the vault_api image
python -m vault_api.oauth hash-password
# -> scrypt:32768:8:1:....

cat > .env <<'ENV'
MASKBOX_DOMAIN=maskbox.example.com
MASKBOX_OWNER_PASSWORD_HASH=scrypt:32768:8:1:....
ENV

docker compose -f docker-compose.hosted.yml up -d --build
```

Caddy gets a Let's Encrypt certificate on first start. Open `https://maskbox.example.com/`, sign in with the owner password, then set up the vault as usual.

The compose file derives everything from `MASKBOX_DOMAIN`. Override any of these in `.env` if you need to:

| Variable | Default in hosted compose | Used by |
| --- | --- | --- |
| `MASKBOX_PUBLIC_URL` | `https://$MASKBOX_DOMAIN` | OAuth issuer; MCP resource is `$MASKBOX_PUBLIC_URL/mcp` |
| `MASKBOX_DASHBOARD_URL` | `https://$MASKBOX_DOMAIN/` | widget **Unmask** link |
| `MASKBOX_APP_DOMAIN` | `https://$MASKBOX_DOMAIN` | widget `_meta.ui.domain` |
| `MASKBOX_ALLOWED_HOSTS` | `$MASKBOX_DOMAIN` | MCP DNS-rebinding guard |
| `MASKBOX_MCP_RESOURCE` | unset | set only if the MCP endpoint lives at another URL |
| `MASKBOX_OAUTH_CIMD_HOSTS` | `chatgpt.com` | hosts whose client metadata documents the AS will fetch |
| `MASKBOX_OAUTH_ACCESS_TTL` / `MASKBOX_OAUTH_REFRESH_TTL` | `3600` / `2592000` seconds | token lifetimes |

Only Caddy publishes ports. The vault API and MCP server are reachable only on the compose network, and the MCP container mounts `aliases.db` and the access file read-only with no vault volume.

Backups: the dashboard's encrypted `.maskbox` export, or back up the `vault_data`, `aliases_data` and `access_data` volumes.

## Option B: Fly.io (one machine)

Fly runs one image per machine and volumes attach to a single machine, so `deploy/fly/` packs Caddy, the vault API and the MCP server into one image. Fly terminates TLS; Caddy listens on `:8080` and routes paths. Isolation there is by unix user instead of by container: the MCP process runs as user `mcp`, which cannot read `/data/vault` (mode 700, owned by `vault`), and it starts without `MASKBOX_VAULT_DB` in its environment. That is weaker than separate containers; use Option A if that matters to you.

```bash
cp deploy/fly/fly.toml fly.toml          # edit app name and the four URLs
fly launch --no-deploy --copy-config
fly volumes create maskbox_data --size 1 --region bom
fly secrets set MASKBOX_OWNER_PASSWORD_HASH='scrypt:32768:8:1:....'
fly deploy --dockerfile deploy/fly/Dockerfile
```

Keep exactly one machine (`fly scale count 1`): the SQLite files live on its volume, and short-lived OAuth state (consent requests and codes, 5–10 minutes) is kept in memory. For a custom domain: `fly certs add maskbox.example.com`, then change the URLs in `fly.toml` and redeploy.

## Connect ChatGPT

See [CHATGPT-APP.md](CHATGPT-APP.md#add-it-to-chatgpt). In short: app URL `https://maskbox.example.com/mcp`, authentication **OAuth**. ChatGPT discovers everything else from the metadata.

## Checks after deploying

```bash
curl -s https://maskbox.example.com/.well-known/oauth-authorization-server | head
curl -s https://maskbox.example.com/.well-known/oauth-protected-resource/mcp
curl -si -X POST https://maskbox.example.com/mcp | grep -i www-authenticate   # 401 + resource_metadata
curl -si https://maskbox.example.com/api/aliases | head -1                     # 401: login required
```
