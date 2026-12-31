# maskbox as a ChatGPT app

maskbox's MCP server is also a ChatGPT app built on the OpenAI Apps SDK. ChatGPT talks to it over streamable HTTP at `/mcp`, reads your alias tokens and safe notes, and shows them in a small card widget. Real values never leave the vault: the MCP server has no access to the vault database and no crypto code (enforced by `tests/test_isolation.py`).

The same server still runs over stdio for Claude Desktop and Cursor.

## Tools

| Tool | What it does | Annotations |
| --- | --- | --- |
| `list_aliases` | Active alias tokens with safe notes, pronouns, style, variants. Optional `pack`. Hides expired burner contexts, respects pack scope. Widget: alias cards. | read-only |
| `get_alias_context` | One alias plus the exact tokens the model may write (`[[LANDLORD]]`, `[[LANDLORD:first]]` ...). Widget: alias card. | read-only |
| `draft_with_aliases` | No `draft`: drafting rules plus available tokens. With a `draft`: checks every token, lists unknown ones, returns an `unmask_url`. Widget: draft card with an **Unmask in maskbox** button. | read-only |
| `privacy_check` | Flags emails, UPI handles, phone numbers (Indian `+91 98765 43210` / `09876543210` / `9876543210`, international `+44 20 7946 0958`, US `(415) 555-0134`), payment cards (Luhn-checked; other 13–19 digit runs are flagged as account numbers), Aadhaar (`2345 6789 0123`), PAN, SSN, IFSC, IBAN, long account numbers, exact amounts and links. Returns a scrubbed copy with `[[TEMP_*]]` tokens; each match is replaced whole, so no digits are left behind. Matched values are never echoed or logged. Widget: privacy card. | read-only |
| `search_context` | Keyword search over tokens, notes, tags and ratio labels. Widget: alias cards. | read-only |
| `list_packs` | Packs this connection may read, with counts. Widget: pack chips. | read-only |
| `propose_note` | Queues a safe-note suggestion in the dashboard's **Pending Review** list. Never writes `aliases.db`. Widget: "queued for review" card. | not read-only, not destructive |

Every tool sets `readOnlyHint`, `destructiveHint` and `openWorldHint` explicitly (`openWorldHint: false`: the server only reads your own vault metadata).

About `privacy_check`: text the user typed into ChatGPT has already been seen by the model. The tool is a check before the text is reused, forwarded or saved, and a nudge to use the dashboard's **Paste & Scrub** next time. It is pattern-based: it misses names and quasi-identifiers, and it cannot match your saved vault entries because the MCP server cannot see them.

### Widget

- One template: `ui://widget/maskbox-cards-v2.html`, MIME type `text/html;profile=mcp-app` (the MCP Apps type the current Apps SDK docs use). Tools link to it with both `_meta.ui.resourceUri` and the ChatGPT alias `_meta["openai/outputTemplate"]`.
- Plain HTML/CSS/JS in `mcp_server/widget.html`. No network, no storage, no remote assets; the CSP lists no domains (`connectDomains: []`, `resourceDomains: []`). Text is inserted with `textContent` only.
- `_meta.ui.domain` (and the alias `openai/widgetDomain`) is set from `MASKBOX_APP_DOMAIN`, falling back to the dashboard origin.
- Light and dark follow `window.openai.theme` (and `openai:set_globals` updates). Outside ChatGPT it falls back to the MCP Apps postMessage bridge (`ui/initialize`, `ui/notifications/tool-result`).
- **Unmask in maskbox** opens `MASKBOX_DASHBOARD_URL#draft=...` with `window.openai.openExternal({ href, redirectUrl: false })`. The draft travels only in the URL fragment, which browsers never send to a server. After you unlock the vault, the dashboard opens Paste & Unmask with the draft filled in and swaps tokens for real values locally.
  - Why `redirectUrl: false`: per the Apps SDK reference, for approved redirect targets (`openai/widgetCSP.redirect_domains`, which lists the dashboard origin) ChatGPT appends `?redirectUrl=...` by default. Appended to a URL that ends in `#draft=...`, that text would land inside the fragment and corrupt the draft, so the widget turns it off.
  - **Localhost caveat:** with the default `http://localhost:8000/`, the button only works in a browser on the machine running maskbox. On a phone, or when ChatGPT runs elsewhere, it opens nothing useful. Use **Copy draft** instead and paste into Paste & Unmask, or host the dashboard over HTTPS and set `MASKBOX_DASHBOARD_URL` (for example `https://maskbox.example.com/`). The dashboard is zero-knowledge either way: real values are decrypted only in your browser.
- **Copy draft** copies the tokenized draft (Clipboard API, with a select-and-copy fallback for sandboxed or mobile webviews).
- Each card ends with one short line on why it is safe or what to watch for.
- If you change `widget.html`, bump the version in `WIDGET_URI` (`server.py`); ChatGPT caches templates by URI.

## Run locally

```bash
pip install -r requirements.txt          # needs mcp>=2.1
uvicorn vault_api.main:app --port 8000   # dashboard + vault API
python mcp_server/server.py --transport streamable-http --port 8001
```

The MCP endpoint is `http://localhost:8001/mcp`. Or with Docker:

```bash
docker compose up --build   # dashboard :8000, MCP http://localhost:8001/mcp (loopback only)
```

Quick check without ChatGPT (MCP Inspector, needs Node):

```bash
npx @modelcontextprotocol/inspector   # Transport: Streamable HTTP, URL: http://localhost:8001/mcp
```

### Environment

| Variable | Purpose |
| --- | --- |
| `MASKBOX_ALIASES_DB`, `MASKBOX_AUDIT_LOG`, `MASKBOX_ACCESS_FILE` | Same as before: alias metadata (read-only), audit log, token hashes. |
| `MASKBOX_ALLOWED_HOSTS` | Public tunnel hostname(s), comma-separated. Without this the SDK's DNS-rebinding guard answers 421 to tunnel traffic. |
| `MASKBOX_MCP_TOKEN` | Fallback token when the client sends no `Authorization` header (stdio, or a no-auth developer-mode test). |
| `MASKBOX_PUBLIC_URL` | Public HTTPS origin, e.g. `https://maskbox.example.com`. OAuth issuer; the MCP resource is `$MASKBOX_PUBLIC_URL/mcp`; its host is added to allowed hosts. |
| `MASKBOX_MCP_RESOURCE`, `MASKBOX_AUTH_SERVER_URL` | Only when the MCP endpoint and the vault API are on different origins (local testing). |
| `MASKBOX_HOSTED` | `1` in hosted mode: owner login required, MCP never runs open. See [HOSTING.md](HOSTING.md). |
| `MASKBOX_DASHBOARD_URL` | Where **Unmask in maskbox** opens. Default `http://localhost:8000/`. For a hosted deployment use the dashboard's HTTPS URL, e.g. `https://maskbox.example.com/`. Its origin also goes into `openai/widgetCSP.redirect_domains`. |
| `MASKBOX_APP_DOMAIN` | The app's domain for `_meta.ui.domain` / `openai/widgetDomain` (an origin such as `https://maskbox.example.com`). The Apps SDK reference marks `ui.domain` as required when submitting an app with UI. Defaults to the origin of `MASKBOX_DASHBOARD_URL`. |
| `MASKBOX_ALLOWED_PACKS` | Process-wide pack filter when no tokens exist. |

## Access control

Two kinds of credentials, both checked by the MCP server with the same SHA-256 hash lookup against `MASKBOX_ACCESS_FILE`. The server re-reads that file on every request, so revoking or pressing **Panic lock** takes effect at once.

- **OAuth 2.1 (ChatGPT, and any MCP client that supports MCP authorization).** You approve the app on maskbox's consent screen and tick the packs it may read. No token to copy.
- **Manual per-pack tokens (Claude Desktop, Cursor, scripts, MCP Inspector).** Issue one in the dashboard (**Security & MCP**) and send `Authorization: Bearer <token>` on each HTTP request, or set `MASKBOX_MCP_TOKEN` for stdio.

Once any token or OAuth connection exists (or always, with `MASKBOX_HOSTED=1`), a request to `/mcp` without a valid token gets:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://maskbox.example.com/.well-known/oauth-protected-resource/mcp", scope="aliases:read"
```

An invalid, revoked or expired token gets the same plus `error="invalid_token"`.

### OAuth design

`vault_api` is the authorization server; `mcp_server` is the resource server. They share nothing but the access file, so the MCP server still has no vault access and no crypto code (`tests/test_isolation.py` still passes).

| Endpoint | Served by | Notes |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` and `.../mcp` | MCP server | RFC 9728: `resource` (`$MASKBOX_PUBLIC_URL/mcp`), `authorization_servers`, `scopes_supported: ["aliases:read"]` |
| `GET /.well-known/oauth-authorization-server` | vault API | RFC 8414: `code_challenge_methods_supported: ["S256"]`, `token_endpoint_auth_methods_supported: ["none"]`, `registration_endpoint`, `client_id_metadata_document_supported: true`, `authorization_response_iss_parameter_supported: true` |
| `POST /oauth/register` | vault API | RFC 7591 dynamic registration (public clients; https or loopback redirect URIs only) |
| `GET/POST /oauth/authorize` | vault API | Consent screen in the dashboard's style. PKCE S256 required. `resource` must be this server's MCP URL (RFC 8707). Responses carry `iss` (RFC 9207). |
| `POST /oauth/token` | vault API | `authorization_code` and `refresh_token` grants |
| `POST /oauth/revoke` | vault API | RFC 7009 |

- **Clients.** ChatGPT uses a Client ID Metadata Document (`client_id=https://chatgpt.com/oauth/client.json`). maskbox fetches it only from hosts in `MASKBOX_OAUTH_CIMD_HOSTS` (default `chatgpt.com`), over HTTPS, without following redirects, and checks that the document's `client_id` and `redirect_uris` match. Other clients can use dynamic registration.
- **Tokens are opaque.** Access tokens (`mbo_...`, 1 hour) and refresh tokens (`mbr_...`, 30 days) are random strings. `vault.db` stores only their SHA-256 hashes. The access file gets the access-token hashes with `allowed_packs`, `expires_at`, `resource` and `scope`; the MCP server checks all four. No JWTs, so the MCP server needs no signature library.
- **Scopes.** `aliases:read` is the one OAuth scope. Pack limits are chosen on the consent screen and returned in the token response's `scope` (`aliases:read packs:work`). A client may pre-tick packs by asking for `packs:<name>` scopes.
- **Refresh rotation.** Each refresh returns a new refresh token and retires the old one. Presenting a retired refresh token revokes the whole connection (reuse detection). Replaying an authorization code does the same.
- **Revocation.** Revoke one connection in **Security & MCP → Connected apps**. **Panic lock** revokes every OAuth connection and every manual token.
- **CSRF.** The dashboard API keeps its guard (`X-Maskbox` header + Origin check). The OAuth endpoints that clients call cross-origin (`/.well-known/*`, `/oauth/register`, `/oauth/token`, `/oauth/revoke`) answer with `Access-Control-Allow-Origin: *` and use no cookies. The consent form is protected by a `SameSite=Strict` cookie bound to that one consent request, plus an Origin check.
- **Tool metadata.** Every tool declares `securitySchemes: [{"type": "oauth2", "scopes": ["aliases:read"]}]`. Auth failures are answered at the HTTP layer with the 401 challenge above, before any tool runs.

### Developer mode without OAuth (local tunnel)

For a quick test over a tunnel you can still start the server with `MASKBOX_MCP_TOKEN=<a narrow pack token>` and add the app with **No authentication**. Anyone who learns the tunnel URL can then read those packs' safe metadata, so prefer OAuth.


## Expose it over HTTPS

ChatGPT needs a public HTTPS URL. For a stable setup (and for OAuth, the phone-friendly unmask link and directory submission) host it on your own domain: see [HOSTING.md](HOSTING.md). For a quick developer-mode test, a tunnel works:

```bash
# ngrok
ngrok http 8001
# -> https://abc123.ngrok-free.app

# Cloudflare quick tunnel
cloudflared tunnel --url http://localhost:8001
# -> https://random-words.trycloudflare.com
```

Then restart the MCP server with that hostname allowed and a scoped token. Only `allowed_hosts` changes; the tunnel URL is not added to allowed origins (ChatGPT's server-side connection sends no browser Origin, and the reference says not to add it):

```bash
MASKBOX_ALLOWED_HOSTS=abc123.ngrok-free.app \
MASKBOX_MCP_TOKEN=mbx_... \
python mcp_server/server.py --transport streamable-http --port 8001
```

With Docker, put the same variables in a `.env` file next to `docker-compose.yml` and run `docker compose up`.

Your ChatGPT app URL is `https://abc123.ngrok-free.app/mcp`.

## Add it to ChatGPT

Menu names in ChatGPT change often; these are the paths at the time of writing.

1. Turn on developer mode: **Settings → Apps → Advanced settings → Developer mode** (Plus, Pro, Business, Enterprise and Edu on the web; on workspaces an admin may need to allow it).
2. Create the app: **Settings → Apps → Create app** (newer builds: chatgpt.com/plugins → **+** → **Add custom MCP server**). Name: `maskbox`. Description: "Alias tokens and safe notes from your maskbox vault." URL: `https://maskbox.example.com/mcp`. Authentication: **OAuth**. ChatGPT reads the metadata, registers itself, and opens maskbox's consent screen. Sign in with the owner password if asked (hosted mode), tick the packs ChatGPT may read, and press **Allow**.
3. ChatGPT lists the seven tools. Check that all but `propose_note` show as read-only.
4. In a new chat, open the **+** menu, choose **Developer mode**, and enable maskbox.
5. After you change tools or the widget, use **Refresh** on the app in settings so ChatGPT picks up the new metadata.

### Example prompts

- "Show my maskbox aliases for the housing pack."
- "What should I know about [[LANDLORD]] before I write to them?"
- "Draft a firm but polite message to [[LANDLORD]] asking to cap the renewal at 5%, then give me the unmask button."
- "Check this before I forward it: Hi, call me on +1 415 555 0134 or mail jane@example.com."
- "Suggest a better safe note for [[BOSS]]: she now wants decisions in writing after the Friday sync."

## Directory submission checklist

Things in the repo:

- [x] Every tool has explicit `readOnlyHint`, `destructiveHint`, `openWorldHint` and a description that states side effects (`propose_note` queues one suggestion per call).
- [x] Tool output limited to what the request needs; no real values, no full conversation, no tracking.
- [x] Widget CSP with empty domain lists and `ui.domain` set; works on desktop and mobile widths (Copy draft fallback); light and dark.
- [x] OAuth 2.1 with PKCE S256, client metadata documents and dynamic registration, RFC 9728 metadata, 401 challenge, per-tool `securitySchemes`.
- [x] Hosted deployment on one HTTPS domain (`docker-compose.hosted.yml`, `deploy/fly/`) with an owner login. See [HOSTING.md](HOSTING.md).
- [ ] Set `MASKBOX_DOMAIN` (or `MASKBOX_PUBLIC_URL`, `MASKBOX_APP_DOMAIN`, `MASKBOX_DASHBOARD_URL`) to your real HTTPS origin before submitting.
- [x] Privacy policy page: `web/privacy-policy.html` (served at `/static/privacy-policy.html` by the vault API).
- [x] Example prompts (above).

Things only the owner can do:

- [ ] Verify the individual or organization in the OpenAI Platform dashboard.
- [ ] Host the MCP server at a stable public HTTPS URL (a quick tunnel URL changes on every run) and publish the privacy policy at a public URL. Fill in a real contact in the policy.
- [ ] Buy or pick the domain, deploy (HOSTING.md), and confirm the checks at the end of HOSTING.md pass from outside.
- [ ] Reviewer access: run a separate demo deployment, load **Load Decoy / Demo Vault**, and give reviewers its owner password (no sign-up, no 2FA). Never share your real deployment's password.
- [ ] Allowlist the exact production redirect URI shown on ChatGPT's app management page if it differs from `https://chatgpt.com/connector_platform_oauth_redirect` (maskbox reads it from ChatGPT's client metadata document, so usually nothing to do).
- [ ] Provide a support contact (email or URL) and keep it current.
- [ ] Screenshots of the widget in ChatGPT (alias cards, draft card, privacy card) in light and dark.
- [ ] Choose a category (Productivity), write the listing name and description without "MCP" or "plugin" in the name and without comparisons or unverifiable claims.
- [ ] Submit test prompts with expected results (reuse the example prompts above against the demo vault).

## Tests

```bash
pytest -v
```

`tests/test_chatgpt_app.py` covers each new tool (expired TTL hidden, bearer scope, unknown tokens, fragment-only unmask link, every supported PII format scrubbed whole, privacy check never echoing matched values, audit log holding metadata only, `propose_note` leaving `aliases.db` byte-for-byte unchanged) and the widget resource (MIME type, `_meta`, CSP) through an in-process MCP client. `tests/test_oauth.py` runs the whole OAuth flow against the real apps (registration, consent, PKCE, wrong verifier, code replay, expiry, audience, refresh rotation and reuse detection, revoke, panic, pack scope enforced by the MCP server, the 401 challenge, CORS vs the CSRF guard, client metadata documents) and the hosted owner login. `tests/test_isolation.py` now also scans the widget files for secret references, network calls and `innerHTML`.

## What gets logged

Every MCP call appends one line to `MASKBOX_AUDIT_LOG` (the dashboard's "What the AI Saw"): time, tool name, the pack scope, the arguments and the response. Two tools log metadata only:

- `privacy_check`: arguments `{"text_chars": N}`; payload `{"status": "flagged" | "clean", "counts": {"phone": 2, "email": 1, ...}}`. Never the text, the matches, the `[[TEMP_*]]` tokens or the scrubbed copy.
- `draft_with_aliases`: arguments `{"draft_chars": N}`; payload `{"mode": "check", "tokens_used": N, "unknown_tokens": N}` or `{"mode": "guidance", "available_tokens": N}`. Never the draft or the unmask link.

`propose_note` additionally appends the suggestion (token, note, reason, time) to `mcp_proposals.jsonl` for the Pending Review queue.
