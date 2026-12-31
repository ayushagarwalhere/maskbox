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
| `MASKBOX_MCP_TOKEN` | Fallback token when the client sends no `Authorization` header (this is the ChatGPT case, see below). |
| `MASKBOX_DASHBOARD_URL` | Where **Unmask in maskbox** opens. Default `http://localhost:8000/`. For a hosted deployment use the dashboard's HTTPS URL, e.g. `https://maskbox.example.com/`. Its origin also goes into `openai/widgetCSP.redirect_domains`. |
| `MASKBOX_APP_DOMAIN` | The app's domain for `_meta.ui.domain` / `openai/widgetDomain` (an origin such as `https://maskbox.example.com`). The Apps SDK reference marks `ui.domain` as required when submitting an app with UI. Defaults to the origin of `MASKBOX_DASHBOARD_URL`. |
| `MASKBOX_ALLOWED_PACKS` | Process-wide pack filter when no tokens exist. |

## Access control

maskbox issues per-pack tokens in the dashboard (**Security & MCP** tab); only their SHA-256 hashes are stored. The server re-reads the token list on every call, so revoking a token or pressing **Panic Revoke** takes effect at once.

- **Clients that can send headers** (MCP Inspector, Claude, Cursor, scripts): send `Authorization: Bearer <token>` on each HTTP request. Each request is scoped to that token's packs. A wrong or revoked token is refused.
- **ChatGPT**: ChatGPT cannot send custom API keys or bearer tokens; it supports OAuth or no auth. For developer-mode use, start the server with `MASKBOX_MCP_TOKEN=<a token scoped to the packs you want ChatGPT to see>` and add the app with no authentication. Anyone who learns the tunnel URL can then read those packs' safe metadata (never real values), so:
  - use a narrow pack token (for example only `work`),
  - keep the tunnel URL private and stop the tunnel when you are done,
  - prefer ChatGPT's **Secure MCP Tunnel** option where available, which avoids a public endpoint,
  - revoke the token in the dashboard to cut access instantly.

### OAuth for public directory submission (not implemented: submission is blocked on this)

**Directory submission is blocked until this is built.** Developer mode works today without it. A directory app used by other people needs real per-user auth. Per the Apps SDK auth docs, that means:

1. An OAuth 2.1 authorization server (for example Auth0, Okta, Keycloak, or Stytch) with authorization code + PKCE (`code_challenge_methods_supported` includes `S256`), and client registration through CIMD (`client_id_metadata_document_supported: true`) or DCR (`registration_endpoint`).
2. The MCP server publishes protected resource metadata at `/.well-known/oauth-protected-resource` (`resource`, `authorization_servers`, optional `scopes_supported`), and answers unauthenticated calls with `401` and a `WWW-Authenticate` header carrying `resource_metadata`.
3. Each tool declares `_meta.securitySchemes` (for example `[{"type": "oauth2", "scopes": ["packs:work"]}]`). A missing or invalid token returns `isError: true` with `_meta["mcp/www_authenticate"]`.
4. The server verifies every access token: signature, issuer, audience (the `resource` ChatGPT sent), expiry and scopes. Map scopes to packs (`packs:work`, `packs:housing`, ...) and set the same pack list `_authorize()` sets today.

The mcp 2.x SDK supports this directly: pass `token_verifier=` and `auth=AuthSettings(issuer_url=..., resource_server_url=..., required_scopes=[...])` to `MCPServer`, and it serves the metadata and the 401 challenge. The verifier needs a JWT library (for example `PyJWT[crypto]`). That library must live outside `mcp_server/` or the isolation test's crypto-import ban must be narrowed to allow a signature-verification-only module, so this is left as a reviewed design step, not a silent change.

## Expose it over HTTPS

ChatGPT needs a public HTTPS URL. Pick one:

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

## Add it to ChatGPT (developer mode)

Menu names in ChatGPT change often; these are the paths at the time of writing.

1. Turn on developer mode: **Settings → Apps → Advanced settings → Developer mode** (Plus, Pro, Business, Enterprise and Edu on the web; on workspaces an admin may need to allow it).
2. Create the app: **Settings → Apps → Create app** (newer builds: chatgpt.com/plugins → **+** → **Add custom MCP server**). Name: `maskbox`. Description: "Alias tokens and safe notes from your maskbox vault." URL: `https://<your-tunnel>/mcp`. Authentication: **No authentication** (see Access control above). Confirm the risk warning.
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
- [ ] Set `MASKBOX_APP_DOMAIN` and `MASKBOX_DASHBOARD_URL` to your real HTTPS origin before submitting.
- [x] Privacy policy page: `web/privacy-policy.html` (served at `/static/privacy-policy.html` by the vault API).
- [x] Example prompts (above).

Things only the owner can do:

- [ ] Verify the individual or organization in the OpenAI Platform dashboard.
- [ ] Host the MCP server at a stable public HTTPS URL (a quick tunnel URL changes on every run) and publish the privacy policy at a public URL. Fill in a real contact in the policy.
- [ ] **Blocker:** add OAuth (section above). Directory reviewers need test credentials for a demo account with sample data, without sign-up or 2FA; the dashboard's **Load Decoy / Demo Vault** gives safe sample data.
- [ ] Provide a support contact (email or URL) and keep it current.
- [ ] Screenshots of the widget in ChatGPT (alias cards, draft card, privacy card) in light and dark.
- [ ] Choose a category (Productivity), write the listing name and description without "MCP" or "plugin" in the name and without comparisons or unverifiable claims.
- [ ] Submit test prompts with expected results (reuse the example prompts above against the demo vault).

## Tests

```bash
pytest -v
```

`tests/test_chatgpt_app.py` covers each new tool (expired TTL hidden, bearer scope, unknown tokens, fragment-only unmask link, every supported PII format scrubbed whole, privacy check never echoing matched values, audit log holding metadata only, `propose_note` leaving `aliases.db` byte-for-byte unchanged) and the widget resource (MIME type, `_meta`, CSP) through an in-process MCP client. `tests/test_isolation.py` now also scans the widget files for secret references, network calls and `innerHTML`.

## What gets logged

Every MCP call appends one line to `MASKBOX_AUDIT_LOG` (the dashboard's "What the AI Saw"): time, tool name, the pack scope, the arguments and the response. Two tools log metadata only:

- `privacy_check`: arguments `{"text_chars": N}`; payload `{"status": "flagged" | "clean", "counts": {"phone": 2, "email": 1, ...}}`. Never the text, the matches, the `[[TEMP_*]]` tokens or the scrubbed copy.
- `draft_with_aliases`: arguments `{"draft_chars": N}`; payload `{"mode": "check", "tokens_used": N, "unknown_tokens": N}` or `{"mode": "guidance", "available_tokens": N}`. Never the draft or the unmask link.

`propose_note` additionally appends the suggestion (token, note, reason, time) to `mcp_proposals.jsonl` for the Pending Review queue.
