# maskbox

[![CI](https://github.com/ayushagarwalhere/maskbox/actions/workflows/ci.yml/badge.svg)](https://github.com/ayushagarwalhere/maskbox/actions/workflows/ci.yml)
[![Zero-leak isolation](https://github.com/ayushagarwalhere/maskbox/actions/workflows/isolation.yml/badge.svg)](https://github.com/ayushagarwalhere/maskbox/actions/workflows/isolation.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Your AI remembers *who* is who—without ever learning *who they actually are*.**

**maskbox** is a local-first, zero-knowledge **Personal Alias Vault + MCP Server** that separates your sensitive real-world facts (names, phone numbers, addresses, salaries, policy numbers) from the safe context your AI actually needs to help you (roles, tone preferences, relationships, ratios, and temporary reminders).

Unlike one-shot Chrome extensions that break when ChatGPT updates its DOM and only work on desktop browsers, **maskbox** pairs a **web vault dashboard** with a **strictly isolated MCP server**—so it works everywhere MCP clients run (ChatGPT, Claude, Cursor, desktop & mobile).

---

## The Problem

AI is genuinely more useful when it knows your life. The catch is that once you type your landlord's name, your salary, your family drama, or a client's phone number into a prompt, it lives in cloud chat history and built-in memory.

Existing tools leave a gap:

| Approach | How you manage aliases | Works on mobile/desktop apps? | Persistent safe context? |
| :--- | :--- | :--- | :--- |
| **Browser extensions** (ChatWall, MaskDoor, etc.) | Extension popup / regex auto-scrub | No (desktop browser only) | No (mostly ephemeral per-session) |
| **Compliance MCPs** (`pseudonym-mcp`, etc.) | CLI flags, TOML, local NER | Developer clients only | No (built for document redaction) |
| **maskbox** | Web dashboard (self-hosted or E2EE) | **Yes** (anywhere MCP runs) | **Yes** (`[[LANDLORD]]` + tone, rules, relationships) |

---

## How It Works (30-Second Flow)

1. **Enter real values in the web dashboard—never in chat.**
   Save `[[LANDLORD]]` → `Rajesh Verma` (+ optional first/full variants, pronouns, phone) in your encrypted vault, alongside a **safe note**: `"prefers short, formal messages; lease renewal in March"`.
2. **Chat using the alias.**
   Ask: *"Draft a polite rent negotiation message to `[[LANDLORD]]` based on our context."*
   The MCP server returns **only** the alias handle and safe note—never the real value.
3. **One-tap Unmask & Copy locally.**
   Paste the AI's drafted message into maskbox's **Paste & Unmask** view (or pass it via a `#fragment` link—URL fragments are never sent to servers). Your browser swaps `[[LANDLORD]]` back to `Rajesh Verma` locally, highlights every swap, flags any leftover tokens, and copies the clean message.

### Honest Privacy Caveat

> **Read this first:** Once you type a real name, number, or secret directly into the ChatGPT/Claude prompt box, **the model has already seen it.** For true zero-exposure privacy, enter real values *only* inside the maskbox web dashboard (or run them through **Paste & Scrub** before sending). Also remember **quasi-identifier risk**: omitting a name doesn't help if your safe note uniquely identifies someone (e.g., exact salary + rare title + street name).

---

## Recommended Architecture (Hard Isolation)

An early design puts `public_aliases` and `vault_secrets` as two tables in one SQLite file. Because SQLite does **not** enforce per-table permissions inside a single database connection, **maskbox should split storage into two separate SQLite databases** (and ideally two processes/containers):

```mermaid
flowchart LR
    U["User (Web / Mobile PWA)"] -->|"AES-256-GCM in browser (E2EE)"| VAPI["Vault API"]
    U -->|"Paste & Scrub / Unmask locally"| U

    subgraph "Sensitive Boundary (Never exposed to AI)"
        VAPI --> VDB[("vault.db (Ciphertext only)")]
    end

    subgraph "AI-Safe Boundary (Read-only to MCP)"
        VAPI -->|"Writes safe handles + linted notes only"| ADB[("aliases.db (Safe metadata only)")]
        MCP["MCP Server (No crypto, no vault.db mount)"] -->|"Read-only (ro)"| ADB
    end

    MCP <-->|"Handles, safe notes, ratios, TTL tags"| AI["ChatGPT / Claude / Cursor"]
```

### Why This Architecture Wins Over Single-DB Designs

- **Physical isolation, not pinky-promise isolation:** `mcp_server` has **no filesystem mount**, **no env vars**, and **no decryption logic** for `vault.db`. In Docker, `aliases.db` is mounted read-only (`:ro`). Even a prompt injection or bug in the MCP layer cannot leak or tamper with secrets.
- **Mobile-friendly unmasking without fragile `ui://` localhost hacks:** Sandboxed chat iframes (`ui://`) often struggle with strict CSP, mixed content (`https` → `http://localhost`), and mobile apps. Using the Web/PWA **Paste & Unmask** view (plus optional `#draft=...` URL-fragment handoff, which never hits the server) works cleanly on desktop *and* phone.
- **Two deployment modes from one codebase:**
  - **Self-Hosted (Docker / local Python):** Vault API + MCP + both SQLite files live on your own machine or private server.
  - **Hosted Zero-Knowledge Mode:** The server stores only ciphertext for `vault.db` and plaintext for `aliases.db`. Real values are encrypted and decrypted strictly inside the user's browser via Web Crypto.

### Cryptography Spec (Hosted / E2EE Mode)

- **Key Derivation:** Argon2id via WASM (vendored [hash-wasm](https://github.com/Daninet/hash-wasm) 4.13.0, MIT, in `web/vendor/`), `m = 64 MiB, t = 3, p = 1`, random 16-byte salt, for both the passphrase KEK and the recovery-key KEK. Each wrap stores its own KDF name and parameters. Vaults and backups from before Argon2id use PBKDF2-SHA256 (600,000 iterations); they still unlock, and the first successful unlock re-wraps the same DEK under Argon2id, so no alias is re-encrypted. The vault API refuses Argon2id below the OWASP floor (19 MiB, t = 2) and PBKDF2 below 100,000 iterations. If the WASM can't load, setup and Argon2id unlock stop with an error; there is no weaker fallback.
- **Key Hierarchy:** Derive a **KEK** (Key Encryption Key) from the user's passphrase to wrap a random **DEK** (Data Encryption Key)—allows passphrase changes without re-encrypting every row.
- **Cipher:** AES-256-GCM with a **fresh random 96-bit (12-byte) IV** per encryption.
- **AAD Binding:** Pass `alias_token + ":" + field_name` as Additional Authenticated Data so a compromised server cannot swap ciphertexts between two aliases (e.g., making `[[BOSS]]` decrypt as `[[LANDLORD]]`).
- **Offline Recovery Kit:** Generate a printable recovery key at vault setup—true zero-knowledge means lost passphrases cannot be reset.

### Suggested Repo Layout

```text
maskbox/
├── vault_api/          # FastAPI backend for web dashboard (reads/writes vault.db + aliases.db)
├── mcp_server/         # Minimal FastMCP server (read-only mount to aliases.db ONLY; zero crypto)
├── web/                # Local dashboard, AES-GCM helper, Paste & Scrub, Paste & Unmask PWA
├── tests/              # Includes CI isolation test ensuring mcp_server never touches vault.db
└── docker-compose.yml  # Separate volumes; aliases.db mounted :ro into mcp_server
```

---

## Core & New Feature Ideas

### Core (MVP)
- **Persistent Alias Vault:** Map real values to handles (`[[LANDLORD]]`, `[[CLIENT_NORTH]]`, `[[HOME_CITY]]`) plus safe notes (`"prefers bullet points, formal tone"`).
- **Variant & Grammar Metadata:** Store safe grammatical cues (`pronouns`, `style: formal/casual`) and variants (`[[LANDLORD:first]]` vs `[[LANDLORD:full]]`) so AI drafts read naturally instead of robotic mad-libs.
- **Tolerant Client-Side Unmask + Diff Preview:** Handles case changes, smart quotes, possessives (`[[LANDLORD]]'s`), and extra spaces; highlights every replaced token in green and warns about leftover unmatched `[[TOKENS]]` before you hit Copy.
- **Safe-Note PII Linter:** Before saving any `safe_note`, the browser checks for emails, phone numbers, URLs, IDs (SSN/PAN/IBAN/UPI), exact amounts, **and checks whether any `real_value` from your vault leaked into the note**.

### High-Leverage Features (What Makes It Stick)
- **Paste & Scrub (Input Shield):** Paste a raw email, lease, or chat thread into the web dashboard before sending it to AI. maskbox detects known vault entries + common PII patterns, swaps them for tokens (creating temp session tokens like `[[TEMP_AMOUNT_1]]` if needed), and copies the scrubbed prompt in one tap.
- **Ephemeral Burner Contexts (TTL Auto-Destruct):** Save high-stakes, short-lived contexts (job offer negotiation, loan comparison, breakup reply, medical week) with `24h`, `7d`, or `30d` expiration. Once expired, MCP immediately stops exposing the row and a scheduled sweep purges it—so your AI never awkwardly brings it up six months later.
- **Numeric Abstraction / Ratio Mode (`compvault` built in):** Store real salary, CTC, rent, or competing offers in `vault.db`. Compute **normalized ratios and bands locally in the browser** and sync *only* safe derived strings to `aliases.db` (e.g., `OFFER_B_DELTA = "+18% fixed, -5% variable"`).
- **Scoped MCP Access & Context Packs:** Tag aliases by pack (`work`, `housing`, `family`, `job-hunt`, `health`). Issue separate MCP tokens/OAuth scopes per pack so a work chat never sees `family` or `health` aliases.
- **Read-Only MCP + "Proposed Notes" Queue:** By default, MCP tools are strictly read-only so prompt injection cannot rewrite your vault. Optionally let AI suggest a note update that lands in **Pending Review** inside the web dashboard for one-click approval.
- **"What the AI Saw" Audit Log:** Live inspector in the dashboard showing every MCP request, timestamp, scope, and exact JSON payload returned—both reassuring for users and instant demo material.
- **Cross-Scope Leak Guard on Unmask:** Warns if a `work` draft accidentally references a `personal`/`medical` token before you copy or send it.
- **Portable Memory Across Models:** One vault feeds ChatGPT, Claude, Cursor, and local LLMs—your personal context stays with *you*, not locked inside one vendor's memory.
- **Encrypted `.maskbox` Backup & Panic Revoke:** One-click passphrase-encrypted export (zero cloud lock-in) plus a **Panic Lock** button that immediately revokes all MCP tokens.
- **Decoy / Demo Mode:** Built-in fake vault for recording screenshots and demos without ever risking your real data.
- **Zero-Leak CI Badge:** Automated test asserting `mcp_server/` has zero imports from crypto modules and zero references to `vault.db` or secret columns.

### Roadmap (Later Ideas)
- **Encrypted Life Timeline (`privatelog`):** Store private milestones/journal notes encrypted in `vault.db`; manually promote only scrubbed status tags (`"work_stress: high"`, `"followup_due: Jan 10"`) to `aliases.db`.
- **Browser Extension Companion (Optional):** *Strictly optional* convenience layer that auto-fills tokens on desktop while using the exact same vault and MCP backend.
- **Local OCR / PDF Scrubber:** Scrub names and account numbers from uploaded PDFs/screenshots entirely in the browser (WASM) before sharing with an AI.

---

## Idea Scorecard (Honest Assessment)

| Dimension | Score | Why |
| :--- | :---: | :--- |
| **Problem Sharpness** | **9.0 / 10** | Real, universal discomfort with feeding personal names, salaries, and life details into cloud AI memory. |
| **Differentiation / Gap** | **8.5 / 10** | Persistent aliases + safe context notes over MCP (cross-device, no brittle DOM extension) is genuinely underserved. |
| **Viral / Demo Potential** | **9.0 / 10** | Split-screen *"What ChatGPT sees vs. What you copy"* + auditable two-DB split plays very well on HN, Reddit, and X. |
| **Security Honesty** | **7.0 / 10** | Strong if users use the dashboard & dual-DB split; fragile against human habit (pasting PII in chat) and quasi-identifiers. |
| **Daily Retention** | **6.5 / 10** | Winning habit loop depends on speed—adding/scrubbing/unmasking must take `< 3 seconds` or users revert to pasting raw text. |
| **Overall** | **8.0 / 10** | **High-conviction niche open-source tool** if kept dead simple, fast on mobile, and brutally honest about its threat model. |

---

## 15-Second Demo Script

1. **Left half (maskbox dashboard):** Show `[[LANDLORD]]` → `Rajesh Verma` (encrypted/locked toggle) + safe note `"formal, brief, lease expires March"`.
2. **Right half (ChatGPT / Claude):** Prompt: *"Draft a firm but polite rent renewal message to `[[LANDLORD]]` asking for a 5% cap."*
3. **Bottom strip ("What the AI Saw" audit log):** Show the exact JSON returned by `/mcp`: `{ "alias": "[[LANDLORD]]", "safe_note": "formal, brief, lease expires March" }` — zero real name.
4. **One-tap Unmask:** Paste draft → click **Unmask & Copy** → `[[LANDLORD]]` flips to `Rajesh Verma` in green. Done.

---

## Naming Note

Named **maskbox** deliberately to avoid confusion with **AliasVault** (an unrelated open-source password manager and email-alias generator).

---

## Install

From a clone (Python 3.11+):

```bash
git clone https://github.com/ayushagarwalhere/maskbox.git && cd maskbox
pip install -e .
maskbox up              # dashboard http://127.0.0.1:8000, MCP http://127.0.0.1:8001/mcp
maskbox mcp --stdio     # MCP server for Claude Desktop / Cursor
maskbox version
```

Or with Docker (MCP container gets `aliases.db` read-only and no vault volume):

```bash
docker compose up --build
```

See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability, [CONTRIBUTING.md](CONTRIBUTING.md) for dev setup and the isolation rule, and [CHANGELOG.md](CHANGELOG.md) for releases.

---

## Quickstart (Prototype)

Run the Vault API + E2EE Web Dashboard immediately (zero frontend build step):

```bash
pip install fastapi "uvicorn[standard]" pydantic
uvicorn vault_api.main:app --reload --port 8000
```

Open http://localhost:8000 and click **Try the demo vault** on the welcome screen (or, after onboarding, **Load decoy vault** in the **Security & MCP** tab) to test PII linting, **Paste & Scrub**, **Paste & Unmask**, **Ratio Mode**, and **"What the AI Saw"** in seconds.

To run the strictly isolated read-only MCP server with Claude Desktop / Cursor:

```bash
pip install "mcp>=2.1"
python mcp_server/server.py
```

Copy the generated JSON config from the dashboard's **Security & MCP** tab. To run both services in separate containers with `aliases.db` mounted `:ro` into `mcp_server`:

```bash
docker compose up --build
```

### ChatGPT app

The same MCP server is a ChatGPT app (OpenAI Apps SDK) with alias cards, a privacy-check card and an **Unmask in maskbox** button that hands the draft to the dashboard in a `#fragment`:

```bash
pip install -r requirements.txt
python mcp_server/server.py --transport streamable-http --port 8001   # http://localhost:8001/mcp
ngrok http 8001                                                       # or: cloudflared tunnel --url http://localhost:8001
```

Restart the server with `MASKBOX_ALLOWED_HOSTS=<tunnel host>` and a pack-scoped `MASKBOX_MCP_TOKEN`, then in ChatGPT turn on **Developer mode** and create an app pointing at `https://<tunnel host>/mcp`. Full guide, auth notes and the directory submission checklist: [docs/CHATGPT-APP.md](docs/CHATGPT-APP.md).

Run the CI isolation & API tests:

```bash
pip install pytest httpx
pytest -v
```

---

## Website

`site/` is the product website: a landing page, docs (`site/docs/`) and short privacy explainers (`site/learn/`). It is plain HTML and CSS with one small script, no build step, no web fonts and no third-party requests.

Preview it locally:

```bash
python -m http.server 8140 --directory site   # http://localhost:8140
```

Deploy by publishing the `site/` folder to any static host. On GitHub Pages, deploy `site/` with a Pages workflow (Pages can only serve the repo root or `/docs` directly). On Vercel or Netlify, set the output directory to `site` with no build command. The canonical URLs, Open Graph tags, `sitemap.xml` and `robots.txt` assume `https://ayushagarwalhere.github.io/maskbox/`; replace that address if you deploy elsewhere. `tests/test_site_links.py` checks that every internal link resolves.

---

## Status

Working prototype implemented! First milestone progress:
- [x] Dual-SQLite scaffold (`vault_api/` + read-only `mcp_server/`) with `docker-compose.yml`
- [x] Browser-side Web Crypto (AES-256-GCM + AAD + KEK/DEK + Recovery Key) vault dashboard
- [x] `safe_note` PII linter, **Paste & Scrub**, **Paste & Unmask** diff view, and Ratio Mode
- [x] TTL burner contexts, Panic Revoke, encrypted `.maskbox` backup, and MCP Audit Log
- [x] Isolation & API tests verifying `mcp_server` can never access `vault.db` or write `aliases.db`
