# Dashboard design notes

The dashboard in `web/` follows the README's flow, architecture and feature list. This file records where it differs from the README, and why.

## Where it differs from the README

1. **A "Privacy" overview is the home page, not the vault.** The README doesn't specify one. It has an exposure score (0–100, lower is better), a list of findings with Edit/Review buttons, AI lookups in the last 24 hours, pending AI suggestions, and six short tips. The brief asked the dashboard to make people aware of their privacy, and a score with plain reasons does that better than a list of aliases. The score is a heuristic and the page says so.

2. **Quasi-identifier checks go beyond the README's linter.** The README's linter looks for emails, phones, URLs, IDs, amounts and leaked real values. `web/exposure.js` also flags addresses, exact dates, exact ages, rare job titles, health terms outside the `health` pack, runs of name-like words and very long notes. Three or more of these in one note become a single "could single someone out" finding. This is the README's own "quasi-identifier risk" caveat, made visible. The alias editor runs the same checks as the overview, so the two never disagree. Only a leaked real value blocks saving, as before. The rest are warnings. The decoy vault has one deliberately over-specific alias, `[[NEIGHBOUR]]`, so the warning shows in demos.

3. **"What the AI saw" checks every response against your decrypted vault.** The README asks for a live log with exact JSON. Each entry also gets a "No real values" or "Real value found" badge, and a summary line covers the whole log. The check runs in the browser after decryption. The server never sees plaintext.

4. **The decoy vault no longer wipes a real vault in one click.** The first iteration called `/api/vault/reset` from the unlock screen. Now, if a real vault exists, loading the decoy means typing "replace". Restore needs "restore" and delete needs "delete".

5. **Onboarding has four steps:** what maskbox does, an honest can/can't list, a passphrase with a strength meter, and a recovery key with copy, download and print. You can't open the vault until you tick "I've stored it". The README only says a recovery key is generated at setup.

6. **Paste & Scrub and Paste & Unmask are one tap each.** "Paste, scrub & copy" and "Paste & unmask" read the clipboard and copy the result straight away, which serves the README's < 3 second goal. Scrub output is highlighted: solid for vault aliases, dashed for temporary tokens. Scrub also lists capitalised words that look like names and are still visible, each with a "Make alias" button. If an unmasked draft has leftover tokens or cross-pack swaps, copying asks for confirmation first.

7. **`#draft=` is removed from the address bar and history** as soon as it's read, so a real draft link doesn't linger in history.

8. **Per-token revoke** (`POST /api/tokens/{id}/revoke`) sits alongside Panic lock. When no active tokens remain, the access manifest is locked, the same state Panic lock produces.

9. **Packs are chosen with toggles when issuing a token**, not typed as free text. The README asks for per-pack tokens. The overview flags a `*` token when `health` or `family` aliases exist.

10. **Auto-lock.** The vault locks after 5, 15 or 60 idle minutes, or never. The default is 15. This isn't in the README. It's there because the decrypted vault sits in page memory.

11. **Visual language.** The first iteration used amber for "secret", emerald for "safe" and emoji icons. Now teal is the only accent, amber and red mean warning and danger, the icons are inline SVG and the fonts come from the system. No webfonts or CDNs load, so the dashboard makes no third-party requests. Each alias card shows two blocks: "Only you see" (decrypted, can be blurred with Hide values) and "AI sees".

12. **Security headers.** `vault_api` now sends a strict CSP (`script-src 'self'`, `frame-ancestors 'none'`), `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`. This page holds decrypted values, so no other site may script it or frame it.

13. **PWA.** The service worker is served at `/sw.js` so its scope covers `/`. It caches the app shell for offline opening and never caches `/api/*`. The manifest now has 192/512 PNG icons plus an SVG.

14. **The ChatGPT panel** shows the HTTP MCP endpoint from `GET /api/mcp/config` (`http_endpoint`). The default is `http://localhost:8001/mcp` and `MASKBOX_MCP_PUBLIC_URL` overrides it. The panel links `docs/CHATGPT-APP.md` through a new plain-text route, `/project-docs/<name>.md`. That route only serves `*.md` files from `docs/` and returns 404 until the ChatGPT app docs land.

15. **The alias name is checked too.** Alias names reach the AI on every lookup, so `[[SUNITA_RAO]]` leaks as badly as a note saying "Sunita Rao". The editor compares the name with every real value, ignoring case and `_`, space and `-`. It blocks saving on a match with a full value, short form, email or phone. "Make alias" in Scrub suggests a neutral `PERSON_n`, never the detected name.

16. **PII patterns match the MCP server's.** `web/privacy.js` runs the same ordered rules as `mcp_server`: Luhn-checked cards and Aadhaar before phones, and Indian phones with space, dot or hyphen. It adds GSTIN, passport, exact dates, PIN codes, any `name@bank` UPI handle, `Rs`/LPA/`85k` pay figures and bare numbers after pay words. Both sides also catch Indian vehicle plates (`vehicle`, `TEMP_VEHICLE`): `KA01AB1234`, `KA 01 AB 1234`, `DL3CAB1234`, single-letter series like `KA05M1234` and BH-series `22BH1234AA`. The first two letters must be a real state/UT code and the whole plate must be there, so PAN, IFSC and a bare `KA01` stay as they were. The rule runs after PAN, IFSC and IBAN. Because the alias linter and exposure overview use the same rules, a plate in a safe note shows up as a finding. Covered by `tests/privacy_patterns.mjs` and `tests/test_chatgpt_app.py`.

17. **The client rebuilds the AAD.** It decrypts with `[[TOKEN]]:secret`, not the `aad` string the server returns, so a tampered server can't swap ciphertexts. Every existing vault and backup already uses exactly this format.

18. **The unlocked key can't be extracted.** Page script can use the key but can't read it out. Changing the passphrase therefore asks for the current passphrase or recovery key, which re-opens a short-lived exportable copy. Backups never needed the key: they contain the server's ciphertext.

19. **CSRF guard.** Every write to `/api/*` needs an `X-Maskbox: 1` header, and a foreign or `null` Origin is refused. A drive-by cross-site POST can't wipe the vault or revoke tokens.

20. **Argon2id key derivation.** `web/crypto.js` derives both KEKs with Argon2id from the vendored hash-wasm build (`web/vendor/hash-wasm-4.13.0/argon2.umd.min.js`, MIT, loaded as a classic script; the CSP gains only `'wasm-unsafe-eval'` so the WASM can compile). Parameters are `m = 64 MiB, t = 3, p = 1`: RFC 9106's low-memory profile, with one lane because the WASM build is single-threaded, so more lanes would only add time. That is about three times OWASP's 19 MiB / t = 2 minimum and still fits a phone browser tab. One derivation takes about 0.4 s in headless Chromium on the dev laptop (unlock about 0.45 s end to end), so phones should stay within a few seconds.
    - **Stored per wrap.** `vault_meta` has `kdf_algo`, `kdf_iterations`, `kdf_memory_kib`, `kdf_parallelism` for the passphrase wrap and the same with a `recovery_` prefix for the recovery wrap. Backups carry the same fields.
    - **Legacy vaults.** Missing fields mean PBKDF2 (`kdf_iterations` rounds), and a missing recovery KDF means "same as the passphrase's", which is what older vaults did. After a PBKDF2 unlock the browser re-wraps the same DEK under Argon2id and saves it (`PUT /api/vault/passphrase`, or `PUT /api/vault/recovery` for the recovery wrap), with one toast line. Before changing an older row's passphrase KDF, the server pins the old recovery KDF next to it, so the recovery key keeps working until it is used and upgraded too. If the save fails, the old wrap still opens and the upgrade is retried next unlock.
    - **No silent downgrade.** If the WASM can't load, setup and Argon2id unlock show a clear error. The server refuses Argon2id below 19 MiB / t = 2 and PBKDF2 below 100,000 iterations.
    - **Test hook.** The e2e suite sets `globalThis.__MASKBOX_TEST_KDF__` (1 MiB, t = 1) before the page loads, to keep runs short. The server only accepts params under the floor when it was started with `MASKBOX_ALLOW_TEST_KDF=1`, so even if the hook were set in a normal install, the vault could not be saved. `tests/kdf_vault.mjs` runs the real params in Node, including a known-answer check.

## Things noticed but not changed

- `vault_api` has no authentication of its own. It's meant to run on localhost. Don't expose port 8000 to a network.
