# Changelog

All notable changes to maskbox are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2027-01-01

### Added
- Argon2id key derivation (64 MiB, t=3, p=1) for the passphrase and recovery-key KEKs, using
  vendored hash-wasm 4.13.0. KDF name and params are stored with each wrapped DEK; older PBKDF2
  vaults and backups still open and are re-wrapped under Argon2id after a successful unlock.
- Indian vehicle registration number detection in Paste & Scrub and `privacy_check`
  (spaced and hyphenated plates, one-digit Delhi RTOs, single-letter series, BH-series).
- Rebuilt web dashboard: onboarding, privacy overview, Paste & Scrub, Paste & Unmask,
  audit view, setup tab, pack and proposal views, and a phone layout.
- ChatGPT app (OpenAI Apps SDK) on the same MCP server: alias cards, a privacy-check card,
  and an "Unmask in maskbox" button that hands the draft over in a URL fragment.
- Streamable HTTP MCP endpoint bound to loopback, with tunnel host and pack-scoped token settings.
- Privacy policy page for the app listing, and a ChatGPT app guide in `docs/CHATGPT-APP.md`.
- PII rules for Indian phone numbers (including dotted forms), Aadhaar, PAN, IFSC and card
  numbers, shared in order between the MCP server and the browser.
- Service worker route and security headers for the dashboard.
- `maskbox` command line (`maskbox up`, `maskbox mcp --stdio`, `maskbox version`) and a
  `pyproject.toml` package.
- CI on Python 3.11 and 3.12, a separate Zero-leak isolation workflow, ruff, Docker builds,
  pip-audit and dependency review; a tag-driven release workflow that publishes images to GHCR.
- A test that `docker-compose.yml` mounts `aliases.db` read-only and gives the MCP container
  no vault volume.
- LICENSE (MIT), SECURITY, CONTRIBUTING, Code of Conduct, issue and pull request templates.

### Changed
- Docker images are multi-stage, run as a non-root user (uid 10001) and have health checks.
  Volumes created by 0.1.0 images are owned by root; if the vault API can't write after
  upgrading, run `docker compose run --rm -u root vault_api chown -R 10001:10001 /data`.

### Security
- The vault API refuses cross-site writes.
- The vault API refuses KDF params below the OWASP floor (tests opt out with `MASKBOX_ALLOW_TEST_KDF=1`).
- The unlocked vault key is non-extractable.
- AAD is rebuilt on the client, and alias names can no longer carry real values.
- Text sent to the privacy check is kept out of the audit log; audit entries hold metadata only.
- The audit log for `search_context` and `get_alias_context` records only the length of what the AI typed, not the text.

## [0.1.0] - 2026-12-31

### Added
- First iteration: FastAPI vault API with two separate SQLite files (`vault.db` ciphertext,
  `aliases.db` safe metadata).
- Read-only MCP server with no crypto and no vault access, pack scoping, TTL burner
  contexts and a "What the AI Saw" audit log.
- Browser-side AES-256-GCM with AAD, KEK/DEK and a recovery key.
- Safe-note PII linter, Paste & Scrub, Paste & Unmask, Ratio Mode, Panic Revoke and
  encrypted `.maskbox` backups.
- Isolation and API tests, and `docker-compose.yml` with `aliases.db` mounted `:ro`.

[Unreleased]: https://github.com/ayushagarwalhere/maskbox/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/ayushagarwalhere/maskbox/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ayushagarwalhere/maskbox/releases/tag/v0.1.0
