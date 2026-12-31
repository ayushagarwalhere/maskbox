# Contributing to maskbox

Thanks for helping. Small, focused pull requests are easiest to review.

## Dev setup

```bash
git clone https://github.com/ayushagarwalhere/maskbox.git
cd maskbox
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m playwright install chromium               # for the dashboard e2e test
maskbox up                                          # dashboard on :8000, MCP on :8001/mcp
```

Node 18+ is needed for the browser PII pattern test (`tests/privacy_patterns.mjs`).
Tests that need Playwright or Node skip themselves when those are missing.

## Tests and lint

```bash
python -m pytest -v
ruff check .
```

CI runs both on Python 3.11 and 3.12, builds the Docker images on pull requests,
and runs `pip-audit` and dependency review.

## The isolation rule

The MCP server is what the AI talks to, so it must never be able to see a real value.
Anything under `mcp_server/` must not:

- import `vault_api`, or any crypto, key-derivation or secret library;
- mention `vault.db`, vault tables, ciphertext, passphrases or `real_value`;
- open `aliases.db` for writing;
- get a `vault_data` volume or `MASKBOX_VAULT_DB` in `docker-compose.yml`.

`tests/test_isolation.py` and `tests/test_compose_isolation.py` enforce this and run as the
**Zero-leak isolation** CI workflow. If your change needs to break one of these rules, open an
issue first.

## Commits and changelog

Write commit messages in plain words about what changed. Add a line to the
`Unreleased` section of `CHANGELOG.md` for anything a user would notice.

By contributing you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
