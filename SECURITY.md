# Security policy

## Supported versions

| Version | Supported |
| :--- | :--- |
| 0.2.x | Yes |
| 0.1.x | No, please upgrade |

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/ayushagarwalhere/maskbox/security/advisories/new)
(Security tab, then "Report a vulnerability"). Don't open a public issue for them.

Include the version or commit, how to reproduce it, and what an attacker gains.
We aim to reply within 7 days and to ship a fix or a clear plan within 30.

## In scope

- Anything that lets the MCP server, or a client talking to it, read a real value,
  `vault.db`, or a decryption key.
- Ways to write to `aliases.db` or the vault through the MCP server.
- Crypto mistakes in `web/crypto.js`: IV reuse, wrong AAD, weak key derivation,
  extractable keys.
- Real values reaching the audit log, the server logs, or a URL that is sent to a server.
- Token scope bypass: a pack-scoped MCP token seeing another pack, or Panic Lock not locking.
- Cross-site writes to the vault API.

## Out of scope

- Values you type straight into a chat client. The model has already seen them.
- Quasi-identifiers in safe notes that you wrote yourself (the linter helps, it can't be perfect).
- Attacks that need full control of your machine or browser.
- Running the MCP HTTP endpoint on a public interface without a token, against the docs.

## Threat model in brief

maskbox is zero-knowledge about real values. They are encrypted in the browser with
AES-256-GCM under a data key wrapped by an Argon2id-derived key from your passphrase, and bound
to their alias with AAD. The vault API stores only ciphertext in `vault.db`.

The MCP server is the part that faces an AI model, so it is kept apart on purpose:
it has no crypto code, no `vault.db` path or mount, and opens `aliases.db` read-only.
The `Zero-leak isolation` CI job checks this on every change, and a test checks that
`docker-compose.yml` mounts `aliases.db` `:ro` and gives the MCP container no vault volume.

What we can't protect: a lost passphrase (there is no reset, only the recovery key),
a compromised browser, and anything you paste into a chat yourself.
