// Key-derivation harness for web/crypto.js. Run: node tests/kdf_vault.mjs
// Uses the real Argon2id params and the vendored hash-wasm build, so it checks what ships.
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";
import assert from "node:assert/strict";

const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
const web = path.join(here, "..", "web");
const mod = () => import(pathToFileURL(path.join(web, "crypto.js")));

// 1. Without the WASM library, Argon2id fails loudly instead of falling back.
{
  const c = await mod();
  await assert.rejects(c.createVaultHeader("long enough pass"), (e) => e.kdfUnavailable === true);
}

globalThis.hashwasm = createRequire(import.meta.url)(path.join(web, "vendor", "hash-wasm-4.13.0", "argon2.umd.min.js"));
const c = await mod();

// Known-answer check against the reference argon2 implementation's test vector
// (echo -n password | argon2 somesalt -id -t 2 -m 16 -p 1 -l 32).
const kat = await globalThis.hashwasm.argon2id({
  password: "password", salt: "somesalt", iterations: 2, memorySize: 65536, parallelism: 1, hashLength: 32, outputType: "hex",
});
assert.equal(kat, "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");

// 2. New vault: both wraps are Argon2id with the shipped params.
const t0 = performance.now();
const { dek, recoveryKey, meta } = await c.createVaultHeader("correct horse battery staple");
const setupMs = performance.now() - t0;
assert.equal(dek.extractable, false);
for (const p of ["", "recovery_"]) {
  assert.equal(meta[`${p}kdf_algo`], "argon2id");
  assert.equal(meta[`${p}kdf_memory_kib`], 65536);
  assert.equal(meta[`${p}kdf_iterations`], 3);
  assert.equal(meta[`${p}kdf_parallelism`], 1);
}
const enc = await c.encryptSecretPayload(dek, "[[A]]", { full: "Asha" });

const t1 = performance.now();
const opened = await c.unlockVaultWithPassphrase(meta, "correct horse battery staple");
const unlockMs = performance.now() - t1;
assert.equal(opened.upgrade, null);
assert.equal(opened.dek.extractable, false);
assert.deepEqual(await c.decryptSecretPayload(opened.dek, enc.ciphertext_b64, enc.iv_b64, enc.aad), { full: "Asha" });
await assert.rejects(c.unlockVaultWithPassphrase(meta, "wrong passphrase"));
const rec = await c.unlockVaultWithRecovery(meta, recoveryKey.toLowerCase());
assert.equal(rec.upgrade, null);
await assert.rejects(c.unlockVaultWithRecovery(meta, "AAAAA-AAAAA-AAAAA-AAAAA"));

// 3. Legacy PBKDF2 header (no KDF params beyond algo + iterations, like old vaults and backups).
const legacyKdf = { kdf_algo: "PBKDF2-SHA256", kdf_iterations: 600_000 };
const raw = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
const salt = c.randomBytes(16), rsalt = c.randomBytes(16);
const w = await c.wrapDek(raw, await c.deriveKek("old pass", salt, legacyKdf), "maskbox:dek");
const rk = c.generateRecoveryKey();
const rw = await c.wrapDek(raw, await c.deriveKek(c.normalizeRecoveryKey(rk), rsalt, legacyKdf), "maskbox:recovery");
const legacy = {
  ...legacyKdf,
  kdf_salt_b64: c.bytesToB64(salt), ...w,
  recovery_salt_b64: c.bytesToB64(rsalt),
  recovery_wrapped_dek_b64: rw.wrapped_dek_b64, recovery_wrapped_dek_iv_b64: rw.wrapped_dek_iv_b64,
};
const legacyEnc = await c.encryptSecretPayload(raw, "[[B]]", { full: "Bala" });

await assert.rejects(c.unlockVaultWithPassphrase(legacy, "nope"));
const up = await c.unlockVaultWithPassphrase(legacy, "old pass");
assert.equal(up.dek.extractable, false);
assert.equal(up.upgrade.kdf_algo, "argon2id");
assert.ok(!("recovery_wrapped_dek_b64" in up.upgrade), "passphrase upgrade must not touch the recovery wrap");
// Simulate the server applying the upgrade (it freezes the old recovery KDF beside it).
const upgraded = { ...legacy, ...up.upgrade, recovery_kdf_algo: "PBKDF2-SHA256", recovery_kdf_iterations: 600_000 };
const again = await c.unlockVaultWithPassphrase(upgraded, "old pass");
assert.equal(again.upgrade, null);
assert.deepEqual(await c.decryptSecretPayload(again.dek, legacyEnc.ciphertext_b64, legacyEnc.iv_b64, legacyEnc.aad), { full: "Bala" });

// Legacy recovery wrap still opens after the passphrase upgrade, and upgrades itself.
const r = await c.unlockVaultWithRecovery(upgraded, rk);
assert.equal(r.upgrade.recovery_kdf_algo, "argon2id");
const r2 = await c.unlockVaultWithRecovery({ ...upgraded, ...r.upgrade }, rk);
assert.equal(r2.upgrade, null);
assert.deepEqual(await c.decryptSecretPayload(r2.dek, legacyEnc.ciphertext_b64, legacyEnc.iv_b64, legacyEnc.aad), { full: "Bala" });

// Unknown KDF names are refused rather than guessed.
await assert.rejects(c.unlockVaultWithPassphrase({ ...meta, kdf_algo: "scrypt" }, "x"), /Unknown key derivation/);

console.log(`kdf ok: setup ${setupMs.toFixed(0)} ms, Argon2id unlock ${unlockMs.toFixed(0)} ms`);
