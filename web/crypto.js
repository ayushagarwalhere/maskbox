/**
 * maskbox browser-side Web Crypto module (zero-knowledge E2EE).
 *
 * Hierarchy:
 *   Passphrase ──Argon2id (64 MiB, t=3, p=1, 16B salt)──> KEK (AES-256-GCM)
 *   Recovery Key ──Argon2id (same params, own salt)──> Recovery KEK
 *   Random 256-bit DEK is wrapped by both KEK and Recovery KEK.
 *   Each alias payload is encrypted with DEK + fresh 96-bit IV + AAD = `${token}:secret`.
 *
 * Each wrap stores its own KDF name and parameters. Vaults made before Argon2id carry
 * PBKDF2-SHA256 (600,000 iterations); they still open and are re-wrapped on first unlock.
 * Argon2id comes from the vendored hash-wasm build (web/vendor/hash-wasm-4.13.0), loaded as
 * a classic script that sets globalThis.hashwasm.
 */

const PBKDF2 = "PBKDF2-SHA256";
const ARGON2ID = "argon2id";
// RFC 9106's low-memory profile (64 MiB, 3 passes), with p=1 because the WASM build is
// single-threaded, so extra lanes only add time. Well above OWASP's floor (19 MiB, t=2) and
// still small enough for a phone browser tab. See docs/DESIGN-NOTES.md.
export const ARGON2_PARAMS = Object.freeze({
  kdf_algo: ARGON2ID,
  kdf_iterations: 3,
  kdf_memory_kib: 64 * 1024,
  kdf_parallelism: 1,
});

// Test-only: the e2e suite sets this before the page loads to keep runs short. The vault API
// refuses Argon2id params below the OWASP floor unless it runs with MASKBOX_ALLOW_TEST_KDF=1,
// so a vault wrapped this way can never be stored by a normal install.
function currentKdf() {
  return globalThis.__MASKBOX_TEST_KDF__ || ARGON2_PARAMS;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToB64(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function b64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function randomBytes(length) {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

export function generateRecoveryKey() {
  // 20 characters from a 32-letter alphabet = 100 bits, grouped for a printable offline backup
  const raw = randomBytes(20);
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let chars = "";
  for (let i = 0; i < raw.length; i++) {
    chars += alphabet[raw[i] % alphabet.length];
  }
  // Format as XXXXX-XXXXX-XXXXX-XXXXX
  return chars.match(/.{1,5}/g).join("-");
}

export function normalizeRecoveryKey(raw) {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

function kdfUnavailable(cause) {
  const err = new Error("Argon2id could not load in this browser, so the vault can't derive its key. Reload the page; if it keeps happening, try another browser.");
  err.kdfUnavailable = true;
  err.cause = cause;
  return err;
}

// Older vaults and backups have no recovery KDF fields: the recovery wrap used the
// passphrase's settings, and before Argon2id those were always PBKDF2.
function kdfOf(meta, prefix = "") {
  const p = meta[`${prefix}kdf_algo`] ? prefix : "";
  return {
    kdf_algo: meta[`${p}kdf_algo`] || PBKDF2,
    kdf_iterations: meta[`${p}kdf_iterations`],
    kdf_memory_kib: meta[`${p}kdf_memory_kib`],
    kdf_parallelism: meta[`${p}kdf_parallelism`],
  };
}

export async function deriveKek(secret, saltBytes, kdf = currentKdf()) {
  if (kdf.kdf_algo === ARGON2ID) {
    const argon2id = globalThis.hashwasm?.argon2id;
    if (!argon2id) throw kdfUnavailable();
    let raw;
    try {
      raw = await argon2id({
        password: secret,
        salt: saltBytes,
        iterations: kdf.kdf_iterations,
        memorySize: kdf.kdf_memory_kib,
        parallelism: kdf.kdf_parallelism,
        hashLength: 32,
        outputType: "binary",
      });
    } catch (err) {
      throw kdfUnavailable(err); // e.g. WebAssembly blocked; never retry with weaker settings
    }
    return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  if (kdf.kdf_algo !== PBKDF2) throw new Error(`Unknown key derivation "${kdf.kdf_algo}".`);
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: kdf.kdf_iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey", "encrypt", "decrypt"]
  );
}

export async function generateDek() {
  return crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true, // extractable only while wrapping during setup/rotation
    ["encrypt", "decrypt"]
  );
}

export async function wrapDek(dek, kek, aadText = "maskbox:dek") {
  const iv = randomBytes(12);
  const rawDek = await crypto.subtle.exportKey("raw", dek);
  const wrapped = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: encoder.encode(aadText),
    },
    kek,
    rawDek
  );
  return {
    wrapped_dek_b64: bytesToB64(new Uint8Array(wrapped)),
    wrapped_dek_iv_b64: bytesToB64(iv),
  };
}

export async function unwrapDek(wrappedB64, ivB64, kek, aadText = "maskbox:dek", extractable = false) {
  const rawDek = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: b64ToBytes(ivB64),
      additionalData: encoder.encode(aadText),
    },
    kek,
    b64ToBytes(wrappedB64)
  );
  return crypto.subtle.importKey(
    "raw",
    rawDek,
    { name: "AES-GCM", length: 256 },
    // Non-extractable by default: script on the page can use the key but cannot read it out.
    // Only a passphrase change asks for an extractable copy, briefly, to re-wrap it.
    extractable,
    ["encrypt", "decrypt"]
  );
}

function lockDek(dek) {
  return crypto.subtle
    .exportKey("raw", dek)
    .then((raw) => crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]));
}

const SALT_FIELD = { "": "kdf_salt_b64", recovery_: "recovery_salt_b64" };

// Wrap the DEK under a fresh Argon2id KEK. prefix "" is the passphrase wrap, "recovery_" the recovery wrap.
async function wrapWith(dek, secret, prefix, aadText) {
  const kdf = currentKdf();
  const salt = randomBytes(16);
  const wrapped = await wrapDek(dek, await deriveKek(secret, salt, kdf), aadText);
  const out = {
    [SALT_FIELD[prefix]]: bytesToB64(salt),
    [`${prefix}wrapped_dek_b64`]: wrapped.wrapped_dek_b64,
    [`${prefix}wrapped_dek_iv_b64`]: wrapped.wrapped_dek_iv_b64,
  };
  for (const [k, v] of Object.entries(kdf)) out[prefix + k] = v;
  return out;
}

// Returns { dek, upgrade }. upgrade is set when the wrap was legacy PBKDF2: the same DEK
// re-wrapped under Argon2id, ready to save. Alias rows are untouched.
async function openWrap(meta, secret, prefix, aadText, extractable) {
  const kdf = kdfOf(meta, prefix);
  const kek = await deriveKek(secret, b64ToBytes(meta[SALT_FIELD[prefix]]), kdf);
  const legacy = kdf.kdf_algo !== ARGON2ID;
  const dek = await unwrapDek(
    meta[`${prefix}wrapped_dek_b64`],
    meta[`${prefix}wrapped_dek_iv_b64`],
    kek,
    aadText,
    extractable || legacy
  );
  if (!legacy) return { dek, upgrade: null };
  // If Argon2id can't load, the old vault still opens; the upgrade is retried next unlock.
  const upgrade = await wrapWith(dek, secret, prefix, aadText).catch(() => null);
  return { dek: extractable ? dek : await lockDek(dek), upgrade };
}

export async function createVaultHeader(passphrase, isDemo = false) {
  const recoveryKey = generateRecoveryKey();
  const dek = await generateDek();
  const main = await wrapWith(dek, passphrase, "", "maskbox:dek");
  const rec = await wrapWith(dek, normalizeRecoveryKey(recoveryKey), "recovery_", "maskbox:recovery");
  // Hand back a non-extractable copy; the extractable one goes out of scope here.
  return { dek: await lockDek(dek), recoveryKey, meta: { ...main, ...rec, is_demo: isDemo } };
}

export function unlockVaultWithPassphrase(meta, passphrase, extractable = false) {
  return openWrap(meta, passphrase, "", "maskbox:dek", extractable);
}

export async function unlockVaultWithRecovery(meta, recoveryKey, extractable = false) {
  if (!meta.recovery_salt_b64 || !meta.recovery_wrapped_dek_b64) {
    throw new Error("No recovery key configured for this vault.");
  }
  return openWrap(meta, normalizeRecoveryKey(recoveryKey), "recovery_", "maskbox:recovery", extractable);
}

export function rewrapDekWithPassphrase(dek, newPassphrase) {
  return wrapWith(dek, newPassphrase, "", "maskbox:dek");
}

export async function encryptSecretPayload(dek, token, secretObj, fieldName = "secret") {
  const iv = randomBytes(12);
  const aad = `${token}:${fieldName}`;
  const plaintext = encoder.encode(JSON.stringify(secretObj));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: encoder.encode(aad),
    },
    dek,
    plaintext
  );
  return {
    ciphertext_b64: bytesToB64(new Uint8Array(ciphertext)),
    iv_b64: bytesToB64(iv),
    aad,
    key_version: 1,
  };
}

export async function decryptSecretPayload(dek, ciphertextB64, ivB64, aad) {
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: b64ToBytes(ivB64),
      additionalData: encoder.encode(aad),
    },
    dek,
    b64ToBytes(ciphertextB64)
  );
  return JSON.parse(decoder.decode(plaintext));
}
