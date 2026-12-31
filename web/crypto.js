/**
 * maskbox browser-side Web Crypto module (zero-knowledge E2EE).
 *
 * Hierarchy:
 *   Passphrase ──PBKDF2-SHA256 (600,000 iters, 16B salt)──> KEK (AES-256-GCM)
 *   Recovery Key ──PBKDF2-SHA256 (600,000 iters, 16B salt)──> Recovery KEK
 *   Random 256-bit DEK is wrapped by both KEK and Recovery KEK.
 *   Each alias payload is encrypted with DEK + fresh 96-bit IV + AAD = `${token}:secret`.
 */

const KDF_ALGO = "PBKDF2-SHA256";
const KDF_ITERATIONS = 600_000;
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

export async function deriveKek(passphrase, saltBytes, iterations = KDF_ITERATIONS) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations,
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

export async function createVaultHeader(passphrase, isDemo = false) {
  const salt = randomBytes(16);
  const recoveryKey = generateRecoveryKey();
  const recoverySalt = randomBytes(16);

  const kek = await deriveKek(passphrase, salt, KDF_ITERATIONS);
  const recoveryKek = await deriveKek(
    normalizeRecoveryKey(recoveryKey),
    recoverySalt,
    KDF_ITERATIONS
  );
  const dek = await generateDek();

  const wrappedMain = await wrapDek(dek, kek, "maskbox:dek");
  const wrappedRec = await wrapDek(dek, recoveryKek, "maskbox:recovery");
  // Hand back a non-extractable copy; the extractable one goes out of scope here.
  const lockedDek = await crypto.subtle.importKey(
    "raw",
    await crypto.subtle.exportKey("raw", dek),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  return {
    dek: lockedDek,
    recoveryKey,
    meta: {
      kdf_algo: KDF_ALGO,
      kdf_iterations: KDF_ITERATIONS,
      kdf_salt_b64: bytesToB64(salt),
      wrapped_dek_b64: wrappedMain.wrapped_dek_b64,
      wrapped_dek_iv_b64: wrappedMain.wrapped_dek_iv_b64,
      recovery_salt_b64: bytesToB64(recoverySalt),
      recovery_wrapped_dek_b64: wrappedRec.wrapped_dek_b64,
      recovery_wrapped_dek_iv_b64: wrappedRec.wrapped_dek_iv_b64,
      is_demo: isDemo,
    },
  };
}

export async function unlockVaultWithPassphrase(meta, passphrase, extractable = false) {
  const salt = b64ToBytes(meta.kdf_salt_b64);
  const kek = await deriveKek(passphrase, salt, meta.kdf_iterations);
  return unwrapDek(meta.wrapped_dek_b64, meta.wrapped_dek_iv_b64, kek, "maskbox:dek", extractable);
}

export async function unlockVaultWithRecovery(meta, recoveryKey, extractable = false) {
  if (!meta.recovery_salt_b64 || !meta.recovery_wrapped_dek_b64) {
    throw new Error("No recovery key configured for this vault.");
  }
  const salt = b64ToBytes(meta.recovery_salt_b64);
  const kek = await deriveKek(
    normalizeRecoveryKey(recoveryKey),
    salt,
    meta.kdf_iterations
  );
  return unwrapDek(
    meta.recovery_wrapped_dek_b64,
    meta.recovery_wrapped_dek_iv_b64,
    kek,
    "maskbox:recovery",
    extractable
  );
}

export async function rewrapDekWithPassphrase(dek, newPassphrase) {
  const salt = randomBytes(16);
  const kek = await deriveKek(newPassphrase, salt, KDF_ITERATIONS);
  const wrapped = await wrapDek(dek, kek, "maskbox:dek");
  return {
    kdf_algo: KDF_ALGO,
    kdf_iterations: KDF_ITERATIONS,
    kdf_salt_b64: bytesToB64(salt),
    wrapped_dek_b64: wrapped.wrapped_dek_b64,
    wrapped_dek_iv_b64: wrapped.wrapped_dek_iv_b64,
  };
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
