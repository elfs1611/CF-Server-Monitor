// AES-256-GCM secret box for credentials stored in D1 (SSH passwords and
// private keys). The key comes from the ENCRYPTION_KEY Worker secret:
//
//   wrangler secret put ENCRYPTION_KEY   # e.g. `openssl rand -base64 32`
//
// Accepted forms: base64/base64url decoding to 32 bytes, 64 hex chars, or
// any passphrase of at least 16 characters (hashed with SHA-256). There is
// deliberately no fallback key: without ENCRYPTION_KEY every operation
// throws EncryptionKeyError so credentials are never stored weakly.
//
// Stored format: "v1.<base64url iv>.<base64url ciphertext+tag>".
// An optional context string is bound as GCM additional data so a
// ciphertext cannot be transplanted to another row/field.

export class EncryptionKeyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'EncryptionKeyError';
    this.code = 'ENCRYPTION_KEY_NOT_CONFIGURED';
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid base64url value');
  const padded = value.replace(/-/g, '+').replace(/_/g, '/')
    + '='.repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function rawKeyBytes(env) {
  const configured = typeof env?.ENCRYPTION_KEY === 'string' ? env.ENCRYPTION_KEY.trim() : '';
  if (!configured) {
    throw new EncryptionKeyError(
      'ENCRYPTION_KEY is not configured; set it as a Worker secret (e.g. `openssl rand -base64 32`) before storing SSH credentials',
    );
  }
  if (/^[0-9a-fA-F]{64}$/.test(configured)) {
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) bytes[i] = parseInt(configured.slice(i * 2, i * 2 + 2), 16);
    return bytes;
  }
  if (/^[A-Za-z0-9+/=_-]+$/.test(configured)) {
    try {
      const decoded = fromBase64Url(configured.replace(/=+$/, ''));
      if (decoded.length === 32) return decoded;
    } catch { /* fall through to passphrase handling */ }
  }
  if (configured.length < 16) {
    throw new EncryptionKeyError('ENCRYPTION_KEY is too short; use at least 16 characters or a base64-encoded 32-byte key');
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(configured)));
}

async function importKey(env, usages) {
  return crypto.subtle.importKey('raw', await rawKeyBytes(env), { name: 'AES-GCM' }, false, usages);
}

export function hasEncryptionKey(env) {
  return typeof env?.ENCRYPTION_KEY === 'string' && env.ENCRYPTION_KEY.trim().length > 0;
}

export async function encryptSecret(env, plain, context = '') {
  if (typeof plain !== 'string') throw new Error('encryptSecret expects a string');
  const key = await importKey(env, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      ...(context ? { additionalData: encoder.encode(String(context)) } : {}),
    },
    key,
    encoder.encode(plain),
  );
  return `v1.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ciphertext))}`;
}

export async function decryptSecret(env, stored, context = '') {
  if (typeof stored !== 'string' || !stored) throw new Error('No stored secret to decrypt');
  const parts = stored.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') throw new Error('Unsupported stored secret format');
  const key = await importKey(env, ['decrypt']);
  const iv = fromBase64Url(parts[1]);
  const ciphertext = fromBase64Url(parts[2]);
  const plain = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      ...(context ? { additionalData: encoder.encode(String(context)) } : {}),
    },
    key,
    ciphertext,
  );
  return decoder.decode(plain);
}

// MFA contract name for the same check. Mirrors rawKeyBytes acceptance:
// base64/base64url decoding to 32 bytes, 64 hex chars, or a passphrase of
// at least 16 characters. Anything else counts as not configured so callers
// can fail with encryptionKeyNotConfigured instead of storing plaintext.
export function isEncryptionConfigured(env) {
  const configured = typeof env?.ENCRYPTION_KEY === 'string' ? env.ENCRYPTION_KEY.trim() : '';
  if (!configured) return false;
  if (/^[0-9a-fA-F]{64}$/.test(configured)) return true;
  if (/^[A-Za-z0-9+/=_-]+$/.test(configured)) {
    try {
      if (fromBase64Url(configured.replace(/=+$/, '')).length === 32) return true;
    } catch { /* fall through to passphrase check */ }
  }
  return configured.length >= 16;
}
