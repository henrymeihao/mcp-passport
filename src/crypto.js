import { timingSafeEqual } from 'node:crypto';

const enc = new TextEncoder();
const dec = new TextDecoder();

export function base64urlEncode(bytes) {
  let binary = '';
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < view.length; i++) binary += String.fromCharCode(view[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64urlDecode(str) {
  const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64urlEncode(bytes);
}

export function isValidSecret(secret) {
  return typeof secret === 'string' && secret.length >= 32 && secret.length <= 256;
}

export function secretsAreDistinct(a, b) {
  return isValidSecret(a) && isValidSecret(b) && a !== b;
}

export async function sha256Base64url(input) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(String(input)));
  return base64urlEncode(new Uint8Array(digest));
}

export async function secretMatches(candidate, secret) {
  if (typeof candidate !== 'string' || candidate.length > 256 || !isValidSecret(secret)) {
    return false;
  }
  const [a, b] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(candidate)),
    crypto.subtle.digest('SHA-256', enc.encode(secret)),
  ]);
  return timingSafeEqual(new Uint8Array(a), new Uint8Array(b));
}

async function deriveKey(masterSecret, info, usages) {
  if (!isValidSecret(masterSecret)) {
    throw new Error('VAULT_ENCRYPTION_KEY must be 32-256 characters');
  }
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(masterSecret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode('mcp-passport:v1'),
      info: enc.encode(info),
    },
    baseKey,
    usages.includes('sign')
      ? { name: 'HMAC', hash: 'SHA-256', length: 256 }
      : { name: 'AES-GCM', length: 256 },
    false,
    usages
  );
}

/**
 * Encrypts a JSON-serializable payload with AES-256-GCM bound to an AAD string (e.g. alias slug).
 * Output format: `v1.<iv-b64url>.<ciphertext-b64url>`
 */
export async function encryptJson(payload, masterSecret, aad = 'vault') {
  const key = await deriveKey(masterSecret, 'mcp-passport:aes-gcm:vault', ['encrypt']);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const plaintext = enc.encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(String(aad)) },
    key,
    plaintext
  );
  return `v1.${base64urlEncode(iv)}.${base64urlEncode(new Uint8Array(ciphertext))}`;
}

/**
 * Decrypts a ciphertext created by `encryptJson` and verifies the AAD matches.
 */
export async function decryptJson(envelope, masterSecret, aad = 'vault') {
  if (typeof envelope !== 'string' || !envelope.startsWith('v1.')) {
    throw new Error('Unsupported ciphertext envelope');
  }
  const parts = envelope.split('.');
  if (parts.length !== 3) throw new Error('Malformed ciphertext envelope');
  const iv = base64urlDecode(parts[1]);
  const ciphertext = base64urlDecode(parts[2]);
  const key = await deriveKey(masterSecret, 'mcp-passport:aes-gcm:vault', ['decrypt']);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(String(aad)) },
    key,
    ciphertext
  );
  return JSON.parse(dec.decode(plaintext));
}

/**
 * Signs a short-lived admin session or CSRF payload with HMAC-SHA256.
 */
export async function signToken(payloadObj, secret, info = 'mcp-passport:session') {
  const key = await deriveKey(secret, info, ['sign']);
  const body = base64urlEncode(enc.encode(JSON.stringify(payloadObj)));
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(body));
  return `${body}.${base64urlEncode(new Uint8Array(sig))}`;
}

/**
 * Verifies a signed token and checks `exp` (unix seconds) if present.
 */
export async function verifyToken(token, secret, info = 'mcp-passport:session') {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sigB64] = parts;
  if (!body || !sigB64) return null;
  try {
    const key = await deriveKey(secret, info, ['sign']);
    const expectedSig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
    const actualSig = base64urlDecode(sigB64);
    if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
      return null;
    }
    const payload = JSON.parse(dec.decode(base64urlDecode(body)));
    if (typeof payload?.exp === 'number' && payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export async function createPkcePair() {
  const verifier = randomToken(48);
  const challenge = await sha256Base64url(verifier);
  return { verifier, challenge, method: 'S256' };
}
