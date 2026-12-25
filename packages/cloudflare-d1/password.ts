/**
 * Password hashing and verification for Cloudflare Workers (`workerd`).
 *
 * `workerd` WebCrypto caps PBKDF2-SHA256 at 100,000 iterations.
 * Passwords use an HMAC-SHA256 `PASSWORD_PEPPER` pre-hash, exact 100,000
 * PBKDF2-SHA256 iterations, a 16-byte CSPRNG salt, and constant-time compare.
 *
 * Format: `v1$pbkdf2-sha256$100000$<b64url-salt>$<b64url-hash>`
 */

import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual } from "../core/pq-crypto.js";

export const PBKDF2_ITERATIONS = 100_000;
export const PBKDF2_SALT_BYTES = 16;
export const PBKDF2_HASH_BITS = 256;
export const PBKDF2_HASH_BYTES = PBKDF2_HASH_BITS / 8;
export const PASSWORD_HASH_VERSION = "v1" as const;
export const PASSWORD_HASH_ALG = "pbkdf2-sha256" as const;

export const MIN_PASSWORD_LENGTH = 10;
export const MAX_PASSWORD_LENGTH = 256;

/**
 * Valid-format placeholder hash used exclusively to equalize timing when a
 * login targets an unknown email or a passwordless account.
 */
export const DUMMY_PASSWORD_HASH =
  `${PASSWORD_HASH_VERSION}$${PASSWORD_HASH_ALG}$${PBKDF2_ITERATIONS}$${"A".repeat(22)}$${"A".repeat(43)}`;

const textEncoder = new TextEncoder();

export function isValidPassword(raw: unknown): raw is string {
  return (
    typeof raw === "string" &&
    raw.length >= MIN_PASSWORD_LENGTH &&
    raw.length <= MAX_PASSWORD_LENGTH
  );
}

async function hmacPepperPassword(
  password: string,
  pepper: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(pepper),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(password));
  return new Uint8Array(sig);
}

async function derivePbkdf2(
  prehash: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const keyMaterial = await crypto.subtle.importKey("raw", prehash, { name: "PBKDF2" }, false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    keyMaterial,
    PBKDF2_HASH_BITS,
  );
  return new Uint8Array(bits);
}

/**
 * Hashes a password with HMAC-SHA256 `PASSWORD_PEPPER` pre-hash and exact
 * 100,000-iteration PBKDF2-SHA256 using a fresh 16-byte CSPRNG salt.
 */
export async function hashPassword(
  password: string,
  pepper: string,
  iterations: number = PBKDF2_ITERATIONS,
): Promise<string> {
  if (!pepper) {
    throw new Error("PASSWORD_PEPPER is required");
  }
  if (!Number.isInteger(iterations) || iterations !== PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2 iterations must equal ${PBKDF2_ITERATIONS}`);
  }
  const salt = new Uint8Array(PBKDF2_SALT_BYTES);
  crypto.getRandomValues(salt);
  const prehash = await hmacPepperPassword(password, pepper);
  const derived = await derivePbkdf2(prehash, salt, iterations);
  return `${PASSWORD_HASH_VERSION}$${PASSWORD_HASH_ALG}$${iterations}$${bytesToBase64Url(salt)}$${bytesToBase64Url(derived)}`;
}

/**
 * Verifies a password against a versioned hash. Rejects any hash with an
 * unexpected version, algorithm, iteration count, salt length, digest length,
 * or non-canonical base64url encoding. Uses constant-time comparison.
 */
export async function verifyPassword(
  password: string,
  storedHash: string,
  pepper: string,
): Promise<boolean> {
  if (!pepper || typeof password !== "string" || typeof storedHash !== "string") {
    return false;
  }
  const parts = storedHash.split("$");
  if (parts.length !== 5) return false;
  const [version, alg, iterStr, saltB64, hashB64] = parts as [
    string,
    string,
    string,
    string,
    string,
  ];
  if (version !== PASSWORD_HASH_VERSION || alg !== PASSWORD_HASH_ALG) return false;
  if (iterStr !== String(PBKDF2_ITERATIONS)) return false;

  const salt = base64UrlToBytes(saltB64);
  const expected = base64UrlToBytes(hashB64);
  if (!salt || !expected) return false;
  if (salt.byteLength !== PBKDF2_SALT_BYTES || expected.byteLength !== PBKDF2_HASH_BYTES) {
    return false;
  }

  const prehash = await hmacPepperPassword(password, pepper);
  const actual = await derivePbkdf2(prehash, salt, PBKDF2_ITERATIONS);
  return constantTimeEqual(actual, expected);
}
