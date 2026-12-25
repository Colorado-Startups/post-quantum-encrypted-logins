/**
 * Native Cloudflare Workers & WebCrypto post-quantum cryptography core.
 *
 * Requires `compatibility_flags = ["webcrypto_modern_algorithms"]` in
 * `wrangler.jsonc` (or Node.js >= 26) for native `ML-DSA-65` (FIPS 204) and
 * `ML-KEM-768` (FIPS 203). Zero runtime dependencies and zero `node:*` imports.
 */

import { PQ_ALGORITHMS, REQUIRED_WRANGLER_COMPATIBILITY_FLAG } from "./types.js";

export const ML_DSA_65_SEED_BYTES = 32;
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const HMAC_SHA256_BYTES = 32;

export const ML_KEM_768_SEED_BYTES = 64;
export const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
export const ML_KEM_768_CIPHERTEXT_BYTES = 1088;
export const AES_GCM_IV_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;

export const TOKEN_VERSION_V1 = "v1" as const;
export const TOKEN_VERSION_V2 = "v2" as const;
export const ENVELOPE_VERSION = "pqe1" as const;

export const DEFAULT_MAX_TOKEN_BYTES = 16_384;
export const DEFAULT_MAX_ENVELOPE_BYTES = 1_048_576;
export const DEFAULT_CLOCK_SKEW_SECONDS = 30;
export const DEFAULT_TOKEN_TTL_SECONDS = 300;
export const DEFAULT_ALLOWED_PQ_TLS_GROUPS = [PQ_ALGORITHMS.tlsKeyExchangeGroup] as const;

const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const LOOPBACK_HOSTNAMES = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

interface EncapsulationResult {
  ciphertext: ArrayBuffer;
  sharedKey: ArrayBuffer;
}

interface ModernSubtleCrypto extends SubtleCrypto {
  encapsulateBits?(
    algorithm: AlgorithmIdentifier,
    encapsulationKey: CryptoKey,
  ): Promise<EncapsulationResult>;
  decapsulateBits?(
    algorithm: AlgorithmIdentifier,
    decapsulationKey: CryptoKey,
    ciphertext: BufferSource,
  ): Promise<ArrayBuffer>;
  getPublicKey?(privateKey: CryptoKey, keyUsages: readonly KeyUsage[]): Promise<CryptoKey>;
  timingSafeEqual?(a: BufferSource, b: BufferSource): boolean;
}

interface ModernSubtleCryptoConstructor {
  supports?(operation: string, algorithm: AlgorithmIdentifier): boolean;
}

function getSubtle(): ModernSubtleCrypto {
  return crypto.subtle as ModernSubtleCrypto;
}

function toOwnedBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function assertValidKid(kid: string): void {
  if (!KID_PATTERN.test(kid)) {
    throw new Error("Invalid key id: must match /^[A-Za-z0-9_-]{1,64}$/");
  }
}

export function isPostQuantumWebCryptoSupported(): boolean {
  const subtle = getSubtle();
  const ctor = (globalThis as { SubtleCrypto?: ModernSubtleCryptoConstructor }).SubtleCrypto;
  if (typeof ctor?.supports === "function") {
    try {
      return (
        ctor.supports("sign", PQ_ALGORITHMS.signing) &&
        ctor.supports("verify", PQ_ALGORITHMS.signing) &&
        ctor.supports("encapsulateBits", PQ_ALGORITHMS.kem) &&
        ctor.supports("decapsulateBits", PQ_ALGORITHMS.kem)
      );
    } catch {
      return false;
    }
  }
  return (
    typeof subtle.encapsulateBits === "function" && typeof subtle.decapsulateBits === "function"
  );
}

export function assertPostQuantumWebCryptoSupported(): void {
  if (!isPostQuantumWebCryptoSupported()) {
    throw new Error(
      `Post-quantum WebCrypto (${PQ_ALGORITHMS.signing} / ${PQ_ALGORITHMS.kem}) is unavailable. Enable compatibility_flags = ["${REQUIRED_WRANGLER_COMPATIBILITY_FLAG}"] in wrangler.jsonc or run on Node.js >= 26.`,
    );
  }
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> | null {
  if (!BASE64URL_PATTERN.test(input) || input.length % 4 === 1) return null;
  const padded = input.replaceAll("-", "+").replaceAll("_", "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  try {
    const binary = atob(padded + "=".repeat(padLen));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    // Enforce canonical encoding with zero unused trailing bits.
    if (bytesToBase64Url(bytes) !== input) return null;
    return bytes;
  } catch {
    return null;
  }
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  const subtle = getSubtle();
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(toOwnedBytes(a), toOwnedBytes(b));
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function decodeKeyInput(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const decoded = base64UrlToBytes(input);
    if (!decoded) throw new Error("Invalid canonical base64url key input");
    return decoded;
  }
  return toOwnedBytes(input);
}

function hasDangerousKeys(root: unknown): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== "object") continue;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
      continue;
    }
    for (const key of Object.keys(current as Record<string, unknown>)) {
      if (DANGEROUS_KEYS.has(key)) return true;
      stack.push((current as Record<string, unknown>)[key]);
    }
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// ML-DSA-65 (FIPS 204) Key Helpers
// ---------------------------------------------------------------------------

export async function generateMlDsa65KeyPair(extractable = true): Promise<CryptoKeyPair> {
  assertPostQuantumWebCryptoSupported();
  return (await getSubtle().generateKey(PQ_ALGORITHMS.signing as AlgorithmIdentifier, extractable, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
}

export async function exportMlDsa65PrivateSeed(privateKey: CryptoKey): Promise<string> {
  const raw = await getSubtle().exportKey("raw-seed" as "raw", privateKey);
  const bytes = new Uint8Array(raw);
  if (bytes.byteLength !== ML_DSA_65_SEED_BYTES) {
    throw new Error(`Expected ${ML_DSA_65_SEED_BYTES}-byte ${PQ_ALGORITHMS.signing} seed`);
  }
  return bytesToBase64Url(bytes);
}

export async function exportMlDsa65PublicKey(publicKey: CryptoKey): Promise<string> {
  const raw = await getSubtle().exportKey("raw-public" as "raw", publicKey);
  const bytes = new Uint8Array(raw);
  if (bytes.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Expected ${ML_DSA_65_PUBLIC_KEY_BYTES}-byte ${PQ_ALGORITHMS.signing} public key`,
    );
  }
  return bytesToBase64Url(bytes);
}

export async function exportMlDsa65Jwk(key: CryptoKey): Promise<JsonWebKey> {
  return await getSubtle().exportKey("jwk", key);
}

export async function importMlDsa65PrivateKey(
  input: string | Uint8Array | JsonWebKey,
  options?: { format?: "raw-seed" | "pkcs8" | "jwk"; extractable?: boolean },
): Promise<CryptoKey> {
  assertPostQuantumWebCryptoSupported();
  const extractable = options?.extractable ?? false;
  const format = options?.format ?? (typeof input === "string" || input instanceof Uint8Array ? "raw-seed" : "jwk");
  if (format === "jwk") {
    if (typeof input === "string" || input instanceof Uint8Array) {
      throw new Error("JWK format requires a JsonWebKey object");
    }
    return await getSubtle().importKey(
      "jwk",
      input,
      PQ_ALGORITHMS.signing as AlgorithmIdentifier,
      extractable,
      ["sign"],
    );
  }
  if (!(typeof input === "string" || input instanceof Uint8Array)) {
    throw new Error(`Format "${format}" requires base64url string or Uint8Array input`);
  }
  const bytes = decodeKeyInput(input);
  if (format === "raw-seed" && bytes.byteLength !== ML_DSA_65_SEED_BYTES) {
    throw new Error(`${PQ_ALGORITHMS.signing} raw-seed must be ${ML_DSA_65_SEED_BYTES} bytes`);
  }
  return await getSubtle().importKey(
    format as "raw",
    bytes,
    PQ_ALGORITHMS.signing as AlgorithmIdentifier,
    extractable,
    ["sign"],
  );
}

export async function importMlDsa65PublicKey(
  input: string | Uint8Array | JsonWebKey,
  options?: { format?: "raw-public" | "spki" | "jwk"; extractable?: boolean },
): Promise<CryptoKey> {
  assertPostQuantumWebCryptoSupported();
  const extractable = options?.extractable ?? true;
  const format =
    options?.format ?? (typeof input === "string" || input instanceof Uint8Array ? "raw-public" : "jwk");
  if (format === "jwk") {
    if (typeof input === "string" || input instanceof Uint8Array) {
      throw new Error("JWK format requires a JsonWebKey object");
    }
    return await getSubtle().importKey(
      "jwk",
      input,
      PQ_ALGORITHMS.signing as AlgorithmIdentifier,
      extractable,
      ["verify"],
    );
  }
  if (!(typeof input === "string" || input instanceof Uint8Array)) {
    throw new Error(`Format "${format}" requires base64url string or Uint8Array input`);
  }
  const bytes = decodeKeyInput(input);
  if (format === "raw-public" && bytes.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(
      `${PQ_ALGORITHMS.signing} raw-public key must be ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes`,
    );
  }
  return await getSubtle().importKey(
    format as "raw",
    bytes,
    PQ_ALGORITHMS.signing as AlgorithmIdentifier,
    extractable,
    ["verify"],
  );
}

export async function deriveMlDsa65PublicKey(privateKey: CryptoKey): Promise<CryptoKey> {
  const subtle = getSubtle();
  if (typeof subtle.getPublicKey !== "function") {
    throw new Error("SubtleCrypto.getPublicKey is unavailable in this runtime");
  }
  return await subtle.getPublicKey(privateKey, ["verify"]);
}

// ---------------------------------------------------------------------------
// Versioned Token Signing & Dual-Verify (v2 ML-DSA-65 + v1 HMAC-SHA256)
// ---------------------------------------------------------------------------

export interface MlDsa65SigningKey {
  kid: string;
  privateKey: CryptoKey;
}

export interface MlDsa65VerifyKey {
  kid: string;
  publicKey: CryptoKey;
}

export interface HmacV1Key {
  kid: string;
  secret: string | Uint8Array | CryptoKey;
}

export interface DualVerifyKeyring {
  mlDsa65Keys: readonly MlDsa65VerifyKey[];
  hmacV1Keys?: readonly HmacV1Key[];
}

export interface SignTokenOptions {
  nowSeconds?: number;
  ttlSeconds?: number;
  maxTokenBytes?: number;
}

export interface VerifyTokenOptions {
  nowSeconds?: number;
  clockSkewSeconds?: number;
  allowV1?: boolean;
  maxTokenBytes?: number;
  expectedAud?: string | readonly string[];
  expectedIss?: string;
}

export type TokenErrorCode =
  | "TOKEN_TOO_LARGE"
  | "MALFORMED_TOKEN"
  | "UNSUPPORTED_VERSION"
  | "V1_DISABLED"
  | "UNKNOWN_KID"
  | "INVALID_SIGNATURE"
  | "INVALID_PAYLOAD"
  | "MISSING_CLAIMS"
  | "TOKEN_EXPIRED"
  | "TOKEN_FROM_FUTURE"
  | "AUDIENCE_MISMATCH"
  | "ISSUER_MISMATCH";

export type VerifyTokenResult<T extends Record<string, unknown>> =
  | {
      ok: true;
      version: typeof TOKEN_VERSION_V1 | typeof TOKEN_VERSION_V2;
      algorithm: typeof PQ_ALGORITHMS.legacyMac | typeof PQ_ALGORITHMS.signing;
      kid: string;
      payload: T & { iat: number; exp: number };
    }
  | {
      ok: false;
      code: TokenErrorCode;
      message: string;
    };

function buildTokenClaims<T extends Record<string, unknown>>(
  payload: T,
  options?: SignTokenOptions,
): Record<string, unknown> {
  const now = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = options?.ttlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
  if (!Number.isFinite(now) || !Number.isFinite(ttl) || ttl <= 0) {
    throw new Error("nowSeconds must be finite and ttlSeconds must be positive");
  }
  const iat =
    typeof payload["iat"] === "number" && Number.isFinite(payload["iat"])
      ? payload["iat"]
      : Math.floor(now);
  const exp =
    typeof payload["exp"] === "number" && Number.isFinite(payload["exp"])
      ? payload["exp"]
      : Math.floor(iat + ttl);
  if (exp < iat) {
    throw new Error("Token exp must be greater than or equal to iat");
  }
  if (hasDangerousKeys(payload)) {
    throw new Error("Token payload contains disallowed object key");
  }
  return { ...payload, iat, exp };
}

async function importHmacKey(secret: string | Uint8Array | CryptoKey, usages: KeyUsage[]): Promise<CryptoKey> {
  if (secret instanceof CryptoKey) return secret;
  const raw = typeof secret === "string" ? textEncoder.encode(secret) : toOwnedBytes(secret);
  if (raw.byteLength === 0) throw new Error("HMAC secret must not be empty");
  return await getSubtle().importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, usages);
}

export async function signTokenV2<T extends Record<string, unknown>>(
  payload: T,
  signingKey: MlDsa65SigningKey,
  options?: SignTokenOptions,
): Promise<string> {
  assertPostQuantumWebCryptoSupported();
  assertValidKid(signingKey.kid);
  const claims = buildTokenClaims(payload, options);
  const payloadB64 = bytesToBase64Url(textEncoder.encode(JSON.stringify(claims)));
  const signingInput = `${TOKEN_VERSION_V2}.${signingKey.kid}.${payloadB64}`;
  const sig = await getSubtle().sign(
    PQ_ALGORITHMS.signing as AlgorithmIdentifier,
    signingKey.privateKey,
    textEncoder.encode(signingInput),
  );
  const token = `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
  const maxBytes = options?.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES;
  if (token.length > maxBytes) {
    throw new Error(`Signed token exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return token;
}

export async function signTokenV1Hmac<T extends Record<string, unknown>>(
  payload: T,
  hmacKey: HmacV1Key,
  options?: SignTokenOptions,
): Promise<string> {
  assertValidKid(hmacKey.kid);
  const claims = buildTokenClaims(payload, options);
  const payloadB64 = bytesToBase64Url(textEncoder.encode(JSON.stringify(claims)));
  const signingInput = `${TOKEN_VERSION_V1}.${hmacKey.kid}.${payloadB64}`;
  const key = await importHmacKey(hmacKey.secret, ["sign"]);
  const mac = await getSubtle().sign("HMAC", key, textEncoder.encode(signingInput));
  const token = `${signingInput}.${bytesToBase64Url(new Uint8Array(mac))}`;
  const maxBytes = options?.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES;
  if (token.length > maxBytes) {
    throw new Error(`Signed token exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return token;
}

function failToken(code: TokenErrorCode, message: string): {
  ok: false;
  code: TokenErrorCode;
  message: string;
} {
  return { ok: false, code, message };
}

function matchesAudience(aud: unknown, expected: string | readonly string[]): boolean {
  const allowed = typeof expected === "string" ? [expected] : expected;
  if (typeof aud === "string") return allowed.includes(aud);
  if (Array.isArray(aud)) {
    return aud.some((entry) => typeof entry === "string" && allowed.includes(entry));
  }
  return false;
}

export async function verifyTokenDual<T extends Record<string, unknown>>(
  token: string,
  keyring: DualVerifyKeyring,
  options?: VerifyTokenOptions,
): Promise<VerifyTokenResult<T>> {
  const maxBytes = options?.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES;
  if (typeof token !== "string" || token.length === 0) {
    return failToken("MALFORMED_TOKEN", "Token must be a non-empty string");
  }
  if (token.length > maxBytes || textEncoder.encode(token).byteLength > maxBytes) {
    return failToken("TOKEN_TOO_LARGE", "Token exceeds maximum allowed size");
  }

  const parts = token.split(".");
  if (parts.length !== 4) {
    return failToken("MALFORMED_TOKEN", "Token must contain exactly 4 dot-separated segments");
  }
  const [version, kid, payloadB64, sigB64] = parts as [string, string, string, string];
  if (!KID_PATTERN.test(kid) || payloadB64.length === 0 || sigB64.length === 0) {
    return failToken("MALFORMED_TOKEN", "Token header or segment encoding is invalid");
  }

  const sigBytes = base64UrlToBytes(sigB64);
  if (!sigBytes) {
    return failToken("MALFORMED_TOKEN", "Token signature encoding is invalid");
  }

  const signingInput = textEncoder.encode(`${version}.${kid}.${payloadB64}`);
  let algorithm: typeof PQ_ALGORITHMS.legacyMac | typeof PQ_ALGORITHMS.signing;

  if (version === TOKEN_VERSION_V2) {
    assertPostQuantumWebCryptoSupported();
    const entry = keyring.mlDsa65Keys.find((k) => k.kid === kid);
    if (!entry) {
      return failToken("UNKNOWN_KID", "Unknown v2 signing key id");
    }
    if (sigBytes.byteLength !== ML_DSA_65_SIGNATURE_BYTES) {
      return failToken("INVALID_SIGNATURE", "Invalid v2 signature length");
    }
    const valid = await getSubtle().verify(
      PQ_ALGORITHMS.signing as AlgorithmIdentifier,
      entry.publicKey,
      sigBytes,
      signingInput,
    );
    if (!valid) {
      return failToken("INVALID_SIGNATURE", "Invalid v2 signature");
    }
    algorithm = PQ_ALGORITHMS.signing;
  } else if (version === TOKEN_VERSION_V1) {
    if (options?.allowV1 === false) {
      return failToken("V1_DISABLED", "Legacy v1 HMAC tokens are disabled");
    }
    const entry = keyring.hmacV1Keys?.find((k) => k.kid === kid);
    if (!entry) {
      return failToken("UNKNOWN_KID", "Unknown v1 HMAC key id");
    }
    if (sigBytes.byteLength !== HMAC_SHA256_BYTES) {
      return failToken("INVALID_SIGNATURE", "Invalid v1 MAC length");
    }
    const hmacKey = await importHmacKey(entry.secret, ["verify"]);
    let valid: boolean;
    if (hmacKey.usages.includes("verify")) {
      valid = await getSubtle().verify("HMAC", hmacKey, sigBytes, signingInput);
    } else {
      const expectedMac = new Uint8Array(await getSubtle().sign("HMAC", hmacKey, signingInput));
      valid = constantTimeEqual(expectedMac, sigBytes);
    }
    if (!valid) {
      return failToken("INVALID_SIGNATURE", "Invalid v1 MAC");
    }
    algorithm = PQ_ALGORITHMS.legacyMac;
  } else {
    return failToken("UNSUPPORTED_VERSION", "Unsupported token version");
  }

  // Only decode and parse JSON after cryptographic verification succeeds.
  const payloadBytes = base64UrlToBytes(payloadB64);
  if (!payloadBytes) {
    return failToken("INVALID_PAYLOAD", "Token payload encoding is invalid");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(payloadBytes));
  } catch {
    return failToken("INVALID_PAYLOAD", "Token payload is not valid UTF-8 JSON");
  }
  if (!isPlainObject(parsed) || hasDangerousKeys(parsed)) {
    return failToken("INVALID_PAYLOAD", "Token payload must be a safe JSON object");
  }

  const iat = parsed["iat"];
  const exp = parsed["exp"];
  if (typeof iat !== "number" || !Number.isFinite(iat) || typeof exp !== "number" || !Number.isFinite(exp)) {
    return failToken("MISSING_CLAIMS", "Token must include finite numeric iat and exp claims");
  }
  if (exp < iat) {
    return failToken("INVALID_PAYLOAD", "Token exp must not precede iat");
  }

  const now = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = options?.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  if (exp <= now - skew) {
    return failToken("TOKEN_EXPIRED", "Token has expired");
  }
  if (iat > now + skew) {
    return failToken("TOKEN_FROM_FUTURE", "Token iat is in the future");
  }

  if (options?.expectedAud !== undefined && !matchesAudience(parsed["aud"], options.expectedAud)) {
    return failToken("AUDIENCE_MISMATCH", "Token audience does not match");
  }
  if (options?.expectedIss !== undefined && parsed["iss"] !== options.expectedIss) {
    return failToken("ISSUER_MISMATCH", "Token issuer does not match");
  }

  return {
    ok: true,
    version: version as typeof TOKEN_VERSION_V1 | typeof TOKEN_VERSION_V2,
    algorithm,
    kid,
    payload: parsed as T & { iat: number; exp: number },
  };
}

// ---------------------------------------------------------------------------
// ML-KEM-768 (FIPS 203) + HKDF-SHA-256 + AES-256-GCM Envelope Encryption
// ---------------------------------------------------------------------------

export interface MlKem768Recipient {
  kid: string;
  publicKey: CryptoKey;
}

export interface MlKem768DecryptionKey {
  kid: string;
  privateKey: CryptoKey;
}

export interface EnvelopeOptions {
  aad?: string;
  maxEnvelopeBytes?: number;
}

export async function generateMlKem768KeyPair(extractable = true): Promise<CryptoKeyPair> {
  assertPostQuantumWebCryptoSupported();
  return (await getSubtle().generateKey(PQ_ALGORITHMS.kem as AlgorithmIdentifier, extractable, [
    "encapsulateBits",
    "decapsulateBits",
  ] as unknown as KeyUsage[])) as CryptoKeyPair;
}

export async function exportMlKem768PrivateSeed(privateKey: CryptoKey): Promise<string> {
  const raw = await getSubtle().exportKey("raw-seed" as "raw", privateKey);
  const bytes = new Uint8Array(raw);
  if (bytes.byteLength !== ML_KEM_768_SEED_BYTES) {
    throw new Error(`Expected ${ML_KEM_768_SEED_BYTES}-byte ${PQ_ALGORITHMS.kem} seed`);
  }
  return bytesToBase64Url(bytes);
}

export async function exportMlKem768PublicKey(publicKey: CryptoKey): Promise<string> {
  const raw = await getSubtle().exportKey("raw-public" as "raw", publicKey);
  const bytes = new Uint8Array(raw);
  if (bytes.byteLength !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Expected ${ML_KEM_768_PUBLIC_KEY_BYTES}-byte ${PQ_ALGORITHMS.kem} public key`,
    );
  }
  return bytesToBase64Url(bytes);
}

export async function exportMlKem768Jwk(key: CryptoKey): Promise<JsonWebKey> {
  return await getSubtle().exportKey("jwk", key);
}

export async function importMlKem768PrivateKey(
  input: string | Uint8Array | JsonWebKey,
  options?: { format?: "raw-seed" | "pkcs8" | "jwk"; extractable?: boolean },
): Promise<CryptoKey> {
  assertPostQuantumWebCryptoSupported();
  const extractable = options?.extractable ?? false;
  const format =
    options?.format ?? (typeof input === "string" || input instanceof Uint8Array ? "raw-seed" : "jwk");
  const usages = ["decapsulateBits"] as unknown as KeyUsage[];
  if (format === "jwk") {
    if (typeof input === "string" || input instanceof Uint8Array) {
      throw new Error("JWK format requires a JsonWebKey object");
    }
    return await getSubtle().importKey(
      "jwk",
      input,
      PQ_ALGORITHMS.kem as AlgorithmIdentifier,
      extractable,
      usages,
    );
  }
  if (!(typeof input === "string" || input instanceof Uint8Array)) {
    throw new Error(`Format "${format}" requires base64url string or Uint8Array input`);
  }
  const bytes = decodeKeyInput(input);
  if (format === "raw-seed" && bytes.byteLength !== ML_KEM_768_SEED_BYTES) {
    throw new Error(`${PQ_ALGORITHMS.kem} raw-seed must be ${ML_KEM_768_SEED_BYTES} bytes`);
  }
  return await getSubtle().importKey(
    format as "raw",
    bytes,
    PQ_ALGORITHMS.kem as AlgorithmIdentifier,
    extractable,
    usages,
  );
}

export async function importMlKem768PublicKey(
  input: string | Uint8Array | JsonWebKey,
  options?: { format?: "raw-public" | "spki" | "jwk"; extractable?: boolean },
): Promise<CryptoKey> {
  assertPostQuantumWebCryptoSupported();
  const extractable = options?.extractable ?? true;
  const format =
    options?.format ?? (typeof input === "string" || input instanceof Uint8Array ? "raw-public" : "jwk");
  const usages = ["encapsulateBits"] as unknown as KeyUsage[];
  if (format === "jwk") {
    if (typeof input === "string" || input instanceof Uint8Array) {
      throw new Error("JWK format requires a JsonWebKey object");
    }
    return await getSubtle().importKey(
      "jwk",
      input,
      PQ_ALGORITHMS.kem as AlgorithmIdentifier,
      extractable,
      usages,
    );
  }
  if (!(typeof input === "string" || input instanceof Uint8Array)) {
    throw new Error(`Format "${format}" requires base64url string or Uint8Array input`);
  }
  const bytes = decodeKeyInput(input);
  if (format === "raw-public" && bytes.byteLength !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new Error(
      `${PQ_ALGORITHMS.kem} raw-public key must be ${ML_KEM_768_PUBLIC_KEY_BYTES} bytes`,
    );
  }
  return await getSubtle().importKey(
    format as "raw",
    bytes,
    PQ_ALGORITHMS.kem as AlgorithmIdentifier,
    extractable,
    usages,
  );
}

export async function deriveMlKem768PublicKey(privateKey: CryptoKey): Promise<CryptoKey> {
  const subtle = getSubtle();
  if (typeof subtle.getPublicKey !== "function") {
    throw new Error("SubtleCrypto.getPublicKey is unavailable in this runtime");
  }
  return await subtle.getPublicKey(privateKey, ["encapsulateBits"] as unknown as KeyUsage[]);
}

async function deriveAesGcmKey(
  sharedSecret: ArrayBuffer,
  iv: Uint8Array<ArrayBuffer>,
  kid: string,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const hkdfKey = await getSubtle().importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return await getSubtle().deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: iv,
      info: textEncoder.encode(`${ENVELOPE_VERSION}-aes256gcm|${kid}`),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

function buildEnvelopeAad(
  kid: string,
  kemCtB64: string,
  ivB64: string,
  contextAad: string | undefined,
): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(`${ENVELOPE_VERSION}|${kid}|${kemCtB64}|${ivB64}|${contextAad ?? ""}`);
}

export function parseEnvelopeHeader(
  envelope: string,
): { version: typeof ENVELOPE_VERSION; kid: string } | null {
  if (typeof envelope !== "string" || envelope.length > DEFAULT_MAX_ENVELOPE_BYTES) return null;
  const parts = envelope.split(".");
  if (parts.length !== 5) return null;
  const [version, kid] = parts as [string, string, string, string, string];
  if (version !== ENVELOPE_VERSION || !KID_PATTERN.test(kid)) return null;
  return { version, kid };
}

export async function encryptEnvelope(
  plaintext: string | Uint8Array,
  recipient: MlKem768Recipient,
  options?: EnvelopeOptions,
): Promise<string> {
  assertPostQuantumWebCryptoSupported();
  assertValidKid(recipient.kid);
  const subtle = getSubtle();
  if (typeof subtle.encapsulateBits !== "function") {
    throw new Error("SubtleCrypto.encapsulateBits is unavailable in this runtime");
  }

  const { ciphertext: kemCt, sharedKey } = await subtle.encapsulateBits(
    PQ_ALGORITHMS.kem as AlgorithmIdentifier,
    recipient.publicKey,
  );
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  crypto.getRandomValues(iv);
  const aesKey = await deriveAesGcmKey(sharedKey, iv, recipient.kid, ["encrypt"]);

  const kemCtB64 = bytesToBase64Url(new Uint8Array(kemCt));
  const ivB64 = bytesToBase64Url(iv);
  const additionalData = buildEnvelopeAad(recipient.kid, kemCtB64, ivB64, options?.aad);
  const data = typeof plaintext === "string" ? textEncoder.encode(plaintext) : toOwnedBytes(plaintext);

  const aesCt = await subtle.encrypt({ name: "AES-GCM", iv, additionalData }, aesKey, data);
  const envelope = `${ENVELOPE_VERSION}.${recipient.kid}.${kemCtB64}.${ivB64}.${bytesToBase64Url(new Uint8Array(aesCt))}`;
  const maxBytes = options?.maxEnvelopeBytes ?? DEFAULT_MAX_ENVELOPE_BYTES;
  if (envelope.length > maxBytes) {
    throw new Error(`Envelope exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return envelope;
}

export async function decryptEnvelope(
  envelope: string,
  keyring: readonly MlKem768DecryptionKey[],
  options?: EnvelopeOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  assertPostQuantumWebCryptoSupported();
  const maxBytes = options?.maxEnvelopeBytes ?? DEFAULT_MAX_ENVELOPE_BYTES;
  if (typeof envelope !== "string" || envelope.length > maxBytes) {
    throw new Error("Envelope is invalid or exceeds maximum allowed size");
  }
  const parts = envelope.split(".");
  if (parts.length !== 5) {
    throw new Error("Envelope must contain exactly 5 dot-separated segments");
  }
  const [version, kid, kemCtB64, ivB64, aesCtB64] = parts as [
    string,
    string,
    string,
    string,
    string,
  ];
  if (version !== ENVELOPE_VERSION || !KID_PATTERN.test(kid)) {
    throw new Error("Unsupported envelope version or invalid key id");
  }

  const entry = keyring.find((k) => k.kid === kid);
  if (!entry) {
    throw new Error("No decryption key found for envelope key id");
  }

  const kemCt = base64UrlToBytes(kemCtB64);
  const iv = base64UrlToBytes(ivB64);
  const aesCt = base64UrlToBytes(aesCtB64);
  if (!kemCt || !iv || !aesCt) {
    throw new Error("Envelope segment encoding is invalid");
  }
  if (
    kemCt.byteLength !== ML_KEM_768_CIPHERTEXT_BYTES ||
    iv.byteLength !== AES_GCM_IV_BYTES ||
    aesCt.byteLength < AES_GCM_TAG_BYTES
  ) {
    throw new Error("Envelope segment length is invalid");
  }

  const subtle = getSubtle();
  if (typeof subtle.decapsulateBits !== "function") {
    throw new Error("SubtleCrypto.decapsulateBits is unavailable in this runtime");
  }

  const sharedKey = await subtle.decapsulateBits(
    PQ_ALGORITHMS.kem as AlgorithmIdentifier,
    entry.privateKey,
    kemCt,
  );
  const aesKey = await deriveAesGcmKey(sharedKey, iv, kid, ["decrypt"]);
  const additionalData = buildEnvelopeAad(kid, kemCtB64, ivB64, options?.aad);

  const decrypted = await subtle.decrypt({ name: "AES-GCM", iv, additionalData }, aesKey, aesCt);
  return new Uint8Array(decrypted);
}

export async function decryptEnvelopeToString(
  envelope: string,
  keyring: readonly MlKem768DecryptionKey[],
  options?: EnvelopeOptions,
): Promise<string> {
  const bytes = await decryptEnvelope(envelope, keyring, options);
  return textDecoder.decode(bytes);
}

export async function rotateEnvelope(
  envelope: string,
  oldKeyring: readonly MlKem768DecryptionKey[],
  newRecipient: MlKem768Recipient,
  options?: EnvelopeOptions,
): Promise<string> {
  assertValidKid(newRecipient.kid);
  const plaintext = await decryptEnvelope(envelope, oldKeyring, options);
  return await encryptEnvelope(plaintext, newRecipient, options);
}

// ---------------------------------------------------------------------------
// X25519MLKEM768 Edge TLS Inspection & Enforcement
// ---------------------------------------------------------------------------

export interface CfTlsMetadata {
  tlsClientKeyExchangeGroup?: string | undefined;
  tlsVersion?: string | undefined;
  tlsCipher?: string | undefined;
}

export type EdgeTlsClassification = "pq" | "classical" | "unknown" | "unavailable";

export interface EdgeTlsInspection {
  classification: EdgeTlsClassification;
  isPostQuantum: boolean;
  keyExchangeGroup: string | null;
  tlsVersion: string | null;
  tlsCipher: string | null;
}

export interface EnforceEdgeTlsOptions {
  mode?: "observe" | "enforce";
  allowLocalhost?: boolean;
  allowedGroups?: readonly string[];
}

export interface EdgeTlsEnforcementResult {
  allowed: boolean;
  inspection: EdgeTlsInspection;
  headerName: "X-PQ-TLS-Status";
  headerValue: string;
  response?: Response;
}

function readCfMetadata(request: Request | { cf?: CfTlsMetadata | undefined }): CfTlsMetadata | undefined {
  return (request as { cf?: CfTlsMetadata | undefined }).cf;
}

function isLocalhostRequestWithoutCf(request: Request | { cf?: CfTlsMetadata | undefined }): boolean {
  if (readCfMetadata(request) !== undefined) return false;
  if (!(request instanceof Request)) return false;
  try {
    return LOOPBACK_HOSTNAMES.has(new URL(request.url).hostname);
  } catch {
    return false;
  }
}

export function inspectEdgeTls(
  request: Request | { cf?: CfTlsMetadata | undefined },
  options?: { allowedGroups?: readonly string[] },
): EdgeTlsInspection {
  const cf = readCfMetadata(request);
  const group = typeof cf?.tlsClientKeyExchangeGroup === "string" ? cf.tlsClientKeyExchangeGroup : null;
  const tlsVersion = typeof cf?.tlsVersion === "string" ? cf.tlsVersion : null;
  const tlsCipher = typeof cf?.tlsCipher === "string" ? cf.tlsCipher : null;
  const allowedGroups = options?.allowedGroups ?? DEFAULT_ALLOWED_PQ_TLS_GROUPS;

  if (!group) {
    return { classification: "unavailable", isPostQuantum: false, keyExchangeGroup: null, tlsVersion, tlsCipher };
  }
  if (allowedGroups.includes(group)) {
    return { classification: "pq", isPostQuantum: true, keyExchangeGroup: group, tlsVersion, tlsCipher };
  }
  if (group === "UNK") {
    return { classification: "unknown", isPostQuantum: false, keyExchangeGroup: group, tlsVersion, tlsCipher };
  }
  return { classification: "classical", isPostQuantum: false, keyExchangeGroup: group, tlsVersion, tlsCipher };
}

export function enforcePostQuantumTls(
  request: Request | { cf?: CfTlsMetadata | undefined },
  options?: EnforceEdgeTlsOptions,
): EdgeTlsEnforcementResult {
  const mode = options?.mode ?? "observe";
  const inspection = inspectEdgeTls(
    request,
    options?.allowedGroups ? { allowedGroups: options.allowedGroups } : undefined,
  );
  const headerValue = inspection.isPostQuantum
    ? `pq:${inspection.keyExchangeGroup}`
    : `${inspection.classification}:${inspection.keyExchangeGroup ?? "none"}`;

  if (mode === "observe" || inspection.isPostQuantum) {
    return { allowed: true, inspection, headerName: "X-PQ-TLS-Status", headerValue };
  }
  if (options?.allowLocalhost === true && isLocalhostRequestWithoutCf(request)) {
    return { allowed: true, inspection, headerName: "X-PQ-TLS-Status", headerValue: "localhost-bypass" };
  }

  return {
    allowed: false,
    inspection,
    headerName: "X-PQ-TLS-Status",
    headerValue,
    response: new Response(
      JSON.stringify({
        error: "post_quantum_tls_required",
        required_group: PQ_ALGORITHMS.tlsKeyExchangeGroup,
        status: inspection.classification,
      }),
      {
        status: 426,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-PQ-TLS-Status": headerValue,
        },
      },
    ),
  };
}
