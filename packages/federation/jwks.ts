/**
 * Post-quantum (`AKP` / `ML-DSA-65`) and optional classical (`EC` P-256 / `ES256`)
 * JWKS publishing, strict parsing, remote fetching, and auto-refreshing `kid`
 * rotation verifier for `@colorado-startups/post-quantum-encrypted-logins/federation`.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  base64UrlToBytes,
  exportMlDsa65PublicKey,
  importMlDsa65PublicKey,
  type DualVerifyKeyring,
  type HmacV1Key,
  type MlDsa65VerifyKey,
} from "../core/index.js";
import type { FetchLike } from "../oauth/crypto.js";
import {
  verifyVerifiedMemberAssertion,
  verifyVerifiedSessionRequest,
  type ExtractTokenOptions,
  type VerifyAssertionOptions,
  type VerifyAssertionResult,
} from "./assertions.js";
import {
  verifyFederationIdToken,
  type VerifyIdTokenOptions,
  type VerifyIdTokenResult,
} from "./oidc.js";

export const MAX_FEDERATION_JWKS_BYTES = 128 * 1024;
export const MAX_FEDERATION_JWKS_KEYS = 32;
export const DEFAULT_JWKS_FETCH_TIMEOUT_MS = 10_000;
export const DEFAULT_JWKS_CACHE_TTL_MS = 5 * 60_000;
export const DEFAULT_JWKS_MIN_REFRESH_INTERVAL_MS = 10_000;

const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const JWKS_USER_AGENT =
  "post-quantum-encrypted-logins (+https://github.com/Colorado-Startups/post-quantum-encrypted-logins)";
const EC_COORD_BYTES = 32;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface MlDsa65PublicJwk {
  kty: "AKP";
  alg: "ML-DSA-65";
  use: "sig";
  kid: string;
  pub: string;
}

export interface Es256PublicJwk {
  kty: "EC";
  crv: "P-256";
  alg: "ES256";
  use: "sig";
  kid: string;
  x: string;
  y: string;
}

export type FederationPublicJwk = MlDsa65PublicJwk | Es256PublicJwk;

export interface FederationJwksDocument {
  keys: FederationPublicJwk[];
}

export interface Es256SigningKey {
  kid: string;
  privateKey: CryptoKey;
}

export interface Es256VerifyKey {
  kid: string;
  publicKey: CryptoKey;
}

export interface FederationCombinedKeyring {
  mlDsa65Keys: MlDsa65VerifyKey[];
  es256Keys: Es256VerifyKey[];
}

export interface FetchFederationJwksOptions {
  fetchImpl?: FetchLike | undefined;
  timeoutMs?: number | undefined;
  maxBytes?: number | undefined;
  allowHttpLoopback?: boolean | undefined;
}

export interface RemoteJwksVerifierOptions extends FetchFederationJwksOptions {
  jwksUrl: string;
  cacheTtlMs?: number | undefined;
  minRefreshIntervalMs?: number | undefined;
  hmacV1Keys?: readonly HmacV1Key[] | undefined;
  nowMs?: (() => number) | undefined;
}

function assertValidKid(kid: string): void {
  if (!KID_PATTERN.test(kid)) {
    throw new Error("Invalid key id: must match /^[A-Za-z0-9_-]{1,64}$/");
  }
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

/**
 * Exports an ML-DSA-65 public key as a strict public-only `AKP` JWK.
 * Never includes private fields (`priv`, `d`, `ext`, `key_ops`).
 */
export async function exportMlDsa65PublicJwk(
  kid: string,
  publicKey: CryptoKey,
): Promise<MlDsa65PublicJwk> {
  assertValidKid(kid);
  const pub = await exportMlDsa65PublicKey(publicKey);
  const raw = base64UrlToBytes(pub);
  if (!raw || raw.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid ML-DSA-65 public key length (expected ${ML_DSA_65_PUBLIC_KEY_BYTES})`);
  }
  return {
    kty: "AKP",
    alg: "ML-DSA-65",
    use: "sig",
    kid,
    pub,
  };
}

/**
 * Exports an ECDSA P-256 public key as a strict public-only `EC` JWK.
 * Never includes private fields (`d`, `ext`, `key_ops`).
 */
export async function exportEs256PublicJwk(
  kid: string,
  publicKey: CryptoKey,
): Promise<Es256PublicJwk> {
  assertValidKid(kid);
  const jwk = await crypto.subtle.exportKey("jwk", publicKey);
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("Expected an EC P-256 public key for ES256 JWK export");
  }
  const xBytes = base64UrlToBytes(jwk.x);
  const yBytes = base64UrlToBytes(jwk.y);
  if (!xBytes || xBytes.byteLength !== EC_COORD_BYTES || !yBytes || yBytes.byteLength !== EC_COORD_BYTES) {
    throw new Error("Invalid EC P-256 public key coordinate encoding");
  }
  return {
    kty: "EC",
    crv: "P-256",
    alg: "ES256",
    use: "sig",
    kid,
    x: jwk.x,
    y: jwk.y,
  };
}

/**
 * Builds a public-only JWKS document containing `ML-DSA-65` (`AKP`) keys and
 * optional `ES256` (`EC` P-256) keys. Enforces unique `kid` values across all keys.
 */
export async function buildFederationJwks(input: {
  mlDsa65Keys: readonly MlDsa65VerifyKey[];
  es256Keys?: readonly Es256VerifyKey[] | undefined;
}): Promise<FederationJwksDocument> {
  const seenKids = new Set<string>();
  const keys: FederationPublicJwk[] = [];

  for (const entry of input.mlDsa65Keys) {
    assertValidKid(entry.kid);
    if (seenKids.has(entry.kid)) {
      throw new Error(`Duplicate JWKS key id "${entry.kid}"`);
    }
    seenKids.add(entry.kid);
    keys.push(await exportMlDsa65PublicJwk(entry.kid, entry.publicKey));
  }

  if (input.es256Keys) {
    for (const entry of input.es256Keys) {
      assertValidKid(entry.kid);
      if (seenKids.has(entry.kid)) {
        throw new Error(`Duplicate JWKS key id "${entry.kid}"`);
      }
      seenKids.add(entry.kid);
      keys.push(await exportEs256PublicJwk(entry.kid, entry.publicKey));
    }
  }

  if (keys.length > MAX_FEDERATION_JWKS_KEYS) {
    throw new Error(`JWKS exceeds maximum key count (${MAX_FEDERATION_JWKS_KEYS})`);
  }
  const serializedBytes = textEncoder.encode(JSON.stringify({ keys })).byteLength;
  if (serializedBytes > MAX_FEDERATION_JWKS_BYTES) {
    throw new Error(`JWKS exceeds maximum serialized size (${MAX_FEDERATION_JWKS_BYTES} bytes)`);
  }

  return { keys };
}

/**
 * Parses and imports public verification keys from a JWKS document.
 * Rejects prototype-polluting keys, duplicate `kid`s, and documents exceeding
 * `maxKeys`. Ignores non-signing (`use !== "sig"`) keys and strips any
 * unexpected private fields before importing.
 */
export async function importKeyringFromJwks(
  jwks: unknown,
  options?: { maxKeys?: number | undefined },
): Promise<FederationCombinedKeyring> {
  if (!isPlainObject(jwks) || hasDangerousKeys(jwks)) {
    throw new Error("Invalid JWKS document");
  }
  const rawKeys = jwks["keys"];
  if (!Array.isArray(rawKeys)) {
    throw new Error("JWKS document must contain a keys array");
  }
  const maxKeys = options?.maxKeys ?? MAX_FEDERATION_JWKS_KEYS;
  if (rawKeys.length > maxKeys) {
    throw new Error(`JWKS contains more than ${maxKeys} keys`);
  }

  const mlDsa65Keys: MlDsa65VerifyKey[] = [];
  const es256Keys: Es256VerifyKey[] = [];
  const seenKids = new Set<string>();

  for (const item of rawKeys) {
    if (!isPlainObject(item) || hasDangerousKeys(item)) {
      throw new Error("Invalid JWK entry in JWKS");
    }
    const use = item["use"];
    if (use !== undefined && use !== "sig") {
      continue;
    }
    const kid = item["kid"];
    if (typeof kid !== "string" || !KID_PATTERN.test(kid)) {
      throw new Error("JWK entry is missing a valid kid");
    }
    if (seenKids.has(kid)) {
      throw new Error(`Duplicate JWKS key id "${kid}"`);
    }

    const kty = item["kty"];
    const alg = item["alg"];

    if (kty === "AKP" && alg === "ML-DSA-65") {
      const pub = item["pub"];
      if (typeof pub !== "string") {
        throw new Error(`ML-DSA-65 JWK "${kid}" is missing pub field`);
      }
      const pubBytes = base64UrlToBytes(pub);
      if (!pubBytes || pubBytes.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
        throw new Error(`ML-DSA-65 JWK "${kid}" has invalid pub length`);
      }
      const publicKey = await importMlDsa65PublicKey(
        { kty: "AKP", alg: "ML-DSA-65", pub } as JsonWebKey,
        { format: "jwk", extractable: true },
      );
      seenKids.add(kid);
      mlDsa65Keys.push({ kid, publicKey });
      continue;
    }

    if (kty === "EC" && item["crv"] === "P-256" && (alg === undefined || alg === "ES256")) {
      const x = item["x"];
      const y = item["y"];
      if (typeof x !== "string" || typeof y !== "string") {
        throw new Error(`ES256 JWK "${kid}" is missing x/y coordinates`);
      }
      const xBytes = base64UrlToBytes(x);
      const yBytes = base64UrlToBytes(y);
      if (
        !xBytes ||
        xBytes.byteLength !== EC_COORD_BYTES ||
        !yBytes ||
        yBytes.byteLength !== EC_COORD_BYTES
      ) {
        throw new Error(`ES256 JWK "${kid}" has invalid x/y coordinate length`);
      }
      const publicKey = await crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x, y },
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["verify"],
      );
      seenKids.add(kid);
      es256Keys.push({ kid, publicKey });
      continue;
    }

    // Ignore unsupported algorithms cleanly so forward-compatible JWKS entries do not break rotation.
  }

  return { mlDsa65Keys, es256Keys };
}

function assertAllowedJwksUrl(rawUrl: string, allowHttpLoopback: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid JWKS URL");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("JWKS URL must not include credentials");
  }
  if (parsed.protocol === "https:") return parsed.toString();
  if (
    parsed.protocol === "http:" &&
    allowHttpLoopback &&
    LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())
  ) {
    return parsed.toString();
  }
  throw new Error("JWKS URL must use HTTPS");
}

async function readResponseBytesCapped(res: Response, maxBytes: number): Promise<Uint8Array | null> {
  const contentLength = res.headers.get("Content-Length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) return null;
  }
  if (!res.body) {
    const buf = new Uint8Array(await res.arrayBuffer());
    return buf.byteLength <= maxBytes ? buf : null;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Fetches a remote JWKS document with HTTPS enforcement, credentials rejection,
 * request timeout, byte size ceiling (`64 KiB` default), and prototype-key rejection.
 */
export async function fetchFederationJwks(
  jwksUrl: string,
  options?: FetchFederationJwksOptions,
): Promise<FederationJwksDocument> {
  const url = assertAllowedJwksUrl(jwksUrl, options?.allowHttpLoopback === true);
  const maxBytes = options?.maxBytes ?? MAX_FEDERATION_JWKS_BYTES;
  const fetchFn: FetchLike = options?.fetchImpl ?? ((u, i) => fetch(u, i));
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    options?.timeoutMs ?? DEFAULT_JWKS_FETCH_TIMEOUT_MS,
  );
  try {
    const res = await fetchFn(url, {
      headers: { Accept: "application/json", "User-Agent": JWKS_USER_AGENT },
      redirect: "error",
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`JWKS fetch failed with status ${res.status}`);
    }
    const bytes = await readResponseBytesCapped(res, maxBytes);
    if (!bytes) {
      throw new Error(`JWKS response exceeds maximum allowed size (${maxBytes} bytes)`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(textDecoder.decode(bytes));
    } catch {
      throw new Error("JWKS response is not valid UTF-8 JSON");
    }
    if (!isPlainObject(parsed) || hasDangerousKeys(parsed) || !Array.isArray(parsed["keys"])) {
      throw new Error("JWKS response has invalid structure");
    }
    return parsed as unknown as FederationJwksDocument;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Caches a remote JWKS keyring and automatically refreshes once on `UNKNOWN_KID`
 * (throttled by `minRefreshIntervalMs`) to support zero-downtime key rotation.
 */
export function createRemoteJwksVerifier(options: RemoteJwksVerifierOptions) {
  const validatedUrl = assertAllowedJwksUrl(options.jwksUrl, options.allowHttpLoopback === true);
  const cacheTtlMs = options.cacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
  const minRefreshIntervalMs =
    options.minRefreshIntervalMs ?? DEFAULT_JWKS_MIN_REFRESH_INTERVAL_MS;
  const nowMs = options.nowMs ?? (() => Date.now());

  let cached: FederationCombinedKeyring | null = null;
  let lastFetchedAtMs = -Infinity;
  let lastAttemptAtMs = -Infinity;
  let inFlight: Promise<FederationCombinedKeyring> | null = null;

  async function refresh(): Promise<FederationCombinedKeyring> {
    if (inFlight) return await inFlight;
    lastAttemptAtMs = nowMs();
    inFlight = (async () => {
      try {
        const doc = await fetchFederationJwks(validatedUrl, {
          fetchImpl: options.fetchImpl,
          timeoutMs: options.timeoutMs,
          maxBytes: options.maxBytes,
          allowHttpLoopback: options.allowHttpLoopback,
        });
        const imported = await importKeyringFromJwks(doc);
        cached = imported;
        lastFetchedAtMs = nowMs();
        return imported;
      } finally {
        inFlight = null;
      }
    })();
    return await inFlight;
  }

  async function getKeyring(forceRefresh = false): Promise<FederationCombinedKeyring> {
    const now = nowMs();
    if (!forceRefresh && cached && now - lastFetchedAtMs < cacheTtlMs) {
      return cached;
    }
    return await refresh();
  }

  function toDual(keyring: FederationCombinedKeyring): DualVerifyKeyring {
    return {
      mlDsa65Keys: keyring.mlDsa65Keys,
      ...(options.hmacV1Keys ? { hmacV1Keys: options.hmacV1Keys } : {}),
    };
  }

  async function getKeyringAfterUnknownKid(
    previous: FederationCombinedKeyring,
  ): Promise<FederationCombinedKeyring | null> {
    if (inFlight) return await inFlight;
    if (cached && cached !== previous) return cached;
    if (nowMs() - lastAttemptAtMs < minRefreshIntervalMs) return null;
    return await refresh();
  }

  async function verifyAssertion(
    token: string,
    verifyOpts: VerifyAssertionOptions,
  ): Promise<VerifyAssertionResult> {
    const keyring = await getKeyring(false);
    const first = await verifyVerifiedMemberAssertion(token, toDual(keyring), verifyOpts);
    if (!first.ok && first.code === "UNKNOWN_KID") {
      const refreshed = await getKeyringAfterUnknownKid(keyring);
      if (refreshed) {
        return await verifyVerifiedMemberAssertion(token, toDual(refreshed), verifyOpts);
      }
    }
    return first;
  }

  async function verifyRequest(
    request: Request,
    verifyOpts: VerifyAssertionOptions & ExtractTokenOptions,
  ): Promise<VerifyAssertionResult> {
    const keyring = await getKeyring(false);
    const first = await verifyVerifiedSessionRequest(request, toDual(keyring), verifyOpts);
    if (!first.ok && first.code === "UNKNOWN_KID") {
      const refreshed = await getKeyringAfterUnknownKid(keyring);
      if (refreshed) {
        return await verifyVerifiedSessionRequest(request, toDual(refreshed), verifyOpts);
      }
    }
    return first;
  }

  async function verifyIdToken(
    idToken: string,
    verifyOpts: VerifyIdTokenOptions,
  ): Promise<VerifyIdTokenResult> {
    const keyring = await getKeyring(false);
    const first = await verifyFederationIdToken(idToken, keyring, verifyOpts);
    if (!first.ok && first.code === "UNKNOWN_KID") {
      const refreshed = await getKeyringAfterUnknownKid(keyring);
      if (refreshed) {
        return await verifyFederationIdToken(idToken, refreshed, verifyOpts);
      }
    }
    return first;
  }

  return {
    getKeyring,
    verifyAssertion,
    verifyRequest,
    verifyIdToken,
  };
}
