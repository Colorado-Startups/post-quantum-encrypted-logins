/**
 * Zero-dependency WebCrypto primitives for OAuth 2.0 / OIDC and OAuth 2.1:
 * PKCE S256 generation and verification, cookie-safe HMAC-SHA256 state tokens,
 * Apple ES256 client-secret JWT signing, and strict RS256/ES256 OIDC ID-token
 * verification with JWKS lookup.
 *
 * Uses `constantTimeEqual` from `packages/core/pq-crypto.ts` so every helper
 * runs identically in Node 26 and Cloudflare `workerd`.
 */

import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual } from "../core/pq-crypto.js";

export const MAX_STATE_TOKEN_BYTES = 3_500;
export const MAX_JWKS_BYTES = 64 * 1024;
export const DEFAULT_OAUTH_FETCH_TIMEOUT_MS = 10_000;
export const APPLE_AUDIENCE = "https://appleid.apple.com";

const OAUTH_USER_AGENT = "post-quantum-encrypted-logins (+https://github.com/Colorado-Startups/post-quantum-encrypted-logins)";
const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function textToBase64Url(text: string): string {
  return bytesToBase64Url(textEncoder.encode(text));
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

function parseJsonSafe(bytes: Uint8Array): unknown | null {
  try {
    const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
    if (hasDangerousKeys(parsed)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function createPkce(): Promise<{ codeVerifier: string; codeChallenge: string }> {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const codeVerifier = bytesToBase64Url(bytes);
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(codeVerifier));
  return {
    codeVerifier,
    codeChallenge: bytesToBase64Url(new Uint8Array(digest)),
  };
}

/**
 * Verifies an RFC 7636 PKCE `S256` verifier against the stored challenge using
 * constant-time byte comparison. Rejects malformed verifiers/challenges.
 */
export async function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string,
): Promise<boolean> {
  if (
    typeof codeVerifier !== "string" ||
    typeof expectedChallenge !== "string" ||
    !PKCE_VERIFIER_PATTERN.test(codeVerifier) ||
    !PKCE_CHALLENGE_PATTERN.test(expectedChallenge)
  ) {
    return false;
  }
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(codeVerifier));
  const computed = textEncoder.encode(bytesToBase64Url(new Uint8Array(digest)));
  const expected = textEncoder.encode(expectedChallenge);
  return constantTimeEqual(computed, expected);
}

export async function signHmacStateToken(secret: string, payload: unknown): Promise<string> {
  if (!secret || secret.length < 16) {
    throw new Error("OAuth signing secret must be at least 16 characters");
  }
  const body = textToBase64Url(JSON.stringify(payload));
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, textEncoder.encode(body)));
  const token = `${body}.${bytesToBase64Url(sig)}`;
  if (textEncoder.encode(token).byteLength > MAX_STATE_TOKEN_BYTES) {
    throw new Error("Signed OAuth state token exceeds cookie-safe byte limit");
  }
  return token;
}

/**
 * Verifies a compact HMAC-SHA256 OAuth state/pending cookie token BEFORE
 * parsing JSON, enforcing size cap and prototype-key rejection.
 */
export async function verifyHmacStateToken<T>(
  secret: string,
  token: string | null | undefined,
): Promise<T | null> {
  if (!secret || !token || typeof token !== "string") return null;
  if (textEncoder.encode(token).byteLength > MAX_STATE_TOKEN_BYTES) return null;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) return null;
  const body = token.slice(0, dot);
  const sigBytes = base64UrlToBytes(token.slice(dot + 1));
  if (!sigBytes || sigBytes.byteLength !== 32) return null;

  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify("HMAC", key, sigBytes, textEncoder.encode(body));
  if (!valid) return null;

  const rawBytes = base64UrlToBytes(body);
  if (!rawBytes) return null;
  const parsed = parseJsonSafe(rawBytes);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  return parsed as T;
}

function pemToDerBytes(pem: string): Uint8Array<ArrayBuffer> | null {
  const cleaned = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  if (!cleaned) return null;
  try {
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export interface AppleClientSecretInput {
  clientId: string;
  teamId: string;
  keyId: string;
  /** PKCS#8 P-256 PEM string or raw PKCS#8 DER bytes. */
  privateKey: string | Uint8Array;
}

/**
 * Signs a short-lived ES256 client-secret JWT required by Sign in with Apple.
 */
export async function signAppleClientSecretJwt(
  input: AppleClientSecretInput,
  now: Date = new Date(),
  ttlSeconds = 300,
): Promise<string> {
  if (!input.clientId || !input.teamId || !input.keyId || !input.privateKey) {
    throw new Error("Missing Apple OAuth credentials");
  }
  const der =
    input.privateKey instanceof Uint8Array
      ? new Uint8Array(input.privateKey)
      : pemToDerBytes(input.privateKey);
  if (!der || der.byteLength === 0) {
    throw new Error("Invalid Apple private key format");
  }

  const key = await crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const nowSec = Math.floor(now.getTime() / 1000);
  const header = textToBase64Url(JSON.stringify({ alg: "ES256", kid: input.keyId, typ: "JWT" }));
  const claims = textToBase64Url(
    JSON.stringify({
      iss: input.teamId,
      iat: nowSec,
      exp: nowSec + ttlSeconds,
      aud: APPLE_AUDIENCE,
      sub: input.clientId,
    }),
  );
  const signingInput = `${header}.${claims}`;
  // WebCrypto ECDSA returns raw IEEE P1363 (r || s), matching JWS ES256.
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      textEncoder.encode(signingInput),
    ),
  );
  return `${signingInput}.${bytesToBase64Url(signature)}`;
}

interface JwkKey extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

export interface IdTokenClaims {
  iss?: string;
  aud?: string | string[];
  azp?: string;
  exp?: number;
  nbf?: number;
  iat?: number;
  sub?: string;
  nonce?: string;
  email?: string;
  email_verified?: boolean | string;
  tid?: string;
  xms_edov?: boolean | string;
  name?: string;
  preferred_username?: string;
  given_name?: string;
  family_name?: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  opts?: { fetchImpl?: FetchLike | undefined; timeoutMs?: number | undefined },
): Promise<Response> {
  const fetchFn: FetchLike = opts?.fetchImpl ?? ((u, i) => fetch(u, i));
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    opts?.timeoutMs ?? DEFAULT_OAUTH_FETCH_TIMEOUT_MS,
  );
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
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

export interface VerifyOidcIdTokenOptions {
  jwksUrl: string;
  issuer: string | ((iss: string, claims: IdTokenClaims) => boolean);
  audience: string;
  nonce?: string | undefined;
  now?: Date | undefined;
  clockSkewSeconds?: number | undefined;
  fetchImpl?: FetchLike | undefined;
  timeoutMs?: number | undefined;
}

/**
 * Verifies an OIDC ID token (`RS256` or `ES256` only) against remote JWKS.
 * Rejects `alg: "none"`, `HS256`, encryption-only keys, prototype-polluting
 * JSON keys, invalid issuer/audience/`azp`, expired/future tokens, and nonce
 * mismatches.
 */
export async function verifyOidcIdToken(
  idToken: string,
  opts: VerifyOidcIdTokenOptions,
): Promise<IdTokenClaims> {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("Malformed id_token");
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const headerBytes = base64UrlToBytes(headerB64);
  const payloadBytes = base64UrlToBytes(payloadB64);
  const sigBytes = base64UrlToBytes(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes) {
    throw new Error("Invalid id_token encoding");
  }

  const headerObj = parseJsonSafe(headerBytes);
  const claimsObj = parseJsonSafe(payloadBytes);
  if (
    headerObj === null ||
    typeof headerObj !== "object" ||
    Array.isArray(headerObj) ||
    claimsObj === null ||
    typeof claimsObj !== "object" ||
    Array.isArray(claimsObj)
  ) {
    throw new Error("Invalid id_token JSON");
  }
  const header = headerObj as { alg?: unknown; kid?: unknown };
  const claims = claimsObj as IdTokenClaims;

  if (header.alg !== "RS256" && header.alg !== "ES256") {
    throw new Error(`Unsupported id_token alg: ${String(header.alg)}`);
  }

  const jwksRes = await fetchWithTimeout(
    opts.jwksUrl,
    {
      headers: { Accept: "application/json", "User-Agent": OAUTH_USER_AGENT },
    },
    { fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs },
  );
  if (!jwksRes.ok) throw new Error(`JWKS fetch failed: ${jwksRes.status}`);
  const jwksBytes = await readResponseBytesCapped(jwksRes, MAX_JWKS_BYTES);
  if (!jwksBytes) throw new Error("JWKS response exceeds size limit");
  const jwksObj = parseJsonSafe(jwksBytes);
  if (jwksObj === null || typeof jwksObj !== "object" || Array.isArray(jwksObj)) {
    throw new Error("Invalid JWKS JSON");
  }
  const keys = Array.isArray((jwksObj as { keys?: unknown }).keys)
    ? ((jwksObj as { keys: JwkKey[] }).keys)
    : [];
  const headerKid = typeof header.kid === "string" ? header.kid : undefined;
  const expectedKty = header.alg === "RS256" ? "RSA" : "EC";
  const candidates = headerKid ? keys.filter((k) => k.kid === headerKid) : keys;
  const jwk = candidates.find(
    (k) =>
      k.kty === expectedKty &&
      (k.use === undefined || k.use === "sig") &&
      (k.alg === undefined || k.alg === header.alg),
  );
  if (!jwk) throw new Error("Matching JWKS key not found");

  const importAlg =
    header.alg === "RS256"
      ? ({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const)
      : ({ name: "ECDSA", namedCurve: "P-256" } as const);
  const verifyAlg =
    header.alg === "RS256"
      ? ({ name: "RSASSA-PKCS1-v1_5" } as const)
      : ({ name: "ECDSA", hash: "SHA-256" } as const);

  const cryptoKey = await crypto.subtle.importKey("jwk", jwk, importAlg, false, ["verify"]);
  const verified = await crypto.subtle.verify(
    verifyAlg,
    cryptoKey,
    sigBytes,
    textEncoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!verified) throw new Error("Invalid id_token signature");

  const nowSec = Math.floor((opts.now ?? new Date()).getTime() / 1000);
  const skew = opts.clockSkewSeconds ?? 60;

  const issuerOk =
    typeof opts.issuer === "function"
      ? typeof claims.iss === "string" && opts.issuer(claims.iss, claims)
      : claims.iss === opts.issuer;
  if (!issuerOk) throw new Error("Invalid id_token issuer");

  const audMatch = Array.isArray(claims.aud)
    ? claims.aud.includes(opts.audience)
    : claims.aud === opts.audience;
  if (!audMatch) throw new Error("Invalid id_token audience");

  if (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== undefined) {
    if (claims.azp !== opts.audience) throw new Error("Invalid id_token azp");
  }

  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp <= nowSec - skew) {
    throw new Error("Expired id_token");
  }
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf) || claims.nbf > nowSec + skew) {
      throw new Error("id_token not yet valid");
    }
  }
  if (opts.nonce !== undefined) {
    if (typeof claims.nonce !== "string") throw new Error("Missing id_token nonce");
    const ok = constantTimeEqual(
      textEncoder.encode(claims.nonce),
      textEncoder.encode(opts.nonce),
    );
    if (!ok) throw new Error("Invalid id_token nonce");
  }
  if (typeof claims.sub !== "string" || claims.sub.length === 0) {
    throw new Error("Missing id_token sub");
  }

  return claims;
}
