/**
 * Minimal OIDC federation provider primitives:
 * Discovery 1.0 document builder, RFC 8252 redirect URI matching,
 * `ML-DSA-65` and optional `ES256` ID token signing/verification, and
 * single-use atomic PKCE `S256` authorization code stores (D1 & in-memory).
 *
 * Strictly scoped to `federation_auth_codes`; never touches `founders_waitlist`.
 * Zero runtime dependencies and zero `node:*` imports.
 */

import { sha256Hex, type D1LikeDatabase } from "../cloudflare-d1/index.js";
import {
  DEFAULT_MAX_TOKEN_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqual,
} from "../core/index.js";
import type { Es256SigningKey, FederationCombinedKeyring } from "./jwks.js";

export const FEDERATION_D1_TABLES = ["federation_auth_codes"] as const;
export type FederationD1Table = (typeof FEDERATION_D1_TABLES)[number];

export const FEDERATION_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS federation_auth_codes (
    code_hash TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    scopes TEXT NOT NULL,
    nonce TEXT,
    auth_time INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_federation_auth_codes_expires_at ON federation_auth_codes(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_federation_auth_codes_member_id ON federation_auth_codes(member_id)`,
];

export const DEFAULT_FEDERATION_SCOPES = ["openid", "profile", "email"] as const;
export const DEFAULT_OIDC_AUTH_CODE_TTL_SECONDS = 300;
export const DEFAULT_OIDC_ID_TOKEN_TTL_SECONDS = 300;
export const DEFAULT_OIDC_CLOCK_SKEW_SECONDS = 30;
export const DEFAULT_OIDC_MAX_LIFETIME_SECONDS = 3_600;

export type FederationIdTokenAlg = "ML-DSA-65" | "ES256";

const ES256_SIGNATURE_BYTES = 64;
const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const BANNED_REDIRECT_SCHEMES = new Set([
  "javascript:",
  "data:",
  "file:",
  "vbscript:",
  "blob:",
  "about:",
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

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

function isLoopbackHost(hostname: string): boolean {
  return hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "localhost";
}

export interface OpenIdConfiguration {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  response_types_supported: ["code"];
  subject_types_supported: ["public"];
  id_token_signing_alg_values_supported: FederationIdTokenAlg[];
  scopes_supported: string[];
  token_endpoint_auth_methods_supported: ["none"];
  code_challenge_methods_supported: ["S256"];
  claims_supported: string[];
}

export function buildOpenIdConfiguration(opts: {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  userinfoEndpoint?: string | undefined;
  signingAlgs?: readonly FederationIdTokenAlg[] | undefined;
  scopesSupported?: readonly string[] | undefined;
  claimsSupported?: readonly string[] | undefined;
}): OpenIdConfiguration {
  const doc: OpenIdConfiguration = {
    issuer: opts.issuer,
    authorization_endpoint: opts.authorizationEndpoint,
    token_endpoint: opts.tokenEndpoint,
    jwks_uri: opts.jwksUri,
    response_types_supported: ["code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: opts.signingAlgs
      ? [...opts.signingAlgs]
      : ["ML-DSA-65"],
    scopes_supported: opts.scopesSupported
      ? [...opts.scopesSupported]
      : [...DEFAULT_FEDERATION_SCOPES],
    token_endpoint_auth_methods_supported: ["none"],
    code_challenge_methods_supported: ["S256"],
    claims_supported: opts.claimsSupported
      ? [...opts.claimsSupported]
      : ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name"],
  };
  if (opts.userinfoEndpoint) {
    doc.userinfo_endpoint = opts.userinfoEndpoint;
  }
  return doc;
}

/**
 * Validates an OIDC federation redirect URI: allows HTTPS URLs and RFC 8252
 * loopback (`http://127.0.0.1`, `http://[::1]`, `http://localhost`). Rejects
 * fragments, wildcards, credentials, control characters, whitespace, and
 * dangerous schemes.
 */
export function isValidFederationRedirectUri(raw: string): boolean {
  if (!raw || raw.length > 512) return false;
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) return false;
  if (raw.includes("#") || raw.includes("*")) return false;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.username !== "" || parsed.password !== "") return false;

  const scheme = parsed.protocol.toLowerCase();
  if (BANNED_REDIRECT_SCHEMES.has(scheme)) return false;
  if (scheme === "https:") return parsed.hostname.length > 0;
  if (scheme === "http:") return isLoopbackHost(parsed.hostname.toLowerCase());
  return false;
}

/**
 * Matches a candidate redirect URI against registered URIs either by exact
 * string equality or RFC 8252 section 7.3 ephemeral-port loopback matching
 * (`127.0.0.1` or `[::1]` with matching `pathname` and `search`).
 */
export function matchesFederationRedirectUri(
  candidate: string,
  registeredList: readonly string[],
): boolean {
  if (!isValidFederationRedirectUri(candidate)) return false;
  if (registeredList.includes(candidate)) return true;

  let candUrl: URL;
  try {
    candUrl = new URL(candidate);
  } catch {
    return false;
  }
  if (
    candUrl.protocol !== "http:" ||
    (candUrl.hostname !== "127.0.0.1" && candUrl.hostname !== "[::1]")
  ) {
    return false;
  }

  for (const reg of registeredList) {
    let regUrl: URL;
    try {
      regUrl = new URL(reg);
    } catch {
      continue;
    }
    if (
      regUrl.protocol === "http:" &&
      regUrl.hostname === candUrl.hostname &&
      regUrl.pathname === candUrl.pathname &&
      regUrl.search === candUrl.search
    ) {
      return true;
    }
  }
  return false;
}

export interface ParsedOidcAuthorizeParams {
  responseType: string | null;
  clientId: string | null;
  redirectUri: string | null;
  scope: string | null;
  state: string | null;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
}

/**
 * Parses incoming `GET /authorize` query parameters so host UIs can render
 * an explicit consent screen before submitting `POST /authorize`.
 */
export function parseOidcAuthorizeParams(request: Request): ParsedOidcAuthorizeParams {
  const params = new URL(request.url).searchParams;
  return {
    responseType: params.get("response_type"),
    clientId: params.get("client_id"),
    redirectUri: params.get("redirect_uri"),
    scope: params.get("scope"),
    state: params.get("state"),
    nonce: params.get("nonce"),
    codeChallenge: params.get("code_challenge"),
    codeChallengeMethod: params.get("code_challenge_method"),
  };
}

// ---------------------------------------------------------------------------
// Federation ID Token Sign & Verify (ML-DSA-65 + optional ES256)
// ---------------------------------------------------------------------------

export interface FederationIdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  iat: number;
  exp: number;
  auth_time?: number | undefined;
  nbf?: number | undefined;
  azp?: string | undefined;
  nonce?: string | undefined;
  email?: string | undefined;
  email_verified?: boolean | undefined;
  name?: string | undefined;
}

export type FederationIdTokenSigningKey =
  | { alg: "ML-DSA-65"; kid: string; privateKey: CryptoKey }
  | ({ alg: "ES256" } & Es256SigningKey);

export interface SignIdTokenOptions {
  nowSeconds?: number | undefined;
  ttlSeconds?: number | undefined;
  maxTokenBytes?: number | undefined;
}

export type IdTokenVerifyErrorCode =
  | "TOKEN_TOO_LARGE"
  | "MALFORMED_TOKEN"
  | "UNSUPPORTED_ALG"
  | "UNKNOWN_KID"
  | "INVALID_SIGNATURE"
  | "INVALID_PAYLOAD"
  | "MISSING_CLAIMS"
  | "TOKEN_EXPIRED"
  | "TOKEN_NOT_YET_VALID"
  | "LIFETIME_EXCEEDED"
  | "ISSUER_MISMATCH"
  | "AUDIENCE_MISMATCH"
  | "AZP_MISMATCH"
  | "NONCE_MISMATCH"
  | "EMAIL_NOT_VERIFIED";

export interface VerifyIdTokenOptions {
  expectedIss: string;
  expectedAud: string;
  expectedNonce?: string | undefined;
  allowedAlgs?: readonly FederationIdTokenAlg[] | undefined;
  requireEmailVerified?: boolean | undefined;
  nowSeconds?: number | undefined;
  clockSkewSeconds?: number | undefined;
  maxLifetimeSeconds?: number | undefined;
  maxTokenBytes?: number | undefined;
}

export type VerifyIdTokenResult =
  | {
      ok: true;
      alg: FederationIdTokenAlg;
      kid: string;
      claims: FederationIdTokenClaims;
    }
  | {
      ok: false;
      code: IdTokenVerifyErrorCode;
      message: string;
    };

export async function signFederationIdToken(
  claims: Omit<FederationIdTokenClaims, "iat" | "exp"> & { iat?: number | undefined; exp?: number | undefined },
  signingKey: FederationIdTokenSigningKey,
  options?: SignIdTokenOptions,
): Promise<string> {
  if (!KID_PATTERN.test(signingKey.kid)) {
    throw new Error("Invalid ID token key id");
  }
  if (hasDangerousKeys(claims)) {
    throw new Error("ID token claims contain disallowed object key");
  }
  if (typeof claims.sub !== "string" || claims.sub.length === 0) {
    throw new Error("ID token requires non-empty sub");
  }
  if (typeof claims.iss !== "string" || claims.iss.length === 0) {
    throw new Error("ID token requires non-empty iss");
  }
  const now = Math.floor(options?.nowSeconds ?? Date.now() / 1000);
  const ttl = options?.ttlSeconds ?? DEFAULT_OIDC_ID_TOKEN_TTL_SECONDS;
  if (!Number.isFinite(now) || !Number.isFinite(ttl) || ttl <= 0) {
    throw new Error("nowSeconds must be finite and ttlSeconds must be positive");
  }

  const iat = typeof claims.iat === "number" && Number.isFinite(claims.iat) ? claims.iat : now;
  const exp = typeof claims.exp === "number" && Number.isFinite(claims.exp) ? claims.exp : iat + ttl;
  if (exp < iat) {
    throw new Error("ID token exp must not precede iat");
  }

  const headerB64 = bytesToBase64Url(
    textEncoder.encode(JSON.stringify({ alg: signingKey.alg, typ: "JWT", kid: signingKey.kid })),
  );
  const payloadB64 = bytesToBase64Url(
    textEncoder.encode(JSON.stringify({ ...claims, iat, exp })),
  );
  const signingInput = `${headerB64}.${payloadB64}`;

  let sigBytes: Uint8Array;
  if (signingKey.alg === "ML-DSA-65") {
    sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        "ML-DSA-65" as AlgorithmIdentifier,
        signingKey.privateKey,
        textEncoder.encode(signingInput),
      ),
    );
  } else {
    sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey.privateKey,
        textEncoder.encode(signingInput),
      ),
    );
  }

  const token = `${signingInput}.${bytesToBase64Url(sigBytes)}`;
  const maxBytes = options?.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES;
  if (token.length > maxBytes) {
    throw new Error(`Signed ID token exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return token;
}

function failIdToken(code: IdTokenVerifyErrorCode, message: string): {
  ok: false;
  code: IdTokenVerifyErrorCode;
  message: string;
} {
  return { ok: false, code, message };
}

/**
 * Verifies an OIDC federation ID token (`ML-DSA-65` or `ES256` only).
 * Verifies the cryptographic signature BEFORE parsing payload JSON.
 */
export async function verifyFederationIdToken(
  idToken: string,
  keyring: FederationCombinedKeyring,
  options: VerifyIdTokenOptions,
): Promise<VerifyIdTokenResult> {
  const maxBytes = options.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES;
  if (typeof idToken !== "string" || idToken.length === 0) {
    return failIdToken("MALFORMED_TOKEN", "ID token must be a non-empty string");
  }
  if (idToken.length > maxBytes || textEncoder.encode(idToken).byteLength > maxBytes) {
    return failIdToken("TOKEN_TOO_LARGE", "ID token exceeds maximum allowed size");
  }

  const parts = idToken.split(".");
  if (parts.length !== 3) {
    return failIdToken("MALFORMED_TOKEN", "ID token must contain exactly 3 dot-separated segments");
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) {
    return failIdToken("MALFORMED_TOKEN", "ID token contains an empty segment");
  }

  const headerBytes = base64UrlToBytes(headerB64);
  const sigBytes = base64UrlToBytes(sigB64);
  if (!headerBytes || !sigBytes) {
    return failIdToken("MALFORMED_TOKEN", "ID token encoding is invalid");
  }

  let headerObj: unknown;
  try {
    headerObj = JSON.parse(textDecoder.decode(headerBytes));
  } catch {
    return failIdToken("MALFORMED_TOKEN", "ID token header is not valid UTF-8 JSON");
  }
  if (!isPlainObject(headerObj) || hasDangerousKeys(headerObj)) {
    return failIdToken("MALFORMED_TOKEN", "ID token header must be a safe JSON object");
  }

  const alg = headerObj["alg"];
  const kid = headerObj["kid"];
  const allowedAlgs = options.allowedAlgs ?? ["ML-DSA-65", "ES256"];
  if (alg !== "ML-DSA-65" && alg !== "ES256") {
    return failIdToken("UNSUPPORTED_ALG", "Unsupported ID token signing algorithm");
  }
  if (!allowedAlgs.includes(alg)) {
    return failIdToken("UNSUPPORTED_ALG", "ID token algorithm is not permitted by policy");
  }
  if (typeof kid !== "string" || !KID_PATTERN.test(kid)) {
    return failIdToken("MALFORMED_TOKEN", "ID token header is missing a valid kid");
  }

  const signingInput = textEncoder.encode(`${headerB64}.${payloadB64}`);
  if (alg === "ML-DSA-65") {
    const entry = keyring.mlDsa65Keys.find((k) => k.kid === kid);
    if (!entry) {
      return failIdToken("UNKNOWN_KID", "Unknown ML-DSA-65 signing key id");
    }
    if (sigBytes.byteLength !== ML_DSA_65_SIGNATURE_BYTES) {
      return failIdToken("INVALID_SIGNATURE", "Invalid ML-DSA-65 signature length");
    }
    const valid = await crypto.subtle.verify(
      "ML-DSA-65" as AlgorithmIdentifier,
      entry.publicKey,
      sigBytes,
      signingInput,
    );
    if (!valid) {
      return failIdToken("INVALID_SIGNATURE", "Invalid ML-DSA-65 signature");
    }
  } else {
    const entry = keyring.es256Keys.find((k) => k.kid === kid);
    if (!entry) {
      return failIdToken("UNKNOWN_KID", "Unknown ES256 signing key id");
    }
    if (sigBytes.byteLength !== ES256_SIGNATURE_BYTES) {
      return failIdToken("INVALID_SIGNATURE", "Invalid ES256 signature length");
    }
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      entry.publicKey,
      sigBytes,
      signingInput,
    );
    if (!valid) {
      return failIdToken("INVALID_SIGNATURE", "Invalid ES256 signature");
    }
  }

  // Only decode and parse payload JSON after cryptographic verification succeeds.
  const payloadBytes = base64UrlToBytes(payloadB64);
  if (!payloadBytes) {
    return failIdToken("INVALID_PAYLOAD", "ID token payload encoding is invalid");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(payloadBytes));
  } catch {
    return failIdToken("INVALID_PAYLOAD", "ID token payload is not valid UTF-8 JSON");
  }
  if (!isPlainObject(parsed) || hasDangerousKeys(parsed)) {
    return failIdToken("INVALID_PAYLOAD", "ID token payload must be a safe JSON object");
  }

  const iat = parsed["iat"];
  const exp = parsed["exp"];
  const sub = parsed["sub"];
  if (
    typeof iat !== "number" ||
    !Number.isFinite(iat) ||
    typeof exp !== "number" ||
    !Number.isFinite(exp) ||
    typeof sub !== "string" ||
    sub.length === 0
  ) {
    return failIdToken("MISSING_CLAIMS", "ID token must include sub, iat, and exp");
  }
  if (exp < iat) {
    return failIdToken("INVALID_PAYLOAD", "ID token exp must not precede iat");
  }

  const maxLifetime = options.maxLifetimeSeconds ?? DEFAULT_OIDC_MAX_LIFETIME_SECONDS;
  if (exp - iat > maxLifetime) {
    return failIdToken("LIFETIME_EXCEEDED", "ID token lifetime exceeds maximum allowed duration");
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSeconds ?? DEFAULT_OIDC_CLOCK_SKEW_SECONDS;
  if (exp <= now - skew) {
    return failIdToken("TOKEN_EXPIRED", "ID token has expired");
  }
  if (iat > now + skew) {
    return failIdToken("TOKEN_NOT_YET_VALID", "ID token iat is in the future");
  }
  if (parsed["nbf"] !== undefined) {
    const nbf = parsed["nbf"];
    if (typeof nbf !== "number" || !Number.isFinite(nbf) || nbf > now + skew) {
      return failIdToken("TOKEN_NOT_YET_VALID", "ID token nbf is in the future");
    }
  }

  if (parsed["iss"] !== options.expectedIss) {
    return failIdToken("ISSUER_MISMATCH", "ID token issuer does not match");
  }

  const aud = parsed["aud"];
  const audMatches = Array.isArray(aud)
    ? aud.every((v) => typeof v === "string" && v.length > 0) && aud.includes(options.expectedAud)
    : aud === options.expectedAud;
  if (!audMatches) {
    return failIdToken("AUDIENCE_MISMATCH", "ID token audience does not match");
  }

  if (Array.isArray(aud) && aud.length > 1 && parsed["azp"] !== undefined) {
    if (parsed["azp"] !== options.expectedAud) {
      return failIdToken("AZP_MISMATCH", "ID token azp does not match expected audience");
    }
  }

  if (options.expectedNonce !== undefined) {
    const nonce = parsed["nonce"];
    if (typeof nonce !== "string") {
      return failIdToken("NONCE_MISMATCH", "ID token is missing expected nonce");
    }
    if (!constantTimeEqual(textEncoder.encode(nonce), textEncoder.encode(options.expectedNonce))) {
      return failIdToken("NONCE_MISMATCH", "ID token nonce does not match");
    }
  }

  if (options.requireEmailVerified !== false && parsed["email_verified"] !== true) {
    return failIdToken("EMAIL_NOT_VERIFIED", "ID token email_verified must be true");
  }

  return {
    ok: true,
    alg,
    kid,
    claims: parsed as unknown as FederationIdTokenClaims,
  };
}

// ---------------------------------------------------------------------------
// Single-use Atomic OIDC Authorization Code Store (D1 & Memory)
// ---------------------------------------------------------------------------

export interface FederationAuthCodeRecord {
  codeHash: string;
  memberId: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  nonce: string | null;
  authTime: number;
  expiresAt: string;
  createdAt: string;
}

export interface FederationCodeStore {
  saveCode(record: FederationAuthCodeRecord): Promise<void>;
  consumeCode(rawCode: string, clientId: string, now: Date): Promise<FederationAuthCodeRecord | null>;
  purgeExpired(now: Date): Promise<number>;
}

interface AuthCodeRow {
  code_hash: string;
  member_id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  scopes: string;
  nonce: string | null;
  auth_time: number;
  expires_at: string;
  created_at: string;
}

/**
 * Creates a Cloudflare D1-backed single-use authorization code store operating
 * exclusively on `federation_auth_codes`.
 */
export function createD1FederationCodeStore(db: D1LikeDatabase): FederationCodeStore {
  return {
    async saveCode(record: FederationAuthCodeRecord): Promise<void> {
      await db
        .prepare(
          `INSERT INTO federation_auth_codes
           (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, nonce, auth_time, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?, ?)`,
        )
        .bind(
          record.codeHash,
          record.memberId,
          record.clientId,
          record.redirectUri,
          record.codeChallenge,
          record.scopes.join(" "),
          record.nonce,
          record.authTime,
          record.expiresAt,
          record.createdAt,
        )
        .run();
    },

    async consumeCode(
      rawCode: string,
      clientId: string,
      now: Date,
    ): Promise<FederationAuthCodeRecord | null> {
      if (!rawCode || !clientId) return null;
      const codeHash = await sha256Hex(rawCode);
      const nowIso = now.toISOString();
      const row = await db
        .prepare(
          `UPDATE federation_auth_codes
           SET consumed_at = ?
           WHERE code_hash = ?
             AND client_id = ?
             AND consumed_at IS NULL
             AND expires_at > ?
           RETURNING code_hash, member_id, client_id, redirect_uri, code_challenge, scopes, nonce, auth_time, expires_at, created_at`,
        )
        .bind(nowIso, codeHash, clientId, nowIso)
        .first<AuthCodeRow>();
      if (!row) return null;
      return {
        codeHash: row.code_hash,
        memberId: row.member_id,
        clientId: row.client_id,
        redirectUri: row.redirect_uri,
        codeChallenge: row.code_challenge,
        scopes: row.scopes.split(/\s+/).filter(Boolean),
        nonce: row.nonce,
        authTime: row.auth_time,
        expiresAt: row.expires_at,
        createdAt: row.created_at,
      };
    },

    async purgeExpired(now: Date): Promise<number> {
      const res = await db
        .prepare("DELETE FROM federation_auth_codes WHERE expires_at <= ?")
        .bind(now.toISOString())
        .run();
      return res.meta.changes ?? 0;
    },
  };
}

/**
 * Single-use atomic in-memory authorization code store for unit tests and
 * ephemeral dev harnesses.
 */
export function createMemoryFederationCodeStore(): FederationCodeStore {
  const records = new Map<string, FederationAuthCodeRecord & { consumedAt: string | null }>();

  return {
    async saveCode(record: FederationAuthCodeRecord): Promise<void> {
      records.set(record.codeHash, { ...record, scopes: [...record.scopes], consumedAt: null });
    },

    async consumeCode(
      rawCode: string,
      clientId: string,
      now: Date,
    ): Promise<FederationAuthCodeRecord | null> {
      if (!rawCode || !clientId) return null;
      const codeHash = await sha256Hex(rawCode);
      const entry = records.get(codeHash);
      if (!entry) return null;
      if (entry.clientId !== clientId || entry.consumedAt !== null) return null;
      const nowIso = now.toISOString();
      if (entry.expiresAt <= nowIso) return null;
      entry.consumedAt = nowIso;
      return {
        codeHash: entry.codeHash,
        memberId: entry.memberId,
        clientId: entry.clientId,
        redirectUri: entry.redirectUri,
        codeChallenge: entry.codeChallenge,
        scopes: [...entry.scopes],
        nonce: entry.nonce,
        authTime: entry.authTime,
        expiresAt: entry.expiresAt,
        createdAt: entry.createdAt,
      };
    },

    async purgeExpired(now: Date): Promise<number> {
      const nowIso = now.toISOString();
      let deleted = 0;
      for (const [key, entry] of records.entries()) {
        if (entry.expiresAt <= nowIso) {
          records.delete(key);
          deleted += 1;
        }
      }
      return deleted;
    },
  };
}
