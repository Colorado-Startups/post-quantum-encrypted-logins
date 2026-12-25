/**
 * Cross-origin ML-DSA-65 v2 Verified-Member Token (`X-CS-Verified-Session`)
 * issuance, v1 HMAC-SHA256 dual-verify compatibility, key rotation helpers,
 * and request guard middleware.
 *
 * Companion services verify assertions using public keys (or dual-verify
 * keyrings during v1 -> v2 migration) without duplicating D1 auth tables,
 * passwords, passkeys, or TOTP secrets.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import {
  DEFAULT_MAX_TOKEN_BYTES,
  TOKEN_VERSION_V1,
  TOKEN_VERSION_V2,
  bytesToBase64Url,
  deriveMlDsa65PublicKey,
  importMlDsa65PrivateKey,
  signTokenV1Hmac,
  signTokenV2,
  verifyTokenDual,
  type DualVerifyKeyring,
  type HmacV1Key,
  type MlDsa65SigningKey,
  type MlDsa65VerifyKey,
  type TokenErrorCode,
} from "../core/index.js";

export const VERIFIED_SESSION_HEADER = "X-CS-Verified-Session" as const;
export const DEFAULT_ASSERTION_TTL_SECONDS = 300;
export const MIN_ASSERTION_TTL_SECONDS = 1;
export const MAX_ASSERTION_TTL_SECONDS = 3_600;
export const DEFAULT_FEDERATION_CLOCK_SKEW_SECONDS = 30;
export const DEFAULT_MAX_VERIFY_LIFETIME_SECONDS = 3_600;

const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_IDENTIFIER_LENGTH = 256;
const MAX_AUDIENCE_ITEMS = 16;
const MAX_SCOPES = 32;
const MAX_DISPLAY_NAME_LENGTH = 160;
const CONTROL_OR_WS_PATTERN = /[\s\u0000-\u001f\u007f]/;
const CONTROL_PATTERN = /[\u0000-\u001f\u007f]/;
const SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9:._-]{1,64}$/;

export interface FederationKeyEntry {
  kid: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface FederationSigningKeyring {
  active: FederationKeyEntry;
  verifyKeys: readonly MlDsa65VerifyKey[];
  hmacV1Keys?: readonly HmacV1Key[] | undefined;
}

export interface CreateFederationSigningKeyringInput {
  active: FederationKeyEntry;
  previousKeys?: readonly MlDsa65VerifyKey[] | undefined;
  hmacV1Keys?: readonly HmacV1Key[] | undefined;
}

export interface VerifiedMemberAssertionClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  emailVerified: boolean;
  iat: number;
  exp: number;
  jti?: string | undefined;
  email?: string | undefined;
  displayName?: string | undefined;
  scopes?: string[] | undefined;
}

export interface IssueVerifiedMemberAssertionInput {
  sub: string;
  iss: string;
  aud: string | readonly string[];
  emailVerified: boolean;
  jti?: string | undefined;
  email?: string | undefined;
  displayName?: string | undefined;
  scopes?: readonly string[] | undefined;
}

export interface IssueAssertionOptions {
  nowSeconds?: number | undefined;
  ttlSeconds?: number | undefined;
  maxTokenBytes?: number | undefined;
  requireEmailVerified?: boolean | undefined;
  generateJti?: boolean | undefined;
}

export type FederationVerifyErrorCode =
  | TokenErrorCode
  | "MISSING_HEADER"
  | "INVALID_CLAIMS"
  | "EMAIL_NOT_VERIFIED"
  | "SUBJECT_MISMATCH"
  | "LIFETIME_EXCEEDED"
  | "INSUFFICIENT_SCOPE";

export interface VerifyAssertionOptions {
  expectedIss: string;
  expectedAud: string | readonly string[];
  expectedSub?: string | undefined;
  expectedScopes?: readonly string[] | undefined;
  requireEmailVerified?: boolean | undefined;
  allowV1?: boolean | undefined;
  nowSeconds?: number | undefined;
  clockSkewSeconds?: number | undefined;
  maxTokenBytes?: number | undefined;
  maxLifetimeSeconds?: number | undefined;
}

export type VerifyAssertionResult =
  | {
      ok: true;
      version: typeof TOKEN_VERSION_V1 | typeof TOKEN_VERSION_V2;
      algorithm: "ML-DSA-65" | "HMAC-SHA256";
      kid: string;
      migratedFromV1: boolean;
      claims: VerifiedMemberAssertionClaims;
    }
  | {
      ok: false;
      code: FederationVerifyErrorCode;
      message: string;
    };

export interface ExtractTokenOptions {
  headerName?: string | undefined;
  acceptAuthorizationBearer?: boolean | undefined;
}

export type RequireVerifiedMemberResult =
  | {
      ok: true;
      version: typeof TOKEN_VERSION_V1 | typeof TOKEN_VERSION_V2;
      algorithm: "ML-DSA-65" | "HMAC-SHA256";
      kid: string;
      migratedFromV1: boolean;
      claims: VerifiedMemberAssertionClaims;
    }
  | {
      ok: false;
      code: FederationVerifyErrorCode;
      message: string;
      response: Response;
    };

function isValidIdentifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_IDENTIFIER_LENGTH &&
    value.trim() === value &&
    !CONTROL_OR_WS_PATTERN.test(value)
  );
}

function assertValidKid(kid: string): void {
  if (!KID_PATTERN.test(kid)) {
    throw new Error("Invalid key id: must match /^[A-Za-z0-9_-]{1,64}$/");
  }
}

function parseAudienceValue(value: unknown): string | string[] | null {
  if (isValidIdentifier(value)) return value;
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_AUDIENCE_ITEMS) {
    return null;
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (!isValidIdentifier(item)) return null;
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

function parseExpectedAudienceList(expected: string | readonly string[]): string[] | null {
  if (typeof expected === "string") {
    return isValidIdentifier(expected) ? [expected] : null;
  }
  if (!Array.isArray(expected) || expected.length === 0 || expected.length > MAX_AUDIENCE_ITEMS) {
    return null;
  }
  const out: string[] = [];
  for (const item of expected) {
    if (!isValidIdentifier(item)) return null;
    out.push(item);
  }
  return out;
}

function parseScopesArray(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length > MAX_SCOPES) return null;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || !SCOPE_TOKEN_PATTERN.test(item)) return null;
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

function generateJti(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

function buildAssertionPayload(
  input: IssueVerifiedMemberAssertionInput,
  options?: IssueAssertionOptions,
): { payload: Record<string, unknown>; ttlSeconds: number; nowSeconds: number; maxTokenBytes: number } {
  if (!isValidIdentifier(input.sub)) {
    throw new Error("Invalid assertion sub claim");
  }
  if (!isValidIdentifier(input.iss)) {
    throw new Error("Invalid assertion iss claim");
  }
  const aud = parseAudienceValue(input.aud);
  if (!aud) {
    throw new Error("Invalid assertion aud claim");
  }
  if (typeof input.emailVerified !== "boolean") {
    throw new Error("emailVerified must be a boolean");
  }
  const requireEmailVerified = options?.requireEmailVerified ?? true;
  if (requireEmailVerified && !input.emailVerified) {
    throw new Error("Cannot issue verified-member assertion for unverified email");
  }

  const ttlSeconds = options?.ttlSeconds ?? DEFAULT_ASSERTION_TTL_SECONDS;
  if (
    !Number.isInteger(ttlSeconds) ||
    ttlSeconds < MIN_ASSERTION_TTL_SECONDS ||
    ttlSeconds > MAX_ASSERTION_TTL_SECONDS
  ) {
    throw new Error(
      `ttlSeconds must be an integer between ${MIN_ASSERTION_TTL_SECONDS} and ${MAX_ASSERTION_TTL_SECONDS}`,
    );
  }

  const nowSeconds = Math.floor(options?.nowSeconds ?? Date.now() / 1000);
  if (!Number.isFinite(nowSeconds)) {
    throw new Error("nowSeconds must be finite");
  }

  const payload: Record<string, unknown> = {
    sub: input.sub,
    iss: input.iss,
    aud,
    emailVerified: input.emailVerified,
  };

  if (input.jti !== undefined) {
    if (!isValidIdentifier(input.jti)) {
      throw new Error("Invalid assertion jti claim");
    }
    payload["jti"] = input.jti;
  } else if (options?.generateJti !== false) {
    payload["jti"] = generateJti();
  }

  if (input.email !== undefined) {
    if (!isValidIdentifier(input.email)) {
      throw new Error("Invalid assertion email claim");
    }
    payload["email"] = input.email;
  }

  if (input.displayName !== undefined) {
    if (
      typeof input.displayName !== "string" ||
      input.displayName.length === 0 ||
      input.displayName.length > MAX_DISPLAY_NAME_LENGTH ||
      CONTROL_PATTERN.test(input.displayName)
    ) {
      throw new Error("Invalid assertion displayName claim");
    }
    payload["displayName"] = input.displayName;
  }

  if (input.scopes !== undefined) {
    const scopes = parseScopesArray(input.scopes);
    if (!scopes) {
      throw new Error("Invalid assertion scopes claim");
    }
    payload["scopes"] = scopes;
  }

  return {
    payload,
    ttlSeconds,
    nowSeconds,
    maxTokenBytes: options?.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES,
  };
}

/**
 * Imports an ML-DSA-65 private seed with `extractable: false` and derives its
 * matching public verification key for federation signing and JWKS publishing.
 */
export async function createMlDsa65KeyEntryFromSeed(
  kid: string,
  seed: string | Uint8Array,
): Promise<FederationKeyEntry> {
  assertValidKid(kid);
  const privateKey = await importMlDsa65PrivateKey(seed, {
    format: "raw-seed",
    extractable: false,
  });
  const publicKey = await deriveMlDsa65PublicKey(privateKey);
  return { kid, privateKey, publicKey };
}

/**
 * Builds a validated signing/verification keyring supporting zero-downtime
 * `kid` rotation and optional legacy `v1` HMAC-SHA256 dual-verification.
 */
export function createFederationSigningKeyring(
  input: CreateFederationSigningKeyringInput,
): FederationSigningKeyring {
  assertValidKid(input.active.kid);
  const byKid = new Map<string, CryptoKey>();
  const verifyKeys: MlDsa65VerifyKey[] = [];

  byKid.set(input.active.kid, input.active.publicKey);
  verifyKeys.push({ kid: input.active.kid, publicKey: input.active.publicKey });

  if (input.previousKeys) {
    for (const entry of input.previousKeys) {
      assertValidKid(entry.kid);
      const existing = byKid.get(entry.kid);
      if (existing) {
        if (existing !== entry.publicKey) {
          throw new Error(`Duplicate ML-DSA-65 key id "${entry.kid}" maps to a different key`);
        }
        continue;
      }
      byKid.set(entry.kid, entry.publicKey);
      verifyKeys.push({ kid: entry.kid, publicKey: entry.publicKey });
    }
  }

  let hmacV1Keys: HmacV1Key[] | undefined;
  if (input.hmacV1Keys) {
    const seenHmac = new Set<string>();
    hmacV1Keys = [];
    for (const entry of input.hmacV1Keys) {
      assertValidKid(entry.kid);
      if (seenHmac.has(entry.kid)) {
        throw new Error(`Duplicate HMAC v1 key id "${entry.kid}"`);
      }
      seenHmac.add(entry.kid);
      hmacV1Keys.push(entry);
    }
  }

  return {
    active: input.active,
    verifyKeys,
    ...(hmacV1Keys ? { hmacV1Keys } : {}),
  };
}

export function toDualVerifyKeyring(keyring: FederationSigningKeyring): DualVerifyKeyring {
  return {
    mlDsa65Keys: keyring.verifyKeys,
    ...(keyring.hmacV1Keys ? { hmacV1Keys: keyring.hmacV1Keys } : {}),
  };
}

/**
 * Issues a short-lived, audience-scoped `ML-DSA-65` (`v2`) verified-member assertion.
 */
export async function issueVerifiedMemberAssertionV2(
  input: IssueVerifiedMemberAssertionInput,
  signingKey: MlDsa65SigningKey,
  options?: IssueAssertionOptions,
): Promise<string> {
  const built = buildAssertionPayload(input, options);
  return await signTokenV2(built.payload, signingKey, {
    nowSeconds: built.nowSeconds,
    ttlSeconds: built.ttlSeconds,
    maxTokenBytes: built.maxTokenBytes,
  });
}

/**
 * Issues a legacy `v1` HMAC-SHA256 verified-member assertion (for migration
 * tests and dual-verify interoperability only; prefer `issueVerifiedMemberAssertionV2`).
 */
export async function issueVerifiedMemberAssertionV1Legacy(
  input: IssueVerifiedMemberAssertionInput,
  hmacKey: HmacV1Key,
  options?: IssueAssertionOptions,
): Promise<string> {
  const built = buildAssertionPayload(input, options);
  return await signTokenV1Hmac(built.payload, hmacKey, {
    nowSeconds: built.nowSeconds,
    ttlSeconds: built.ttlSeconds,
    maxTokenBytes: built.maxTokenBytes,
  });
}

function failAssertion(code: FederationVerifyErrorCode, message: string): {
  ok: false;
  code: FederationVerifyErrorCode;
  message: string;
} {
  return { ok: false, code, message };
}

/**
 * Verifies a `v2` (`ML-DSA-65`) or optionally `v1` (`HMAC-SHA256`) verified-member
 * assertion with strict `iss`, `aud`, `exp`, `iat`, `sub`, `emailVerified`,
 * lifetime cap, and optional scope checks.
 */
export async function verifyVerifiedMemberAssertion(
  token: string,
  keyring: DualVerifyKeyring,
  options: VerifyAssertionOptions,
): Promise<VerifyAssertionResult> {
  if (!isValidIdentifier(options.expectedIss)) {
    return failAssertion("ISSUER_MISMATCH", "Expected issuer configuration is invalid");
  }
  const expectedAudList = parseExpectedAudienceList(options.expectedAud);
  if (!expectedAudList) {
    return failAssertion("AUDIENCE_MISMATCH", "Expected audience configuration is invalid");
  }

  const verified = await verifyTokenDual<Record<string, unknown>>(token, keyring, {
    expectedIss: options.expectedIss,
    expectedAud: expectedAudList,
    ...(options.allowV1 !== undefined ? { allowV1: options.allowV1 } : {}),
    ...(options.nowSeconds !== undefined ? { nowSeconds: options.nowSeconds } : {}),
    clockSkewSeconds: options.clockSkewSeconds ?? DEFAULT_FEDERATION_CLOCK_SKEW_SECONDS,
    ...(options.maxTokenBytes !== undefined ? { maxTokenBytes: options.maxTokenBytes } : {}),
  });
  if (!verified.ok) {
    return failAssertion(verified.code, verified.message);
  }

  const payload = verified.payload;
  const sub = payload["sub"];
  if (!isValidIdentifier(sub)) {
    return failAssertion("INVALID_CLAIMS", "Assertion sub claim is missing or invalid");
  }
  if (options.expectedSub !== undefined && sub !== options.expectedSub) {
    return failAssertion("SUBJECT_MISMATCH", "Assertion subject does not match expected sub");
  }

  const aud = parseAudienceValue(payload["aud"]);
  if (!aud) {
    return failAssertion("INVALID_CLAIMS", "Assertion aud claim is invalid");
  }

  const maxLifetime = options.maxLifetimeSeconds ?? DEFAULT_MAX_VERIFY_LIFETIME_SECONDS;
  if (payload.exp - payload.iat > maxLifetime) {
    return failAssertion("LIFETIME_EXCEEDED", "Assertion lifetime exceeds maximum allowed duration");
  }

  let emailVerified: boolean;
  if (verified.version === TOKEN_VERSION_V2) {
    if (typeof payload["emailVerified"] !== "boolean") {
      return failAssertion("INVALID_CLAIMS", "v2 assertion must include boolean emailVerified");
    }
    emailVerified = payload["emailVerified"];
  } else {
    const camel = payload["emailVerified"];
    const snake = payload["email_verified"];
    if (camel !== undefined && snake !== undefined) {
      if (typeof camel !== "boolean" || typeof snake !== "boolean" || camel !== snake) {
        return failAssertion(
          "INVALID_CLAIMS",
          "v1 assertion emailVerified and email_verified claims conflict",
        );
      }
      emailVerified = camel;
    } else if (typeof camel === "boolean") {
      emailVerified = camel;
    } else if (camel === undefined && typeof snake === "boolean") {
      emailVerified = snake;
    } else {
      return failAssertion(
        "INVALID_CLAIMS",
        "v1 assertion must include boolean emailVerified or email_verified",
      );
    }
  }

  const requireEmailVerified = options.requireEmailVerified ?? true;
  if (requireEmailVerified && !emailVerified) {
    return failAssertion("EMAIL_NOT_VERIFIED", "Assertion email is not verified");
  }

  const claims: VerifiedMemberAssertionClaims = {
    sub,
    iss: options.expectedIss,
    aud,
    emailVerified,
    iat: payload.iat,
    exp: payload.exp,
  };

  if (payload["jti"] !== undefined) {
    if (!isValidIdentifier(payload["jti"])) {
      return failAssertion("INVALID_CLAIMS", "Assertion jti claim is invalid");
    }
    claims.jti = payload["jti"];
  }

  if (payload["email"] !== undefined) {
    if (!isValidIdentifier(payload["email"])) {
      return failAssertion("INVALID_CLAIMS", "Assertion email claim is invalid");
    }
    claims.email = payload["email"];
  }

  if (payload["displayName"] !== undefined) {
    const name = payload["displayName"];
    if (
      typeof name !== "string" ||
      name.length === 0 ||
      name.length > MAX_DISPLAY_NAME_LENGTH ||
      CONTROL_PATTERN.test(name)
    ) {
      return failAssertion("INVALID_CLAIMS", "Assertion displayName claim is invalid");
    }
    claims.displayName = name;
  }

  if (payload["scopes"] !== undefined) {
    const scopes = parseScopesArray(payload["scopes"]);
    if (!scopes) {
      return failAssertion("INVALID_CLAIMS", "Assertion scopes claim is invalid");
    }
    claims.scopes = scopes;
  }

  if (options.expectedScopes && options.expectedScopes.length > 0) {
    const granted = new Set(claims.scopes ?? []);
    if (!options.expectedScopes.every((scope) => granted.has(scope))) {
      return failAssertion("INSUFFICIENT_SCOPE", "Assertion lacks required scope");
    }
  }

  return {
    ok: true,
    version: verified.version,
    algorithm: verified.algorithm,
    kid: verified.kid,
    migratedFromV1: verified.version === TOKEN_VERSION_V1,
    claims,
  };
}

export function attachVerifiedSessionHeader(
  headers: Headers,
  token: string,
  headerName: string = VERIFIED_SESSION_HEADER,
): Headers {
  if (!token || CONTROL_OR_WS_PATTERN.test(token)) {
    throw new Error("Invalid verified session header token");
  }
  headers.set(headerName, token);
  return headers;
}

export function extractVerifiedSessionToken(
  request: Request,
  options?: ExtractTokenOptions,
): string | null {
  const headerName = options?.headerName ?? VERIFIED_SESSION_HEADER;
  const direct = request.headers.get(headerName)?.trim();
  if (direct && direct.length > 0) return direct;

  if (options?.acceptAuthorizationBearer) {
    const authHeader = request.headers.get("Authorization")?.trim();
    if (authHeader && /^Bearer\s+/i.test(authHeader)) {
      const token = authHeader.replace(/^Bearer\s+/i, "").trim();
      return token.length > 0 ? token : null;
    }
  }
  return null;
}

export async function verifyVerifiedSessionRequest(
  request: Request,
  keyring: DualVerifyKeyring,
  options: VerifyAssertionOptions & ExtractTokenOptions,
): Promise<VerifyAssertionResult> {
  const token = extractVerifiedSessionToken(request, options);
  if (!token) {
    return failAssertion("MISSING_HEADER", "Verified session assertion header is missing");
  }
  return await verifyVerifiedMemberAssertion(token, keyring, options);
}

function errorStatusForCode(code: FederationVerifyErrorCode): 401 | 403 {
  if (
    code === "EMAIL_NOT_VERIFIED" ||
    code === "AUDIENCE_MISMATCH" ||
    code === "INSUFFICIENT_SCOPE" ||
    code === "SUBJECT_MISMATCH"
  ) {
    return 403;
  }
  return 401;
}

/**
 * Middleware helper for companion services verifying `X-CS-Verified-Session`
 * without holding session tables or credentials.
 */
export async function requireVerifiedMember(
  request: Request,
  keyring: DualVerifyKeyring,
  options: VerifyAssertionOptions & ExtractTokenOptions,
): Promise<RequireVerifiedMemberResult> {
  const result = await verifyVerifiedSessionRequest(request, keyring, options);
  if (result.ok) return result;

  const status = errorStatusForCode(result.code);
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  if (status === 401) {
    headers.set("WWW-Authenticate", 'Bearer error="invalid_token"');
  }
  return {
    ok: false,
    code: result.code,
    message: result.message,
    response: new Response(JSON.stringify({ error: result.code.toLowerCase() }), {
      status,
      headers,
    }),
  };
}
