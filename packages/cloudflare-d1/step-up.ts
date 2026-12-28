/**
 * Short-lived, session-bound ML-DSA-65 (`v2`) step-up authentication proofs
 * and reusable `requireStepUp` middleware for sensitive account mutations
 * (factor deletion, recovery-code rotation, key rotation, account deletion).
 *
 * Step-up tokens are transmitted via header (`X-CS-Step-Up`), never cookies,
 * because ML-DSA-65 `v2` tokens (~4.6 KB) exceed the 4,096-byte cookie limit.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import {
  bytesToBase64Url,
  constantTimeEqual,
  signTokenV2,
  verifyTokenDual,
  type DualVerifyKeyring,
  type MlDsa65SigningKey,
} from "../core/pq-crypto.js";
import { jsonResponse } from "./security.js";
import { readSessionMember } from "./store.js";
import type { D1AuthEnv, SessionMember } from "./types.js";

export const STEP_UP_HEADER = "X-CS-Step-Up" as const;
export const STEP_UP_TOKEN_PURPOSE = "step_up" as const;
export const STEP_UP_METHODS = ["totp", "recovery_code", "passkey", "password"] as const;
export const DEFAULT_STEP_UP_MAX_AGE_SECONDS = 300;
export const MIN_STEP_UP_MAX_AGE_SECONDS = 1;
export const MAX_STEP_UP_MAX_AGE_SECONDS = 900;
export const DEFAULT_STEP_UP_CLOCK_SKEW_SECONDS = 30;

export type StepUpMethod = (typeof STEP_UP_METHODS)[number];

export interface StepUpTokenClaims {
  purpose: typeof STEP_UP_TOKEN_PURPOSE;
  sub: string;
  sid: string;
  method: StepUpMethod;
  jti: string;
  iat: number;
  exp: number;
}

export interface IssueStepUpTokenInput {
  memberId: string;
  sessionTokenHash: string;
  method: StepUpMethod;
}

export interface IssueStepUpTokenOptions {
  ttlSeconds?: number | undefined;
  now?: Date | undefined;
  nowSeconds?: number | undefined;
  maxTokenBytes?: number | undefined;
}

export type StepUpErrorCode =
  | "UNAUTHORIZED"
  | "STEP_UP_REQUIRED"
  | "STEP_UP_INVALID"
  | "STEP_UP_EXPIRED"
  | "STEP_UP_METHOD_NOT_ALLOWED";

export interface VerifyStepUpTokenOptions {
  expectedMemberId: string;
  expectedSessionTokenHash: string;
  maxAgeSeconds?: number | undefined;
  allowedMethods?: readonly StepUpMethod[] | undefined;
  allowV1?: boolean | undefined;
  clockSkewSeconds?: number | undefined;
  nowSeconds?: number | undefined;
  maxTokenBytes?: number | undefined;
}

export type VerifyStepUpTokenResult =
  | {
      ok: true;
      claims: StepUpTokenClaims;
    }
  | {
      ok: false;
      code: Exclude<StepUpErrorCode, "UNAUTHORIZED" | "STEP_UP_REQUIRED">;
      message: string;
    };

export interface RequireStepUpOptions {
  keyring?: DualVerifyKeyring | undefined;
  headerName?: string | undefined;
  maxAgeSeconds?: number | undefined;
  allowedMethods?: readonly StepUpMethod[] | undefined;
  allowFreshSession?: boolean | undefined;
  allowV1?: boolean | undefined;
  clockSkewSeconds?: number | undefined;
  sessionCookieName?: string | undefined;
  sessionMember?: SessionMember | null | undefined;
  now?: (() => Date) | Date | undefined;
  maxTokenBytes?: number | undefined;
}

export type RequireStepUpResult =
  | {
      ok: true;
      member: SessionMember;
      via: "token" | "fresh_session";
      method: StepUpMethod | "session";
      verifiedAt: string;
    }
  | {
      ok: false;
      code: StepUpErrorCode;
      response: Response;
    };

const CONTROL_OR_WS_PATTERN = /[\s\u0000-\u001f\u007f]/;
const STEP_UP_METHOD_SET: ReadonlySet<string> = new Set(STEP_UP_METHODS);
const textEncoder = new TextEncoder();

function isValidStepUpIdentifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 128 &&
    !CONTROL_OR_WS_PATTERN.test(value)
  );
}

function isStepUpMethod(value: unknown): value is StepUpMethod {
  return typeof value === "string" && STEP_UP_METHOD_SET.has(value);
}

function assertValidMaxAge(seconds: number): number {
  if (
    !Number.isInteger(seconds) ||
    seconds < MIN_STEP_UP_MAX_AGE_SECONDS ||
    seconds > MAX_STEP_UP_MAX_AGE_SECONDS
  ) {
    throw new Error(
      `Step-up max age must be an integer between ${MIN_STEP_UP_MAX_AGE_SECONDS} and ${MAX_STEP_UP_MAX_AGE_SECONDS} seconds`,
    );
  }
  return seconds;
}

function resolveNowDate(now: (() => Date) | Date | undefined): Date {
  if (!now) return new Date();
  return typeof now === "function" ? now() : now;
}

/**
 * Issues a short-lived, session-bound `ML-DSA-65` (`v2`) step-up proof token.
 */
export async function issueStepUpToken(
  input: IssueStepUpTokenInput,
  signingKey: MlDsa65SigningKey,
  options?: IssueStepUpTokenOptions,
): Promise<{ token: string; expiresAt: string; method: StepUpMethod }> {
  if (!isValidStepUpIdentifier(input.memberId)) {
    throw new Error("Invalid memberId for step-up token");
  }
  if (!isValidStepUpIdentifier(input.sessionTokenHash)) {
    throw new Error("Invalid sessionTokenHash for step-up token");
  }
  if (!isStepUpMethod(input.method)) {
    throw new Error("Invalid step-up method");
  }

  const ttlSeconds = assertValidMaxAge(options?.ttlSeconds ?? DEFAULT_STEP_UP_MAX_AGE_SECONDS);
  const nowSeconds =
    options?.nowSeconds !== undefined
      ? Math.floor(options.nowSeconds)
      : Math.floor((options?.now ?? new Date()).getTime() / 1000);
  if (!Number.isFinite(nowSeconds)) {
    throw new Error("nowSeconds must be finite");
  }

  const jtiBytes = new Uint8Array(16);
  crypto.getRandomValues(jtiBytes);
  const jti = bytesToBase64Url(jtiBytes);

  const token = await signTokenV2(
    {
      purpose: STEP_UP_TOKEN_PURPOSE,
      sub: input.memberId,
      sid: input.sessionTokenHash,
      method: input.method,
      jti,
    },
    signingKey,
    {
      nowSeconds,
      ttlSeconds,
      ...(options?.maxTokenBytes !== undefined ? { maxTokenBytes: options.maxTokenBytes } : {}),
    },
  );

  return {
    token,
    expiresAt: new Date((nowSeconds + ttlSeconds) * 1000).toISOString(),
    method: input.method,
  };
}

/**
 * Verifies a session-bound step-up proof token, rejecting cross-protocol `v2`
 * tokens (wrong `purpose`), mismatched member/session bindings, `v1` tokens by
 * default, expired or over-lived proofs, and disallowed methods.
 */
export async function verifyStepUpToken(
  token: string,
  keyring: DualVerifyKeyring,
  options: VerifyStepUpTokenOptions,
): Promise<VerifyStepUpTokenResult> {
  if (
    !isValidStepUpIdentifier(options.expectedMemberId) ||
    !isValidStepUpIdentifier(options.expectedSessionTokenHash)
  ) {
    return {
      ok: false,
      code: "STEP_UP_INVALID",
      message: "Expected member or session binding is invalid",
    };
  }

  let maxAgeSeconds: number;
  try {
    maxAgeSeconds = assertValidMaxAge(options.maxAgeSeconds ?? DEFAULT_STEP_UP_MAX_AGE_SECONDS);
  } catch {
    return {
      ok: false,
      code: "STEP_UP_INVALID",
      message: "Configured step-up max age is invalid",
    };
  }

  const clockSkewSeconds = options.clockSkewSeconds ?? DEFAULT_STEP_UP_CLOCK_SKEW_SECONDS;
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  const verified = await verifyTokenDual<Record<string, unknown>>(token, keyring, {
    allowV1: options.allowV1 ?? false,
    nowSeconds,
    clockSkewSeconds,
    ...(options.maxTokenBytes !== undefined ? { maxTokenBytes: options.maxTokenBytes } : {}),
  });

  if (!verified.ok) {
    if (verified.code === "TOKEN_EXPIRED") {
      return { ok: false, code: "STEP_UP_EXPIRED", message: "Step-up proof has expired" };
    }
    return { ok: false, code: "STEP_UP_INVALID", message: verified.message };
  }

  const payload = verified.payload;
  if (payload["purpose"] !== STEP_UP_TOKEN_PURPOSE) {
    return { ok: false, code: "STEP_UP_INVALID", message: "Invalid step-up token purpose" };
  }

  const sub = payload["sub"];
  const sid = payload["sid"];
  const method = payload["method"];
  const jti = payload["jti"];

  if (
    !isValidStepUpIdentifier(sub) ||
    sub !== options.expectedMemberId ||
    !isValidStepUpIdentifier(sid) ||
    !constantTimeEqual(
      textEncoder.encode(sid),
      textEncoder.encode(options.expectedSessionTokenHash),
    ) ||
    !isStepUpMethod(method) ||
    typeof jti !== "string" ||
    jti.length === 0 ||
    CONTROL_OR_WS_PATTERN.test(jti)
  ) {
    return { ok: false, code: "STEP_UP_INVALID", message: "Step-up token binding mismatch" };
  }

  if (payload.exp - payload.iat > maxAgeSeconds) {
    return {
      ok: false,
      code: "STEP_UP_INVALID",
      message: "Step-up token lifetime exceeds maximum allowed age",
    };
  }

  if (nowSeconds - payload.iat > maxAgeSeconds + clockSkewSeconds) {
    return {
      ok: false,
      code: "STEP_UP_EXPIRED",
      message: "Step-up token has exceeded maximum allowed age",
    };
  }

  if (
    options.allowedMethods &&
    options.allowedMethods.length > 0 &&
    !options.allowedMethods.includes(method)
  ) {
    return {
      ok: false,
      code: "STEP_UP_METHOD_NOT_ALLOWED",
      message: "Step-up method is not permitted for this action",
    };
  }

  return {
    ok: true,
    claims: {
      purpose: STEP_UP_TOKEN_PURPOSE,
      sub,
      sid,
      method,
      jti,
      iat: payload.iat,
      exp: payload.exp,
    },
  };
}

/**
 * Middleware helper enforcing recent step-up authentication via either a
 * signed `X-CS-Step-Up` `ML-DSA-65` proof bound to the active session or (when
 * allowed) a recently created session within `maxAgeSeconds`.
 */
export async function requireStepUp(
  request: Request,
  env: D1AuthEnv,
  options: RequireStepUpOptions = {},
): Promise<RequireStepUpResult> {
  const maxAgeSeconds = assertValidMaxAge(options.maxAgeSeconds ?? DEFAULT_STEP_UP_MAX_AGE_SECONDS);
  const now = resolveNowDate(options.now);
  const nowMs = now.getTime();
  const nowSeconds = Math.floor(nowMs / 1000);
  const clockSkewSeconds = options.clockSkewSeconds ?? DEFAULT_STEP_UP_CLOCK_SKEW_SECONDS;

  const member =
    options.sessionMember !== undefined
      ? options.sessionMember
      : await readSessionMember(env.DB, request, {
          now,
          cookieName: options.sessionCookieName,
        });
  if (!member) {
    return {
      ok: false,
      code: "UNAUTHORIZED",
      response: jsonResponse({ error: "unauthorized" }, 401),
    };
  }

  const headerName = options.headerName ?? STEP_UP_HEADER;
  const headerToken = request.headers.get(headerName)?.trim();
  if (headerToken && headerToken.length > 0) {
    if (!options.keyring) {
      return {
        ok: false,
        code: "STEP_UP_INVALID",
        response: jsonResponse({ error: "step_up_required", reason: "step_up_invalid" }, 403),
      };
    }

    const verified = await verifyStepUpToken(headerToken, options.keyring, {
      expectedMemberId: member.id,
      expectedSessionTokenHash: member.token_hash,
      maxAgeSeconds,
      allowedMethods: options.allowedMethods,
      allowV1: options.allowV1,
      clockSkewSeconds,
      nowSeconds,
      maxTokenBytes: options.maxTokenBytes,
    });
    if (!verified.ok) {
      return {
        ok: false,
        code: verified.code,
        response: jsonResponse(
          { error: "step_up_required", reason: verified.code.toLowerCase() },
          403,
        ),
      };
    }

    return {
      ok: true,
      member,
      via: "token",
      method: verified.claims.method,
      verifiedAt: new Date(verified.claims.iat * 1000).toISOString(),
    };
  }

  const allowFreshSession = options.allowFreshSession ?? options.keyring === undefined;
  if (allowFreshSession) {
    const createdMs = Date.parse(member.session_created_at);
    if (
      Number.isFinite(createdMs) &&
      createdMs <= nowMs + clockSkewSeconds * 1000 &&
      nowMs - createdMs <= maxAgeSeconds * 1000
    ) {
      return {
        ok: true,
        member,
        via: "fresh_session",
        method: "session",
        verifiedAt: member.session_created_at,
      };
    }
  }

  return {
    ok: false,
    code: "STEP_UP_REQUIRED",
    response: jsonResponse({ error: "step_up_required", max_age_seconds: maxAgeSeconds }, 403),
  };
}
