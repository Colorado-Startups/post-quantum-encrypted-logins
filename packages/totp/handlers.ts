/**
 * Ready-to-mount Cloudflare Worker HTTP handlers for ML-KEM-768 encrypted
 * TOTP MFA enrollment, confirmation, verification, recovery-code rotation,
 * and lockout-safe disabling.
 *
 * Reuses `packages/cloudflare-d1/` same-origin CSRF, rate-limiting, capped
 * JSON parsing, `Cache-Control: no-store`, session lookup, and `requireStepUp`
 * primitives. Never returns `encrypted_secret` or logs secrets/codes.
 */

import {
  buildRateLimitKey,
  checkSameOriginCsrf,
  DEFAULT_STEP_UP_MAX_AGE_SECONDS,
  isRateLimited,
  issueStepUpToken,
  jsonResponse,
  MAX_AUTH_JSON_BYTES,
  readJsonBodyCapped,
  readSessionMember,
  requireStepUp,
  type D1AuthEnv,
} from "../cloudflare-d1/index.js";
import type {
  DualVerifyKeyring,
  MlDsa65SigningKey,
  MlKem768DecryptionKey,
  MlKem768Recipient,
} from "../core/pq-crypto.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import {
  confirmPendingMemberTotpWithRecoveryCodes,
  countRemainingRecoveryCodes,
  disableMemberTotp,
  disableMemberTotpWithLockoutGuard,
  enrollMemberTotp,
  redeemMemberRecoveryCode,
  replaceVerifiedMemberRecoveryCodes,
  verifyMemberTotp,
} from "./store.js";
import type { TotpAlgorithm } from "./totp.js";

export interface TotpHandlerOptions {
  /** Issuer label embedded in `otpauth://` URIs during enrollment. */
  issuer: string;
  /** Active ML-KEM-768 recipient public key used to encrypt new TOTP seeds. */
  recipient: MlKem768Recipient;
  /** ML-KEM-768 decryption keyring used to verify enrolled TOTP seeds. */
  keyring: readonly MlKem768DecryptionKey[];
  /** Base route path used for rate-limit keys. Defaults to `/api/auth/totp`. */
  routePrefix?: string | undefined;
  algorithm?: TotpAlgorithm | undefined;
  digits?: 6 | 8 | undefined;
  period?: number | undefined;
  window?: number | undefined;
  recoveryCodeCount?: number | undefined;
  maxJsonBytes?: number | undefined;
  rateLimitFailClosed?: boolean | undefined;
  sessionCookieName?: string | undefined;
  /** Optional ML-DSA-65 signing key to mint `step_up_token` on `POST /verify`. */
  stepUpSigningKey?: MlDsa65SigningKey | undefined;
  /** Optional verification keyring passed to `requireStepUp`. */
  stepUpVerifyKeyring?: DualVerifyKeyring | undefined;
  stepUpMaxAgeSeconds?: number | undefined;
  allowFreshSessionForStepUp?: boolean | undefined;
  /** Enforces atomic last-login-method guard on `DELETE /`. Defaults to true. */
  enforceLastFactorGuard?: boolean | undefined;
  allowEmailMagicLinkFallback?: boolean | undefined;
  allowPasskeyAsFallback?: boolean | undefined;
  allowOAuthAsFallback?: boolean | undefined;
  now?: (() => Date) | undefined;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function createTotpHandlers(options: TotpHandlerOptions) {
  const prefix = (options.routePrefix ?? "/api/auth/totp").replace(/\/+$/, "");
  const maxJsonBytes = options.maxJsonBytes ?? MAX_AUTH_JSON_BYTES;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const recoveryCodeCount = options.recoveryCodeCount ?? 10;
  const stepUpMaxAgeSeconds = options.stepUpMaxAgeSeconds ?? DEFAULT_STEP_UP_MAX_AGE_SECONDS;
  const algorithm = options.algorithm ?? "SHA-1";
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const getNow = options.now ?? (() => new Date());

  async function guardMutation(
    request: Request,
    env: D1AuthEnv,
    suffix: string,
  ): Promise<Response | null> {
    if (!checkSameOriginCsrf(request)) return jsonResponse({ error: "forbidden" }, 403);
    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, buildRateLimitKey(request, `${prefix}${suffix}`), {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return jsonResponse({ error: "rate-limit" }, 429, { "Retry-After": "60" });
    }
    return null;
  }

  async function maybeIssueStepUp(
    memberId: string,
    sessionTokenHash: string,
    method: "totp" | "recovery_code",
    now: Date,
  ): Promise<{ step_up_token: string; step_up_expires_at: string } | null> {
    if (!options.stepUpSigningKey) return null;
    const issued = await issueStepUpToken(
      { memberId, sessionTokenHash, method },
      options.stepUpSigningKey,
      { ttlSeconds: stepUpMaxAgeSeconds, now },
    );
    return { step_up_token: issued.token, step_up_expires_at: issued.expiresAt };
  }

  async function handleEnroll(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/enroll");
    if (blocked) return blocked;

    const now = getNow();
    const stepUp = await requireStepUp(request, env, {
      keyring: options.stepUpVerifyKeyring,
      maxAgeSeconds: stepUpMaxAgeSeconds,
      allowFreshSession: options.allowFreshSessionForStepUp ?? true,
      sessionCookieName,
      now,
    });
    if (!stepUp.ok) return stepUp.response;
    const member = stepUp.member;

    try {
      const enrolled = await enrollMemberTotp(env.DB, {
        memberId: member.id,
        accountName: member.email,
        issuer: options.issuer,
        recipient: options.recipient,
        algorithm,
        digits,
        period,
        now,
      });
      return jsonResponse(
        {
          ok: true,
          secret: enrolled.secretBase32,
          otpauth_uri: enrolled.otpauthUri,
          algorithm,
          digits,
          period,
        },
        201,
      );
    } catch (err) {
      if (err instanceof Error && /already exists/i.test(err.message)) {
        return jsonResponse({ error: "already_enrolled" }, 409);
      }
      throw err;
    }
  }

  async function handleConfirm(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/confirm");
    if (blocked) return blocked;

    const now = getNow();
    const member = await readSessionMember(env.DB, request, {
      now,
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);
    if (!env.PASSWORD_PEPPER) return jsonResponse({ error: "unavailable" }, 503);

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }
    const rawCode = body.data["code"];
    if (typeof rawCode !== "string") return jsonResponse({ error: "invalid" }, 400);
    const code = rawCode.trim();
    if (code.length === 0 || code.length > 32) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const result = await confirmPendingMemberTotpWithRecoveryCodes(env.DB, {
      memberId: member.id,
      code,
      pepper: env.PASSWORD_PEPPER,
      keyring: options.keyring,
      recoveryCodeCount,
      timestampSeconds: Math.floor(now.getTime() / 1000),
      window: options.window,
      now,
    });
    if (!result.confirmed) {
      const status =
        result.code === "not_enrolled" ? 404 : result.code === "already_verified" ? 409 : 400;
      return jsonResponse({ error: result.code }, status);
    }

    // Do NOT mint a step_up_token on enrollment confirmation: a hijacked stale
    // session must not bypass step-up by enrolling and confirming a new factor.
    return jsonResponse(
      {
        ok: true,
        verified: true,
        recovery_codes: result.recoveryCodes,
        remaining_recovery_codes: result.recoveryCodes.length,
      },
      200,
    );
  }

  async function handleVerify(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/verify");
    if (blocked) return blocked;

    const now = getNow();
    const member = await readSessionMember(env.DB, request, {
      now,
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, `member:${member.id}:${prefix}/verify`, {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return jsonResponse({ error: "rate-limit" }, 429, { "Retry-After": "60" });
    }

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const hasCode =
      Object.prototype.hasOwnProperty.call(body.data, "code") && body.data["code"] !== undefined;
    const hasRecovery =
      Object.prototype.hasOwnProperty.call(body.data, "recovery_code") &&
      body.data["recovery_code"] !== undefined;
    if (hasCode === hasRecovery) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    if (hasCode) {
      const rawCode = body.data["code"];
      if (typeof rawCode !== "string") return jsonResponse({ error: "invalid" }, 400);
      const code = rawCode.trim();
      if (code.length === 0 || code.length > 64) {
        return jsonResponse({ error: "invalid" }, 400);
      }

      const verified = await verifyMemberTotp(env.DB, {
        memberId: member.id,
        code,
        keyring: options.keyring,
        timestampSeconds: Math.floor(now.getTime() / 1000),
        window: options.window,
        now,
      });
      if (!verified.valid) {
        return jsonResponse({ error: "invalid_code" }, 401);
      }

      const stepUp = await maybeIssueStepUp(member.id, member.token_hash, "totp", now);
      return jsonResponse({ ok: true, method: "totp", ...(stepUp ?? {}) }, 200);
    }

    const rawRecovery = body.data["recovery_code"];
    if (typeof rawRecovery !== "string") return jsonResponse({ error: "invalid" }, 400);
    const recoveryCode = rawRecovery.trim();
    if (recoveryCode.length === 0 || recoveryCode.length > 64) {
      return jsonResponse({ error: "invalid" }, 400);
    }
    if (!env.PASSWORD_PEPPER) return jsonResponse({ error: "unavailable" }, 503);

    const redeemed = await redeemMemberRecoveryCode(
      env.DB,
      member.id,
      recoveryCode,
      env.PASSWORD_PEPPER,
      now,
    );
    if (!redeemed) {
      return jsonResponse({ error: "invalid_code" }, 401);
    }

    const remaining = await countRemainingRecoveryCodes(env.DB, member.id);
    const stepUp = await maybeIssueStepUp(member.id, member.token_hash, "recovery_code", now);
    return jsonResponse(
      {
        ok: true,
        method: "recovery_code",
        remaining_recovery_codes: remaining,
        ...(stepUp ?? {}),
      },
      200,
    );
  }

  async function handleRotateRecoveryCodes(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/recovery-codes/rotate");
    if (blocked) return blocked;

    const now = getNow();
    const stepUp = await requireStepUp(request, env, {
      keyring: options.stepUpVerifyKeyring,
      maxAgeSeconds: stepUpMaxAgeSeconds,
      allowFreshSession: options.allowFreshSessionForStepUp,
      sessionCookieName,
      now,
    });
    if (!stepUp.ok) return stepUp.response;
    if (!env.PASSWORD_PEPPER) return jsonResponse({ error: "unavailable" }, 503);

    const recoveryCodes = await replaceVerifiedMemberRecoveryCodes(
      env.DB,
      stepUp.member.id,
      env.PASSWORD_PEPPER,
      { count: recoveryCodeCount, now },
    );
    if (!recoveryCodes) {
      return jsonResponse({ error: "totp_not_enabled" }, 404);
    }
    return jsonResponse(
      {
        ok: true,
        recovery_codes: recoveryCodes,
        remaining_recovery_codes: recoveryCodes.length,
      },
      200,
    );
  }

  async function handleDisable(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/disable");
    if (blocked) return blocked;

    const stepUp = await requireStepUp(request, env, {
      keyring: options.stepUpVerifyKeyring,
      maxAgeSeconds: stepUpMaxAgeSeconds,
      allowFreshSession: options.allowFreshSessionForStepUp,
      sessionCookieName,
      now: getNow,
    });
    if (!stepUp.ok) return stepUp.response;

    if (options.enforceLastFactorGuard === false) {
      const disabled = await disableMemberTotp(env.DB, stepUp.member.id);
      if (!disabled) return jsonResponse({ error: "not_found" }, 404);
      return jsonResponse({ ok: true, disabled: true }, 200);
    }

    const disabled = await disableMemberTotpWithLockoutGuard(env.DB, stepUp.member.id, {
      allowEmailMagicLinkFallback: options.allowEmailMagicLinkFallback,
      allowPasskeyAsFallback: options.allowPasskeyAsFallback,
      allowOAuthAsFallback: options.allowOAuthAsFallback,
    });
    if (!disabled.ok) {
      return jsonResponse(
        { error: disabled.code },
        disabled.code === "not_found" ? 404 : 409,
      );
    }
    return jsonResponse({ ok: true, disabled: true }, 200);
  }

  return {
    handleEnroll,
    handleConfirm,
    handleVerify,
    handleRotateRecoveryCodes,
    handleDisable,
  };
}
