/**
 * Ready-to-mount Cloudflare Worker HTTP handlers for D1 authentication.
 *
 * Enforces same-origin CSRF on every mutating route, per-IP/per-route rate
 * limiting, capped JSON parsing, honeypot absorption, neutral anti-enumeration
 * responses, host-only cookies, and `Cache-Control: no-store`.
 * Raw verification, magic-link, and reset tokens are NEVER returned in HTTP
 * responses; deliver them via `onSendAuthEmail`.
 */

import { HOST_ONLY_COOKIES } from "../core/types.js";
import { isValidPassword, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from "./password.js";
import {
  AUTH_TOKEN_TTL_SECONDS,
  buildClearSessionCookieHeaders,
  buildRateLimitKey,
  buildSessionCookieHeaders,
  checkSameOriginCsrf,
  DEFAULT_CONSENT_VERSION,
  isRateLimited,
  isValidEmail,
  jsonResponse,
  jsonWithCookies,
  MAX_AUTH_JSON_BYTES,
  normalizeEmail,
  readCookie,
  readJsonBodyCapped,
  SESSION_TTL_SECONDS,
  sha256Hex,
} from "./security.js";
import {
  MAX_JOIN_QUESTS,
  authenticateWithPassword,
  confirmPasswordReset,
  joinMember,
  readSessionMember,
  requestMagicLink,
  requestPasswordReset,
  revokeMemberSession,
  toSafeMember,
  verifyAuthTokenAndCreateSession,
} from "./store.js";
import type {
  AuthEmailDispatch,
  D1AuthEnv,
  D1AuthHandlerOptions,
  ExecutionContextLike,
} from "./types.js";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function optionalString(obj: Record<string, unknown>, key: string, maxLen: number): string | undefined {
  const val = obj[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== "string" || val.length > maxLen) return undefined;
  return val;
}

async function dispatchEmail(
  onSend: D1AuthHandlerOptions["onSendAuthEmail"],
  dispatch: AuthEmailDispatch,
  ctx?: ExecutionContextLike,
): Promise<void> {
  if (!onSend) return;
  const promise = Promise.resolve().then(() => onSend(dispatch)).catch(() => {});
  if (ctx) {
    ctx.waitUntil(promise);
    return;
  }
  await promise;
}

export function createD1AuthHandlers(options: D1AuthHandlerOptions = {}) {
  const prefix = (options.routePrefix ?? "/api/auth").replace(/\/+$/, "");
  const sessionTtl = options.sessionTtlSeconds ?? SESSION_TTL_SECONDS;
  const tokenTtl = options.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS;
  const consentVersion = options.consentVersion ?? DEFAULT_CONSENT_VERSION;
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const loggedInCookieName = options.loggedInCookieName ?? HOST_ONLY_COOKIES.loggedInHint;
  const secureCookies = options.secureCookies ?? true;
  const maxJsonBytes = options.maxJsonBytes ?? MAX_AUTH_JSON_BYTES;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const getNow = options.now ?? (() => new Date());

  const cookieOpts = {
    sessionCookieName,
    loggedInCookieName,
    maxAgeSeconds: sessionTtl,
    secure: secureCookies,
  };

  async function guardMutation(request: Request, env: D1AuthEnv, routeSuffix: string): Promise<Response | null> {
    if (!checkSameOriginCsrf(request)) {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    const limited = await isRateLimited(
      env.AUTH_RATE_LIMIT,
      buildRateLimitKey(request, `${prefix}${routeSuffix}`),
      { failClosed: rateLimitFailClosed },
    );
    if (limited) {
      return jsonResponse({ error: "rate-limit" }, 429, { "Retry-After": "60" });
    }
    return null;
  }

  async function handleJoin(
    request: Request,
    env: D1AuthEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    const blocked = await guardMutation(request, env, "/join");
    if (blocked) return blocked;

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const hp = body.data["website_hp"];
    if (typeof hp === "string" && hp.length > 0) {
      return jsonResponse({ ok: true, status: "accepted" }, 200);
    }

    const rawEmail = optionalString(body.data, "email", 254);
    if (!rawEmail) return jsonResponse({ error: "invalid" }, 400);
    const email = normalizeEmail(rawEmail);
    if (!isValidEmail(email)) return jsonResponse({ error: "invalid" }, 400);

    const rawPassword = body.data["password"];
    let password: string | undefined;
    if (rawPassword !== undefined && rawPassword !== null && rawPassword !== "") {
      if (!isValidPassword(rawPassword)) return jsonResponse({ error: "invalid" }, 400);
      if (!env.PASSWORD_PEPPER) return jsonResponse({ error: "unavailable" }, 503);
      password = rawPassword;
    }

    const rawQuests = body.data["completed_quests"];
    const completedQuests = Array.isArray(rawQuests)
      ? [
          ...new Set(
            rawQuests.filter((item): item is string => typeof item === "string" && item.length <= 64),
          ),
        ].slice(0, MAX_JOIN_QUESTS)
      : undefined;

    const result = await joinMember(
      env.DB,
      {
        email,
        password,
        displayName: optionalString(body.data, "display_name", 120),
        company: optionalString(body.data, "company", 120),
        role: optionalString(body.data, "role", 80),
        region: optionalString(body.data, "region", 80),
        websiteUrl: optionalString(body.data, "website_url", 300),
        linkedinUrl: optionalString(body.data, "linkedin_url", 300),
        newsletterOptIn: body.data["newsletter_opt_in"] === true,
        consentTerms: body.data["consent_terms"] === true,
        consentPrivacy: body.data["consent_privacy"] === true,
        consentVersion,
        sourceChannel: optionalString(body.data, "source_channel", 64),
        sourceDetail: optionalString(body.data, "source_detail", 120),
        completedQuests,
      },
      {
        pepper: env.PASSWORD_PEPPER,
        now: getNow(),
        tokenTtlSeconds: tokenTtl,
        consentVersion,
      },
    );

    if (result.created) {
      await dispatchEmail(
        options.onSendAuthEmail,
        {
          purpose: result.tokenPurpose,
          email: result.email,
          memberId: result.memberId,
          displayName: result.displayName,
          token: result.token,
          expiresAt: result.tokenExpiresAt,
        },
        ctx,
      );
    }

    return jsonResponse({ ok: true, status: "accepted" }, 200);
  }

  async function handleLogin(
    request: Request,
    env: D1AuthEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    const blocked = await guardMutation(request, env, "/login");
    if (blocked) return blocked;

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const rawEmail = optionalString(body.data, "email", 254);
    if (!rawEmail) return jsonResponse({ error: "invalid" }, 400);
    const email = normalizeEmail(rawEmail);
    if (!isValidEmail(email)) return jsonResponse({ error: "invalid" }, 400);

    const mode = body.data["mode"];
    const rawPassword = body.data["password"];
    if (mode !== undefined && mode !== "password" && mode !== "magic") {
      return jsonResponse({ error: "invalid" }, 400);
    }
    if (rawPassword !== undefined && typeof rawPassword !== "string") {
      return jsonResponse({ error: "invalid" }, 400);
    }
    if (typeof rawPassword === "string" && rawPassword.length > MAX_PASSWORD_LENGTH) {
      return jsonResponse({ error: "invalid" }, 400);
    }
    if (mode === "password" && (!rawPassword || rawPassword.length === 0)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const useMagic = mode === "magic" || (mode === undefined && rawPassword === undefined);
    if (useMagic) {
      const issued = await requestMagicLink(env.DB, email, {
        now: getNow(),
        tokenTtlSeconds: tokenTtl,
      });
      if (issued.issued) {
        await dispatchEmail(
          options.onSendAuthEmail,
          {
            purpose: "magic_login",
            email: issued.email,
            memberId: issued.memberId,
            displayName: issued.displayName,
            token: issued.token,
            expiresAt: issued.expiresAt,
          },
          ctx,
        );
      }
      return jsonResponse(
        { ok: true, mode: "magic", message: "If an account exists, a sign-in link has been sent." },
        202,
      );
    }

    if (!env.PASSWORD_PEPPER) {
      return jsonResponse({ error: "unavailable" }, 503);
    }
    const auth = await authenticateWithPassword(
      env.DB,
      email,
      rawPassword as string,
      env.PASSWORD_PEPPER,
      { now: getNow(), sessionTtlSeconds: sessionTtl },
    );
    if (!auth.ok) {
      return jsonResponse({ error: auth.code }, 401);
    }

    return jsonWithCookies(
      { ok: true, mode: "password", member: auth.member },
      200,
      buildSessionCookieHeaders(auth.sessionToken, cookieOpts),
    );
  }

  async function handleVerify(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/verify");
    if (blocked) return blocked;

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const token = body.data["token"];
    if (typeof token !== "string" || token.length < 16 || token.length > 256) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const rawPurpose = body.data["purpose"];
    let purpose: "verify_email" | "magic_login" | undefined;
    if (rawPurpose !== undefined) {
      if (rawPurpose !== "verify_email" && rawPurpose !== "magic_login") {
        return jsonResponse({ error: "invalid" }, 400);
      }
      purpose = rawPurpose;
    }

    const result = await verifyAuthTokenAndCreateSession(env.DB, token, {
      purpose,
      now: getNow(),
      sessionTtlSeconds: sessionTtl,
    });
    if (!result.ok) {
      return jsonResponse({ error: result.code }, 400);
    }

    return jsonWithCookies(
      { ok: true, purpose: result.purpose, member: result.member },
      200,
      buildSessionCookieHeaders(result.sessionToken, cookieOpts),
    );
  }

  async function handleLogout(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/logout");
    if (blocked) return blocked;

    const rawToken = readCookie(request, sessionCookieName);
    if (rawToken && rawToken.length >= 16 && rawToken.length <= 256) {
      const tokenHash = await sha256Hex(rawToken);
      await revokeMemberSession(env.DB, tokenHash);
    }
    return jsonWithCookies({ ok: true }, 200, buildClearSessionCookieHeaders(cookieOpts));
  }

  async function handleMe(request: Request, env: D1AuthEnv): Promise<Response> {
    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }
    return jsonResponse({ member: toSafeMember(member) }, 200);
  }

  async function handlePasswordReset(
    request: Request,
    env: D1AuthEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    const blocked = await guardMutation(request, env, "/reset");
    if (blocked) return blocked;

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const isConfirm = body.data["token"] !== undefined;
    if (isConfirm) {
      if (!env.PASSWORD_PEPPER) {
        return jsonResponse({ error: "unavailable" }, 503);
      }
      const token = body.data["token"];
      const password = body.data["password"];
      if (
        typeof token !== "string" ||
        token.length < 16 ||
        token.length > 256 ||
        typeof password !== "string" ||
        password.length < MIN_PASSWORD_LENGTH ||
        password.length > MAX_PASSWORD_LENGTH
      ) {
        return jsonResponse({ error: "invalid" }, 400);
      }

      const result = await confirmPasswordReset(env.DB, token, password, env.PASSWORD_PEPPER, {
        now: getNow(),
      });
      if (!result.ok) {
        return jsonResponse({ error: result.code }, 400);
      }

      return jsonWithCookies(
        { ok: true, reset: true, sessions_revoked: result.sessionsRevoked },
        200,
        buildClearSessionCookieHeaders(cookieOpts),
      );
    }

    const rawEmail = optionalString(body.data, "email", 254);
    if (!rawEmail) return jsonResponse({ error: "invalid" }, 400);
    const email = normalizeEmail(rawEmail);
    if (!isValidEmail(email)) return jsonResponse({ error: "invalid" }, 400);

    const issued = await requestPasswordReset(env.DB, email, {
      now: getNow(),
      tokenTtlSeconds: tokenTtl,
    });
    if (issued.issued) {
      await dispatchEmail(
        options.onSendAuthEmail,
        {
          purpose: "password_reset",
          email: issued.email,
          memberId: issued.memberId,
          displayName: issued.displayName,
          token: issued.token,
          expiresAt: issued.expiresAt,
        },
        ctx,
      );
    }

    return jsonResponse(
      { ok: true, message: "If an account exists, a password reset link has been sent." },
      202,
    );
  }

  return {
    handleJoin,
    handleLogin,
    handleVerify,
    handleLogout,
    handleMe,
    handlePasswordReset,
  };
}
