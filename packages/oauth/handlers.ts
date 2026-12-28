/**
 * Ready-to-mount Cloudflare Worker HTTP handlers for 15-provider OAuth 2.0 / OIDC
 * sign-in, linking, deferred email completion, and lockout-safe unlinking.
 *
 * Cookies are strictly host-only (never emit `Domain=`), `HttpOnly`, and compact
 * HMAC-SHA256 signed (well under the 4,096-byte browser cookie cap).
 */

import { resolveAiClientId } from "../ai-connectors/registry.js";
import {
  AUTH_TOKEN_TTL_SECONDS,
  buildRateLimitKey,
  buildSessionCookieHeaders,
  checkSameOriginCsrf,
  DEFAULT_CONSENT_VERSION,
  generateOpaqueToken,
  isRateLimited,
  jsonResponse,
  jsonWithCookies,
  MAX_AUTH_JSON_BYTES,
  readBodyCapped,
  readCookie,
  readJsonBodyCapped,
  readSessionMember,
  SESSION_TTL_SECONDS,
  type AuthEmailDispatch,
  type ExecutionContextLike,
} from "../cloudflare-d1/index.js";
import { constantTimeEqual } from "../core/pq-crypto.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import {
  getOAuthSigningSecret,
  getProviderCredentials,
  isProviderConfigured,
  listConfiguredProviders,
  type OAuthEnv,
  type OAuthProviderId,
} from "./catalog.js";
import {
  createPkce,
  signHmacStateToken,
  verifyHmacStateToken,
  type FetchLike,
} from "./crypto.js";
import { buildAuthorizeUrl, exchangeCodeAndFetchProfile } from "./engine.js";
import {
  completePendingOAuthSignup,
  DEFAULT_VERIFY_RESEND_COOLDOWN_SECONDS,
  listMemberOAuthIdentities,
  resendPendingOAuthVerification,
  resolveOAuthCallbackIdentity,
  unlinkOAuthIdentity,
  type OAuthIntent,
} from "./store.js";

export const OAUTH_STATE_COOKIE = "cs_oauth_state";
export const OAUTH_PENDING_COOKIE = "cs_oauth_pending";
export const OAUTH_STATE_TTL_SECONDS = 600;
export const OAUTH_PENDING_TTL_SECONDS = 600;
const APPLE_ORIGIN = "https://appleid.apple.com";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

interface OAuthStatePayload {
  v: 1;
  provider: OAuthProviderId;
  state: string;
  codeVerifier: string;
  nonce: string;
  intent: OAuthIntent;
  aiClient: string | null;
  linkMemberId: string | null;
  next: string | null;
  exp: number;
}

interface OAuthPendingPayload {
  v: 1;
  provider: OAuthProviderId;
  subject: string;
  username: string | null;
  displayName: string | null;
  email: string | null;
  aiClient: string | null;
  next: string | null;
  exp: number;
}

export interface OAuthHandlerOptions {
  /** Base route path for OAuth routes and cookie `Path=`. Defaults to `/api/auth/oauth`. */
  routePrefix?: string | undefined;
  loginPath?: string | undefined;
  accountPath?: string | undefined;
  consentVersion?: string | undefined;
  sessionTtlSeconds?: number | undefined;
  tokenTtlSeconds?: number | undefined;
  sessionCookieName?: string | undefined;
  loggedInCookieName?: string | undefined;
  secureCookies?: boolean | undefined;
  maxJsonBytes?: number | undefined;
  rateLimitFailClosed?: boolean | undefined;
  allowPasskeyAsFallback?: boolean | undefined;
  allowEmailMagicLinkFallback?: boolean | undefined;
  verifyResendCooldownSeconds?: number | undefined;
  now?: (() => Date) | undefined;
  fetchImpl?: FetchLike | undefined;
  onSendAuthEmail?: ((dispatch: AuthEmailDispatch) => Promise<void> | void) | undefined;
}

export const MAX_RETURN_PATH_LENGTH = 1024;

/**
 * Validates that a post-login redirect target is strictly a relative path
 * (blocks open redirects, protocol-relative `//`, dot-segment `..//` bypasses,
 * backslashes, control characters, oversized paths, and schemes).
 */
export function sanitizeReturnPath(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_RETURN_PATH_LENGTH) return null;
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("\\")) {
    return null;
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed, "https://relative.invalid");
    if (parsed.origin !== "https://relative.invalid") return null;
    if (!parsed.pathname.startsWith("/") || parsed.pathname.startsWith("//")) return null;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return null;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseIntent(raw: string | null): OAuthIntent {
  if (raw === "signup" || raw === "link") return raw;
  return "login";
}

function redirectWithCookies(
  location: string,
  status: 302 | 303,
  cookies: readonly string[] = [],
): Response {
  const headers = new Headers({
    Location: location,
    "Cache-Control": "no-store",
  });
  for (const cookie of cookies) {
    headers.append("Set-Cookie", cookie);
  }
  return new Response(null, { status, headers });
}

export function createOAuthHandlers(options: OAuthHandlerOptions = {}) {
  const prefix = (options.routePrefix ?? "/api/auth/oauth").replace(/\/+$/, "");
  const cookiePath = `${prefix}/`;
  const loginPath = options.loginPath ?? "/login/";
  const accountPath = options.accountPath ?? "/account/";
  const consentVersion = options.consentVersion ?? DEFAULT_CONSENT_VERSION;
  const sessionTtl = options.sessionTtlSeconds ?? SESSION_TTL_SECONDS;
  const tokenTtl = options.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS;
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const loggedInCookieName = options.loggedInCookieName ?? HOST_ONLY_COOKIES.loggedInHint;
  const secureCookies = options.secureCookies ?? true;
  const maxJsonBytes = options.maxJsonBytes ?? MAX_AUTH_JSON_BYTES;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const verifyResendCooldownSeconds =
    options.verifyResendCooldownSeconds ?? DEFAULT_VERIFY_RESEND_COOLDOWN_SECONDS;
  const getNow = options.now ?? (() => new Date());

  const sessionCookieOpts = {
    sessionCookieName,
    loggedInCookieName,
    maxAgeSeconds: sessionTtl,
    secure: secureCookies,
  };

  function buildOAuthCookie(
    name: string,
    value: string,
    maxAgeSeconds: number,
    sameSite: "Lax" | "None",
  ): string {
    const secureFlag = secureCookies || sameSite === "None" ? "; Secure" : "";
    return `${name}=${value}; Path=${cookiePath}; HttpOnly${secureFlag}; SameSite=${sameSite}; Max-Age=${maxAgeSeconds}`;
  }

  function clearStateCookie(provider: OAuthProviderId): string {
    return buildOAuthCookie(OAUTH_STATE_COOKIE, "", 0, provider === "apple" ? "None" : "Lax");
  }

  function clearPendingCookie(): string {
    return buildOAuthCookie(OAUTH_PENDING_COOKIE, "", 0, "Lax");
  }

  function callbackUrlFor(request: Request, provider: OAuthProviderId): string {
    const origin = new URL(request.url).origin;
    return `${origin}${prefix}/${provider}/callback`;
  }

  function oauthErrorRedirect(
    provider: OAuthProviderId,
    errorCode: string,
    intent: OAuthIntent = "login",
    clearCookies: readonly string[] = [],
    next: string | null = null,
  ): Response {
    const base = intent === "link" ? accountPath : loginPath;
    const params = new URLSearchParams({ oauth_error: errorCode, provider });
    if (intent !== "link" && next) params.set("next", next);
    return redirectWithCookies(`${base}?${params.toString()}`, 303, clearCookies);
  }

  function handleProviders(_request: Request, env: OAuthEnv): Response {
    return jsonResponse({ providers: listConfiguredProviders(env) }, 200, {
      "Cache-Control": "public, max-age=60",
    });
  }

  async function handleStart(
    provider: OAuthProviderId,
    request: Request,
    env: OAuthEnv,
  ): Promise<Response> {
    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, buildRateLimitKey(request, `${prefix}/start`), {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return oauthErrorRedirect(provider, "rate-limit");
    }

    const url = new URL(request.url);
    const intent = parseIntent(url.searchParams.get("intent"));
    const aiClient = resolveAiClientId(url.searchParams.get("client"));
    const next = intent === "link" ? null : sanitizeReturnPath(url.searchParams.get("next"));

    let linkMemberId: string | null = null;
    if (intent === "link") {
      const member = await readSessionMember(env.DB, request, {
        now: getNow(),
        cookieName: sessionCookieName,
      });
      if (!member) {
        return oauthErrorRedirect(provider, "session_required", "login");
      }
      linkMemberId = member.id;
    }

    const signingSecret = getOAuthSigningSecret(env);
    const creds = getProviderCredentials(provider, env);
    if (!signingSecret || !creds || !isProviderConfigured(provider, env)) {
      return oauthErrorRedirect(provider, "provider_unavailable", intent, [], next);
    }

    const state = generateOpaqueToken(24);
    const nonce = generateOpaqueToken(24);
    const { codeVerifier, codeChallenge } = await createPkce();
    const nowSec = Math.floor(getNow().getTime() / 1000);

    const statePayload: OAuthStatePayload = {
      v: 1,
      provider,
      state,
      codeVerifier,
      nonce,
      intent,
      aiClient,
      linkMemberId,
      next,
      exp: nowSec + OAUTH_STATE_TTL_SECONDS,
    };
    const signedState = await signHmacStateToken(signingSecret, statePayload);
    const sameSite = provider === "apple" ? "None" : "Lax";
    const authorizeUrl = buildAuthorizeUrl(provider, creds, {
      redirectUri: callbackUrlFor(request, provider),
      state,
      codeChallenge,
      nonce,
    });

    return redirectWithCookies(authorizeUrl, 302, [
      buildOAuthCookie(OAUTH_STATE_COOKIE, signedState, OAUTH_STATE_TTL_SECONDS, sameSite),
    ]);
  }

  async function readCallbackParams(
    provider: OAuthProviderId,
    request: Request,
  ): Promise<{
    code: string | null;
    state: string | null;
    error: string | null;
    appleUser: string | null;
  } | null> {
    if (request.method === "POST") {
      if (provider !== "apple") return null;
      const origin = request.headers.get("Origin")?.trim();
      if (origin && origin !== APPLE_ORIGIN) return null;
      const bytes = await readBodyCapped(request, maxJsonBytes);
      if (!bytes) return null;
      try {
        const params = new URLSearchParams(textDecoder.decode(bytes));
        return {
          code: params.get("code"),
          state: params.get("state"),
          error: params.get("error"),
          appleUser: params.get("user"),
        };
      } catch {
        return null;
      }
    }

    if (request.method !== "GET") return null;
    const url = new URL(request.url);
    return {
      code: url.searchParams.get("code"),
      state: url.searchParams.get("state"),
      error: url.searchParams.get("error"),
      appleUser: null,
    };
  }

  async function handleCallback(
    provider: OAuthProviderId,
    request: Request,
    env: OAuthEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    const clearState = clearStateCookie(provider);
    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, buildRateLimitKey(request, `${prefix}/callback`), {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return oauthErrorRedirect(provider, "rate-limit", "login", [clearState]);
    }

    const signingSecret = getOAuthSigningSecret(env);
    const creds = getProviderCredentials(provider, env);
    if (!signingSecret || !creds || !isProviderConfigured(provider, env)) {
      return oauthErrorRedirect(provider, "provider_unavailable", "login", [clearState]);
    }

    const statePayload = await verifyHmacStateToken<OAuthStatePayload>(
      signingSecret,
      readCookie(request, OAUTH_STATE_COOKIE),
    );
    const now = getNow();
    const nowSec = Math.floor(now.getTime() / 1000);

    const stateValid =
      statePayload !== null &&
      statePayload.v === 1 &&
      statePayload.provider === provider &&
      typeof statePayload.state === "string" &&
      typeof statePayload.codeVerifier === "string" &&
      typeof statePayload.nonce === "string" &&
      typeof statePayload.exp === "number" &&
      statePayload.exp > nowSec;

    const intent: OAuthIntent = stateValid ? statePayload.intent : "login";
    const safeNext = stateValid ? sanitizeReturnPath(statePayload.next) : null;

    const params = await readCallbackParams(provider, request);
    if (!params) {
      return oauthErrorRedirect(provider, "state_invalid", intent, [clearState], safeNext);
    }
    if (params.error) {
      return oauthErrorRedirect(provider, "access_denied", intent, [clearState], safeNext);
    }
    if (
      !stateValid ||
      !params.state ||
      !params.code ||
      !constantTimeEqual(textEncoder.encode(statePayload.state), textEncoder.encode(params.state))
    ) {
      return oauthErrorRedirect(provider, "state_invalid", intent, [clearState], safeNext);
    }

    let profile;
    try {
      profile = await exchangeCodeAndFetchProfile(provider, creds, {
        code: params.code,
        redirectUri: callbackUrlFor(request, provider),
        codeVerifier: statePayload.codeVerifier,
        nonce: statePayload.nonce,
        appleUserJson: params.appleUser,
        now,
        fetchImpl: options.fetchImpl,
      });
    } catch {
      return oauthErrorRedirect(provider, "exchange_failed", intent, [clearState], safeNext);
    }

    const resolved = await resolveOAuthCallbackIdentity(env.DB, {
      profile,
      intent,
      linkMemberId: statePayload.linkMemberId,
      aiClientId: statePayload.aiClient,
      consentVersion,
      sessionTtlSeconds: sessionTtl,
      now,
    });

    if (resolved.outcome === "error") {
      if (
        resolved.code === "verify_existing_account" &&
        resolved.pendingResendCandidate &&
        options.onSendAuthEmail
      ) {
        const candidate = resolved.pendingResendCandidate;
        const limited = await isRateLimited(
          env.AUTH_RATE_LIMIT,
          `${prefix}/verify-resend:${candidate.memberId}`,
          { failClosed: rateLimitFailClosed },
        );
        if (!limited) {
          const resent = await resendPendingOAuthVerification(env.DB, {
            memberId: candidate.memberId,
            provider,
            subject: profile.subject,
            cooldownSeconds: verifyResendCooldownSeconds,
            tokenTtlSeconds: tokenTtl,
            now,
          });
          if (resent.resent) {
            const dispatch: AuthEmailDispatch = {
              purpose: "verify_email",
              email: resent.email,
              memberId: resent.memberId,
              displayName: resent.displayName,
              token: resent.token,
              expiresAt: resent.expiresAt,
            };
            const promise = Promise.resolve()
              .then(() => options.onSendAuthEmail!(dispatch))
              .catch(() => {});
            if (ctx) {
              ctx.waitUntil(promise);
            } else {
              await promise;
            }
            const params = new URLSearchParams({
              oauth_error: "verify_existing_account",
              provider,
              verification_resent: "1",
            });
            if (safeNext) params.set("next", safeNext);
            return redirectWithCookies(`${loginPath}?${params.toString()}`, 303, [clearState]);
          }
        }
      }
      return oauthErrorRedirect(provider, resolved.code, intent, [clearState], safeNext);
    }

    if (resolved.outcome === "linked") {
      return redirectWithCookies(
        `${accountPath}?linked=${encodeURIComponent(provider)}`,
        303,
        [clearState],
      );
    }

    if (resolved.outcome === "authenticated") {
      const destParams = new URLSearchParams();
      if (resolved.createdMember) {
        destParams.set("welcome", "oauth");
        destParams.set("provider", provider);
      }
      if (statePayload.aiClient) {
        destParams.set("ai_client", statePayload.aiClient);
      }
      const query = destParams.toString();
      const dest = safeNext ?? (query ? `${accountPath}?${query}` : accountPath);
      return redirectWithCookies(dest, 303, [
        clearState,
        ...buildSessionCookieHeaders(resolved.sessionToken, sessionCookieOpts),
      ]);
    }

    // Missing or unverified provider email: defer through signed pending cookie.
    const pendingPayload: OAuthPendingPayload = {
      v: 1,
      provider,
      subject: profile.subject,
      username: profile.username,
      displayName: profile.displayName,
      email: profile.email,
      aiClient: statePayload.aiClient,
      next: safeNext,
      exp: nowSec + OAUTH_PENDING_TTL_SECONDS,
    };
    const signedPending = await signHmacStateToken(signingSecret, pendingPayload);
    const completeParams = new URLSearchParams({ mode: "oauth-complete", provider });
    if (safeNext) completeParams.set("next", safeNext);
    if (statePayload.aiClient) completeParams.set("ai_client", statePayload.aiClient);
    return redirectWithCookies(`${loginPath}?${completeParams.toString()}`, 303, [
      clearState,
      buildOAuthCookie(OAUTH_PENDING_COOKIE, signedPending, OAUTH_PENDING_TTL_SECONDS, "Lax"),
    ]);
  }

  async function handleComplete(
    request: Request,
    env: OAuthEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    if (!checkSameOriginCsrf(request)) {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, buildRateLimitKey(request, `${prefix}/complete`), {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return jsonResponse({ error: "rate-limit" }, 429, { "Retry-After": "60" });
    }

    const signingSecret = getOAuthSigningSecret(env);
    if (!signingSecret || !options.onSendAuthEmail) {
      return jsonResponse({ error: "unavailable" }, 503);
    }

    const pending = await verifyHmacStateToken<OAuthPendingPayload>(
      signingSecret,
      readCookie(request, OAUTH_PENDING_COOKIE),
    );
    const now = getNow();
    const nowSec = Math.floor(now.getTime() / 1000);
    if (!pending || pending.v !== 1 || typeof pending.exp !== "number" || pending.exp <= nowSec) {
      return jsonWithCookies({ error: "invalid_token" }, 400, [clearPendingCookie()]);
    }

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    if (body.data["consent_terms"] !== true || body.data["consent_privacy"] !== true) {
      return jsonResponse({ error: "consent_required" }, 400);
    }
    const email = typeof body.data["email"] === "string" ? body.data["email"] : "";
    const displayName =
      typeof body.data["display_name"] === "string" ? body.data["display_name"] : pending.displayName;
    const newsletterOptIn = body.data["newsletter_opt_in"] === true;

    const completed = await completePendingOAuthSignup(env.DB, {
      provider: pending.provider,
      subject: pending.subject,
      username: pending.username,
      displayName,
      email,
      newsletterOptIn,
      aiClientId: pending.aiClient,
      consentVersion,
      tokenTtlSeconds: tokenTtl,
      now,
    });
    if (!completed.ok) {
      if (completed.code === "conflict") {
        return jsonResponse({ error: "conflict" }, 409);
      }
      return jsonResponse({ error: "invalid" }, 400);
    }

    if (options.onSendAuthEmail) {
      const dispatch: AuthEmailDispatch = {
        purpose: "verify_email",
        email: completed.member.email,
        memberId: completed.member.id,
        displayName: completed.member.display_name,
        token: completed.verifyToken,
        expiresAt: completed.verifyExpiresAt,
      };
      const promise = Promise.resolve()
        .then(() => options.onSendAuthEmail!(dispatch))
        .catch(() => {});
      if (ctx) {
        ctx.waitUntil(promise);
      } else {
        await promise;
      }
    }

    const safeNext = sanitizeReturnPath(pending.next);
    return jsonWithCookies(
      {
        ok: true,
        verification_required: true,
        member: completed.member,
        suppressed: completed.suppressed,
        newsletter_opt_in: completed.newsletterOptIn,
        ...(completed.aiClientId ? { ai_client: completed.aiClientId } : {}),
        ...(safeNext ? { next: safeNext } : {}),
      },
      201,
      [clearPendingCookie()],
    );
  }

  async function handleListIdentities(request: Request, env: OAuthEnv): Promise<Response> {
    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }
    const identities = await listMemberOAuthIdentities(env.DB, member.id);
    return jsonResponse({ identities }, 200);
  }

  async function handleUnlink(request: Request, env: OAuthEnv): Promise<Response> {
    if (!checkSameOriginCsrf(request)) {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, buildRateLimitKey(request, `${prefix}/unlink`), {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return jsonResponse({ error: "rate-limit" }, 429, { "Retry-After": "60" });
    }

    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid" }, 400);
    }
    const identityId = body.data["identity_id"];
    if (typeof identityId !== "string" || identityId.length === 0 || identityId.length > 128) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const unlinked = await unlinkOAuthIdentity(env.DB, member.id, identityId, {
      allowPasskeyAsFallback: options.allowPasskeyAsFallback,
      allowEmailMagicLinkFallback: options.allowEmailMagicLinkFallback,
    });
    if (!unlinked.ok) {
      return jsonResponse(
        { error: unlinked.code },
        unlinked.code === "not_found" ? 404 : 409,
      );
    }
    return jsonResponse({ ok: true, unlinked: unlinked.unlinked }, 200);
  }

  return {
    handleProviders,
    handleStart,
    handleCallback,
    handleComplete,
    handleListIdentities,
    handleUnlink,
  };
}
