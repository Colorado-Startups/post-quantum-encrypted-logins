/**
 * Ready-to-mount Cloudflare Worker HTTP handlers for WebAuthn L3 passkey
 * registration and authentication. Reuses `packages/cloudflare-d1/` CSRF,
 * rate-limiting, session, and host-only cookie primitives.
 */

import {
  buildRateLimitKey,
  buildSessionCookieHeaders,
  checkSameOriginCsrf,
  createMemberSession,
  DEFAULT_STEP_UP_MAX_AGE_SECONDS,
  isRateLimited,
  issueStepUpToken,
  jsonResponse,
  jsonWithCookies,
  MAX_AUTH_JSON_BYTES,
  readJsonBodyCapped,
  readSessionMember,
  requireStepUp,
  SESSION_TTL_SECONDS,
  toSafeMember,
  type D1AuthEnv,
  type MemberRow,
} from "../cloudflare-d1/index.js";
import type { DualVerifyKeyring, MlDsa65SigningKey } from "../core/pq-crypto.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import {
  createAuthenticationOptions,
  createRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJson,
  type RegistrationResponseJson,
} from "./ceremony.js";
import { isPostQuantumCoseAlg } from "./cose.js";
import {
  consumeWebAuthnChallenge,
  createWebAuthnChallenge,
  DEFAULT_CHALLENGE_TTL_SECONDS,
  deletePasskeyWithLockoutGuard,
  getPasskeyById,
  listMemberPasskeys,
  savePasskey,
  toSafePasskey,
  updatePasskeySignCountAtomic,
} from "./store.js";

export interface WebAuthnHandlerOptions {
  rpId: string;
  rpName: string;
  expectedOrigin: string;
  routePrefix?: string | undefined;
  requirePostQuantum?: boolean | undefined;
  requireUserVerification?: boolean | undefined;
  challengeTtlSeconds?: number | undefined;
  sessionTtlSeconds?: number | undefined;
  sessionCookieName?: string | undefined;
  loggedInCookieName?: string | undefined;
  secureCookies?: boolean | undefined;
  maxJsonBytes?: number | undefined;
  rateLimitFailClosed?: boolean | undefined;
  stepUpSigningKey?: MlDsa65SigningKey | undefined;
  stepUpVerifyKeyring?: DualVerifyKeyring | undefined;
  stepUpMaxAgeSeconds?: number | undefined;
  allowFreshSessionForStepUp?: boolean | undefined;
  allowEmailMagicLinkFallback?: boolean | undefined;
  allowOAuthAsFallback?: boolean | undefined;
  allowTotpAsFallback?: boolean | undefined;
  now?: (() => Date) | undefined;
}

const CONTROL_OR_WS_PATTERN = /[\s\u0000-\u001f\u007f]/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isRegistrationResponseJson(value: unknown): value is RegistrationResponseJson {
  if (!isPlainObject(value)) return false;
  if (value["type"] !== "public-key" || !isNonEmptyString(value["id"])) return false;
  if (value["rawId"] !== undefined && !isNonEmptyString(value["rawId"])) return false;
  const nested = value["response"];
  if (!isPlainObject(nested)) return false;
  if (!isNonEmptyString(nested["clientDataJSON"]) || !isNonEmptyString(nested["attestationObject"])) {
    return false;
  }
  const transports = nested["transports"];
  if (
    transports !== undefined &&
    (!Array.isArray(transports) || !transports.every((t) => typeof t === "string"))
  ) {
    return false;
  }
  return true;
}

function isAuthenticationResponseJson(value: unknown): value is AuthenticationResponseJson {
  if (!isPlainObject(value)) return false;
  if (value["type"] !== "public-key" || !isNonEmptyString(value["id"])) return false;
  if (value["rawId"] !== undefined && !isNonEmptyString(value["rawId"])) return false;
  const nested = value["response"];
  if (!isPlainObject(nested)) return false;
  if (
    !isNonEmptyString(nested["clientDataJSON"]) ||
    !isNonEmptyString(nested["authenticatorData"]) ||
    !isNonEmptyString(nested["signature"])
  ) {
    return false;
  }
  const userHandle = nested["userHandle"];
  if (userHandle !== undefined && userHandle !== null && typeof userHandle !== "string") {
    return false;
  }
  return true;
}

function parseCredentialId(raw: string | undefined, request: Request, prefix: string): string | null {
  let candidate: string;
  if (raw !== undefined) {
    candidate = raw;
  } else {
    let pathname: string;
    try {
      pathname = new URL(request.url).pathname;
    } catch {
      return null;
    }
    const base = `${prefix}/`;
    if (!pathname.startsWith(base)) return null;
    const segment = pathname.slice(base.length);
    if (segment.includes("/")) return null;
    try {
      candidate = decodeURIComponent(segment);
    } catch {
      return null;
    }
  }
  if (
    candidate.length === 0 ||
    candidate.length > 512 ||
    candidate.includes("/") ||
    candidate.includes("\\") ||
    CONTROL_OR_WS_PATTERN.test(candidate)
  ) {
    return null;
  }
  return candidate;
}

export function createWebAuthnHandlers(options: WebAuthnHandlerOptions) {
  const prefix = (options.routePrefix ?? "/api/auth/passkey").replace(/\/+$/, "");
  const challengeTtl = options.challengeTtlSeconds ?? DEFAULT_CHALLENGE_TTL_SECONDS;
  const sessionTtl = options.sessionTtlSeconds ?? SESSION_TTL_SECONDS;
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const loggedInCookieName = options.loggedInCookieName ?? HOST_ONLY_COOKIES.loggedInHint;
  const secureCookies = options.secureCookies ?? true;
  const maxJsonBytes = options.maxJsonBytes ?? MAX_AUTH_JSON_BYTES;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const stepUpMaxAgeSeconds = options.stepUpMaxAgeSeconds ?? DEFAULT_STEP_UP_MAX_AGE_SECONDS;
  const getNow = options.now ?? (() => new Date());

  async function guardMutation(request: Request, env: D1AuthEnv, suffix: string): Promise<Response | null> {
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

  async function handleRegisterOptions(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/register/options");
    if (blocked) return blocked;
    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    const existing = await listMemberPasskeys(env.DB, member.id);
    const creation = createRegistrationOptions({
      rpId: options.rpId,
      rpName: options.rpName,
      userId: member.id,
      userName: member.email,
      userDisplayName: member.display_name ?? member.email,
      requirePostQuantum: options.requirePostQuantum,
      residentKey: "required",
      userVerification: options.requireUserVerification ? "required" : "preferred",
      excludeCredentialIds: existing.map((k) => k.credential_id),
    });

    await createWebAuthnChallenge(env.DB, {
      challenge: creation.challenge,
      memberId: member.id,
      ceremony: "registration",
      rpId: options.rpId,
      expectedOrigin: options.expectedOrigin,
      requirePostQuantum: options.requirePostQuantum,
      ttlSeconds: challengeTtl,
      now: getNow(),
    });

    return jsonResponse({ options: creation }, 200);
  }

  async function handleRegisterVerify(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/register/verify");
    if (blocked) return blocked;
    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) return jsonResponse({ error: "invalid" }, 400);
    const challenge = body.data["challenge"];
    const response = body.data["response"];
    const nickname = typeof body.data["nickname"] === "string" ? body.data["nickname"].slice(0, 64) : null;
    if (!isNonEmptyString(challenge) || !isRegistrationResponseJson(response)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const challengeRow = await consumeWebAuthnChallenge(
      env.DB,
      challenge,
      "registration",
      getNow(),
      member.id,
      { rpId: options.rpId, expectedOrigin: options.expectedOrigin },
    );
    if (
      !challengeRow ||
      challengeRow.rp_id !== options.rpId ||
      challengeRow.expected_origin !== options.expectedOrigin
    ) {
      return jsonResponse({ error: "invalid_challenge" }, 400);
    }

    const verified = await verifyRegistrationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: challengeRow.expected_origin,
      expectedRpId: challengeRow.rp_id,
      requireUserVerification: options.requireUserVerification,
      requirePostQuantum:
        Boolean(options.requirePostQuantum) || challengeRow.require_post_quantum === 1,
    });
    if (!verified.ok) return jsonResponse({ error: verified.code }, 400);

    try {
      await savePasskey(env.DB, {
        credentialId: verified.credentialId,
        memberId: member.id,
        coseAlg: verified.coseAlg,
        publicKeyCose: verified.publicKeyCose,
        signCount: verified.signCount,
        aaguid: verified.aaguid,
        transports: verified.transports,
        backupEligible: verified.backupEligible,
        backupState: verified.backupState,
        nickname,
        now: getNow(),
      });
    } catch {
      return jsonResponse({ error: "conflict" }, 409);
    }

    return jsonResponse(
      {
        ok: true,
        credential_id: verified.credentialId,
        cose_alg: verified.coseAlg,
        post_quantum: verified.isPostQuantum,
      },
      201,
    );
  }

  async function handleAuthenticateOptions(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/authenticate/options");
    if (blocked) return blocked;

    const reqOptions = createAuthenticationOptions({
      rpId: options.rpId,
      userVerification: options.requireUserVerification ? "required" : "preferred",
    });

    await createWebAuthnChallenge(env.DB, {
      challenge: reqOptions.challenge,
      memberId: null,
      ceremony: "authentication",
      rpId: options.rpId,
      expectedOrigin: options.expectedOrigin,
      requirePostQuantum: options.requirePostQuantum,
      ttlSeconds: challengeTtl,
      now: getNow(),
    });

    return jsonResponse({ options: reqOptions }, 200);
  }

  async function handleAuthenticateVerify(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/authenticate/verify");
    if (blocked) return blocked;

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) return jsonResponse({ error: "invalid" }, 400);
    const challenge = body.data["challenge"];
    const response = body.data["response"];
    if (!isNonEmptyString(challenge) || !isAuthenticationResponseJson(response)) {
      return jsonResponse({ error: "invalid" }, 400);
    }

    const now = getNow();
    const challengeRow = await consumeWebAuthnChallenge(
      env.DB,
      challenge,
      "authentication",
      now,
      undefined,
      { rpId: options.rpId, expectedOrigin: options.expectedOrigin },
    );
    if (
      !challengeRow ||
      challengeRow.rp_id !== options.rpId ||
      challengeRow.expected_origin !== options.expectedOrigin
    ) {
      return jsonResponse({ error: "invalid_challenge" }, 400);
    }

    const passkey = await getPasskeyById(env.DB, response.id);
    if (!passkey) return jsonResponse({ error: "invalid_credentials" }, 401);
    const requirePostQuantum =
      Boolean(options.requirePostQuantum) || challengeRow.require_post_quantum === 1;
    if (requirePostQuantum && !isPostQuantumCoseAlg(passkey.cose_alg)) {
      return jsonResponse({ error: "POST_QUANTUM_REQUIRED" }, 401);
    }

    const verified = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: challengeRow.expected_origin,
      expectedRpId: challengeRow.rp_id,
      storedPublicKeyCose: passkey.public_key_cose,
      storedSignCount: passkey.sign_count,
      requireUserVerification: options.requireUserVerification,
    });
    if (!verified.ok) return jsonResponse({ error: verified.code }, 401);

    const updated = await updatePasskeySignCountAtomic(
      env.DB,
      passkey.credential_id,
      verified.signCount,
      verified.backupState,
      now,
    );
    if (!updated) return jsonResponse({ error: "SIGN_COUNT_REPLAY" }, 401);

    const member = await env.DB.prepare("SELECT * FROM community_members WHERE id = ?")
      .bind(passkey.member_id)
      .first<MemberRow>();
    if (!member) return jsonResponse({ error: "invalid_credentials" }, 401);

    const session = await createMemberSession(env.DB, member.id, now, sessionTtl);
    let stepUpFields: { step_up_token: string; step_up_expires_at: string } | undefined;
    if (options.stepUpSigningKey) {
      const issued = await issueStepUpToken(
        { memberId: member.id, sessionTokenHash: session.tokenHash, method: "passkey" },
        options.stepUpSigningKey,
        { ttlSeconds: stepUpMaxAgeSeconds, now },
      );
      stepUpFields = { step_up_token: issued.token, step_up_expires_at: issued.expiresAt };
    }

    return jsonWithCookies(
      { ok: true, member: toSafeMember(member), cose_alg: passkey.cose_alg, ...(stepUpFields ?? {}) },
      200,
      buildSessionCookieHeaders(session.token, {
        sessionCookieName,
        loggedInCookieName,
        maxAgeSeconds: sessionTtl,
        secure: secureCookies,
      }),
    );
  }

  async function handleListPasskeys(request: Request, env: D1AuthEnv): Promise<Response> {
    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    const rows = await listMemberPasskeys(env.DB, member.id);
    return jsonResponse({ passkeys: rows.map(toSafePasskey) }, 200);
  }

  async function handleDeletePasskey(
    request: Request,
    env: D1AuthEnv,
    credentialId?: string,
  ): Promise<Response> {
    const blocked = await guardMutation(request, env, "/delete");
    if (blocked) return blocked;

    const stepUp = await requireStepUp(request, env, {
      keyring: options.stepUpVerifyKeyring,
      maxAgeSeconds: stepUpMaxAgeSeconds,
      allowFreshSession: options.allowFreshSessionForStepUp,
      sessionCookieName,
      now: getNow,
    });
    if (!stepUp.ok) return stepUp.response;

    const resolvedId = parseCredentialId(credentialId, request, prefix);
    if (!resolvedId) return jsonResponse({ error: "invalid" }, 400);

    const deleted = await deletePasskeyWithLockoutGuard(env.DB, stepUp.member.id, resolvedId, {
      allowEmailMagicLinkFallback: options.allowEmailMagicLinkFallback,
      allowOAuthAsFallback: options.allowOAuthAsFallback,
      allowTotpAsFallback: options.allowTotpAsFallback,
      requirePostQuantum: options.requirePostQuantum,
    });
    if (!deleted.ok) {
      return jsonResponse(
        { error: deleted.code },
        deleted.code === "not_found" ? 404 : 409,
      );
    }
    return jsonResponse({ ok: true, deleted: deleted.deleted }, 200);
  }

  return {
    handleRegisterOptions,
    handleRegisterVerify,
    handleAuthenticateOptions,
    handleAuthenticateVerify,
    handleListPasskeys,
    handleDeletePasskey,
  };
}
