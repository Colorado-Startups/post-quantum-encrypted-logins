/**
 * Ready-to-mount Cloudflare Worker IdP handlers for cross-origin ML-DSA-65 v2
 * verified-member assertions (`X-CS-Verified-Session`) and optional minimal
 * OIDC federation (Discovery, JWKS, PKCE S256 Authorize, Token, UserInfo).
 *
 * Reads only `community_members` (via `readSessionMember` / direct PK lookup)
 * and `federation_auth_codes`. Strictly isolated from `founders_waitlist`.
 */

import {
  MAX_AUTH_JSON_BYTES,
  buildRateLimitKey,
  checkSameOriginCsrf,
  generateOpaqueToken,
  isRateLimited,
  jsonResponse,
  readBodyCapped,
  readJsonBodyCapped,
  readSessionMember,
  sha256Hex,
  type D1AuthEnv,
  type MemberRow,
  type SessionMember,
} from "../cloudflare-d1/index.js";
import { HOST_ONLY_COOKIES } from "../core/index.js";
import { verifyPkceS256 } from "../oauth/crypto.js";
import {
  DEFAULT_ASSERTION_TTL_SECONDS,
  MAX_ASSERTION_SCOPES,
  VERIFIED_SESSION_HEADER,
  attachVerifiedSessionHeader,
  extractVerifiedSessionToken,
  issueVerifiedMemberAssertionV2,
  toDualVerifyKeyring,
  verifyVerifiedMemberAssertion,
  type FederationSigningKeyring,
} from "./assertions.js";
import {
  buildFederationJwks,
  type Es256SigningKey,
  type Es256VerifyKey,
} from "./jwks.js";
import {
  DEFAULT_FEDERATION_SCOPES,
  DEFAULT_OIDC_AUTH_CODE_TTL_SECONDS,
  DEFAULT_OIDC_ID_TOKEN_TTL_SECONDS,
  buildOpenIdConfiguration,
  createD1FederationCodeStore,
  isValidFederationRedirectUri,
  matchesFederationRedirectUri,
  signFederationIdToken,
  type FederationCodeStore,
  type FederationIdTokenAlg,
} from "./oidc.js";

const NO_STORE_HEADERS: HeadersInit = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};
const PKCE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;
const SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9:._-]{1,64}$/;
const CONTROL_PATTERN = /[\u0000-\u001f\u007f]/;
const MAX_NONCE_LENGTH = 256;
const MAX_STATE_LENGTH = 512;
const MAX_RETURN_PATH_LENGTH = 2048;

const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface FederationAuthorizeErrorContext {
  request: Request;
  error: string;
  status: number;
  errorDescription?: string | undefined;
}

export interface FederationAuthorizeConsentContext {
  request: Request;
  /** Relative POST target for submitting the consent form. */
  authorizeAction: string;
  member: SessionMember;
  client: FederationOidcClient;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scopes: string[];
  state?: string | undefined;
  nonce?: string | undefined;
}

export interface FederationOidcClient {
  clientId: string;
  redirectUris: readonly string[];
  allowedScopes?: readonly string[] | undefined;
  /** Audience placed in the issued `access_token` assertion (defaults to `clientId`). */
  audience?: string | undefined;
  /** ID token signing algorithm (defaults to `"ML-DSA-65"`). */
  idTokenAlg?: FederationIdTokenAlg | undefined;
  /** Require verified email to authorize or exchange tokens (defaults to `true`). */
  requireEmailVerified?: boolean | undefined;
}

export interface FederationIdpHandlerOptions {
  issuer: string;
  keyring: FederationSigningKeyring;
  allowedAudiences: readonly string[];
  clients?: readonly FederationOidcClient[] | undefined;
  es256SigningKey?: Es256SigningKey | undefined;
  es256VerifyKeys?: readonly Es256VerifyKey[] | undefined;
  /** Optional custom authorization endpoint URL (defaults to `${endpointBase}${prefix}/authorize`). */
  authorizationEndpoint?: string | undefined;
  /** Optional relative POST action override for the consent form. */
  authorizeAction?: string | undefined;
  /** Relative login path for unauthenticated `GET /authorize` redirects. Defaults to `/login`. */
  loginPath?: string | undefined;
  /** Query parameter name carrying the sanitized return path on login redirects. Defaults to `next`. */
  returnToParam?: string | undefined;
  /** Optional relative consent page path for authenticated `GET /authorize` redirects. */
  consentPath?: string | undefined;
  /** Optional callback to render a custom consent page response for `GET /authorize`. */
  renderConsent?:
    | ((ctx: FederationAuthorizeConsentContext) => Response | Promise<Response>)
    | undefined;
  /** Optional callback to render a custom inline error response for `GET /authorize`. */
  renderError?:
    | ((ctx: FederationAuthorizeErrorContext) => Response | Promise<Response>)
    | undefined;
  routePrefix?: string | undefined;
  jwksPath?: string | undefined;
  jwksCacheMaxAgeSeconds?: number | undefined;
  assertionTtlSeconds?: number | undefined;
  authCodeTtlSeconds?: number | undefined;
  idTokenTtlSeconds?: number | undefined;
  requireEmailVerifiedForAssertions?: boolean | undefined;
  allowV1OnUserInfo?: boolean | undefined;
  scopesSupported?: readonly string[] | undefined;
  sessionCookieName?: string | undefined;
  maxJsonBytes?: number | undefined;
  rateLimitFailClosed?: boolean | undefined;
  codeStore?: FederationCodeStore | undefined;
  now?: (() => Date) | undefined;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function validateRelativePath(path: string, name: string): string {
  if (
    !path ||
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.startsWith("/\\") ||
    path.includes("#") ||
    /[\s\u0000-\u001f\u007f\\]/.test(path)
  ) {
    throw new Error(`${name} must be a safe relative path starting with /`);
  }
  const base = "https://example.invalid";
  const parsed = new URL(path, base);
  if (parsed.origin !== base) {
    throw new Error(`${name} must not change origin`);
  }
  return path;
}

function sanitizeReturnPath(url: URL, maxLength: number = MAX_RETURN_PATH_LENGTH): string | null {
  const candidate = `${url.pathname}${url.search}`;
  if (
    candidate.length === 0 ||
    candidate.length > maxLength ||
    !candidate.startsWith("/") ||
    candidate.startsWith("//") ||
    candidate.startsWith("/\\") ||
    /[\u0000-\u001f\u007f\\]/.test(candidate)
  ) {
    return null;
  }
  return candidate;
}

function formActionDirectiveForRedirect(redirectUri: string): string {
  try {
    const parsed = new URL(redirectUri);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return `form-action 'self' ${parsed.origin}`;
    }
  } catch {
    // Fall through to self-only.
  }
  return "form-action 'self'";
}

function ensureNoStoreHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store");
  headers.set("Pragma", "no-cache");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function buildCallbackUrlString(
  redirectUri: string,
  params: Record<string, string | undefined>,
): string {
  const callback = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) callback.searchParams.set(key, value);
  }
  return callback.toString();
}

function buildCallbackRedirect(
  redirectUri: string,
  params: Record<string, string | undefined>,
): Response {
  return new Response(null, {
    status: 302,
    headers: {
      Location: buildCallbackUrlString(redirectUri, params),
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function wantsHtml(request: Request): boolean {
  const accept = request.headers.get("Accept")?.toLowerCase() ?? "";
  return accept.includes("text/html");
}

async function buildInlineAuthorizeError(
  request: Request,
  error: string,
  status: number,
  errorDescription: string | undefined,
  renderError: FederationIdpHandlerOptions["renderError"],
): Promise<Response> {
  if (renderError) {
    const custom = await renderError({ request, error, status, errorDescription });
    return ensureNoStoreHeaders(custom);
  }
  if (wantsHtml(request)) {
    const detail = errorDescription ? `<p>${escapeHtml(errorDescription)}</p>` : "";
    const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorization Error</title></head>
<body>
  <main>
    <h1>Authorization error</h1>
    <p>Error code: <code>${escapeHtml(error)}</code></p>
    ${detail}
  </main>
</body>
</html>`;
    return new Response(html, {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
        Pragma: "no-cache",
      },
    });
  }
  return jsonResponse(
    {
      error,
      ...(errorDescription ? { error_description: errorDescription } : {}),
    },
    status,
    NO_STORE_HEADERS,
  );
}

function renderDefaultFederationConsentHtml(ctx: FederationAuthorizeConsentContext): Response {
  const scopeItems = ctx.scopes.map((scope) => `<li><code>${escapeHtml(scope)}</code></li>`).join("");
  const stateInput =
    ctx.state !== undefined
      ? `<input type="hidden" name="state" value="${escapeHtml(ctx.state)}">`
      : "";
  const nonceInput =
    ctx.nonce !== undefined
      ? `<input type="hidden" name="nonce" value="${escapeHtml(ctx.nonce)}">`
      : "";
  const formActionCsp = formActionDirectiveForRedirect(ctx.redirectUri);
  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize Sign-In</title></head>
<body>
  <main>
    <h1>Authorize ${escapeHtml(ctx.client.clientId)}</h1>
    <p>Review the requested sign-in scopes before continuing.</p>
    <dl>
      <dt>Client ID</dt><dd><code>${escapeHtml(ctx.client.clientId)}</code></dd>
      <dt>Account</dt><dd>${escapeHtml(ctx.member.email)}</dd>
      <dt>Redirect URI</dt><dd><code>${escapeHtml(ctx.redirectUri)}</code></dd>
    </dl>
    <h2>Requested scopes</h2>
    <ul>${scopeItems}</ul>
    <form method="post" action="${escapeHtml(ctx.authorizeAction)}">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="response_mode" value="redirect">
      <input type="hidden" name="client_id" value="${escapeHtml(ctx.client.clientId)}">
      <input type="hidden" name="redirect_uri" value="${escapeHtml(ctx.redirectUri)}">
      <input type="hidden" name="code_challenge" value="${escapeHtml(ctx.codeChallenge)}">
      <input type="hidden" name="code_challenge_method" value="S256">
      <input type="hidden" name="scope" value="${escapeHtml(ctx.scopes.join(" "))}">
      ${stateInput}
      ${nonceInput}
      <button type="submit" name="decision" value="approve">Approve</button>
      <button type="submit" name="decision" value="deny">Deny</button>
    </form>
  </main>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": `default-src 'none'; ${formActionCsp}; frame-ancestors 'none'; base-uri 'none'`,
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "same-origin",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
    },
  });
}

function parseRawScopeTokens(raw: unknown): { ok: true; scopes: string[] } | { ok: false } {
  let parts: string[];
  if (typeof raw === "string") {
    parts = raw.trim().split(/\s+/).filter(Boolean);
  } else if (Array.isArray(raw)) {
    parts = [];
    for (const item of raw) {
      if (typeof item !== "string") return { ok: false };
      parts.push(item);
    }
  } else {
    return { ok: false };
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of parts) {
    if (!SCOPE_TOKEN_PATTERN.test(part)) return { ok: false };
    if (!seen.has(part)) {
      seen.add(part);
      out.push(part);
    }
  }
  return { ok: true, scopes: out };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseScopeList(raw: unknown): string[] {
  if (typeof raw === "string") {
    return Array.from(
      new Set(
        raw
          .trim()
          .split(/\s+/)
          .filter((s) => s.length > 0 && SCOPE_TOKEN_PATTERN.test(s)),
      ),
    );
  }
  if (Array.isArray(raw)) {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const item of raw) {
      if (typeof item !== "string" || !SCOPE_TOKEN_PATTERN.test(item)) continue;
      if (!seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
    return out;
  }
  return [];
}

async function readFormOrJson(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; fields: Record<string, unknown> } | { ok: false }> {
  const ct = request.headers.get("Content-Type")?.toLowerCase() ?? "";
  if (ct.includes("application/x-www-form-urlencoded")) {
    const bytes = await readBodyCapped(request, maxBytes);
    if (!bytes) return { ok: false };
    try {
      const params = new URLSearchParams(textDecoder.decode(bytes));
      const fields: Record<string, unknown> = {};
      for (const [k, v] of params.entries()) {
        fields[k] = v;
      }
      return { ok: true, fields };
    } catch {
      return { ok: false };
    }
  }
  const parsed = await readJsonBodyCapped(request, maxBytes);
  if (!parsed.ok || !isPlainObject(parsed.data)) return { ok: false };
  return { ok: true, fields: parsed.data };
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return value.slice(0, end);
}

export function createFederationIdpHandlers(options: FederationIdpHandlerOptions) {
  const issuer = options.issuer.trim();
  if (!issuer || /[\s\u0000-\u001f\u007f]/.test(issuer)) {
    throw new Error("Federation issuer must be non-empty and contain no whitespace or control characters");
  }
  const endpointBase = trimTrailingSlashes(issuer);
  if (!endpointBase) {
    throw new Error("Federation issuer must contain a valid base URL");
  }
  if (!options.allowedAudiences || options.allowedAudiences.length === 0) {
    throw new Error("Federation allowedAudiences must be non-empty");
  }

  const allowedAudienceSet = new Set(options.allowedAudiences);
  const clientMap = new Map<string, FederationOidcClient>();
  for (const client of options.clients ?? []) {
    if (!client.clientId || client.clientId.trim() !== client.clientId) {
      throw new Error("Invalid OIDC federation clientId");
    }
    if (clientMap.has(client.clientId)) {
      throw new Error(`Duplicate OIDC federation clientId "${client.clientId}"`);
    }
    if (client.redirectUris.length === 0) {
      throw new Error(`Client "${client.clientId}" must define at least one redirectUri`);
    }
    for (const uri of client.redirectUris) {
      if (!isValidFederationRedirectUri(uri)) {
        throw new Error(`Client "${client.clientId}" contains invalid redirectUri "${uri}"`);
      }
    }
    if (client.idTokenAlg === "ES256") {
      if (!options.es256SigningKey) {
        throw new Error(`Client "${client.clientId}" requests ES256 without es256SigningKey`);
      }
      if (!options.es256VerifyKeys?.some((k) => k.kid === options.es256SigningKey!.kid)) {
        throw new Error(
          `Client "${client.clientId}" ES256 signing kid "${options.es256SigningKey.kid}" is missing from es256VerifyKeys`,
        );
      }
    }
    clientMap.set(client.clientId, client);
  }

  let issuerBasePath = "";
  try {
    const parsedIssuer = new URL(issuer);
    const trimmedPath = trimTrailingSlashes(parsedIssuer.pathname);
    if (trimmedPath.startsWith("//")) {
      throw new Error("Federation issuer pathname must not start with //");
    }
    issuerBasePath = trimmedPath === "/" ? "" : trimmedPath;
  } catch (err) {
    if (err instanceof Error && err.message.includes("must not start with //")) {
      throw err;
    }
    issuerBasePath = "";
  }
  const prefix = trimTrailingSlashes(options.routePrefix ?? "/api/federation");
  const normalizedPrefix = prefix && !prefix.startsWith("/") ? `/${prefix}` : prefix;
  const authorizeAction = validateRelativePath(
    options.authorizeAction ?? `${issuerBasePath}${normalizedPrefix}/authorize`,
    "authorizeAction",
  );
  const loginPath = validateRelativePath(options.loginPath ?? "/login", "loginPath");
  const returnToParam = options.returnToParam ?? "next";
  if (!returnToParam || /[\s\u0000-\u001f\u007f=&?#]/.test(returnToParam)) {
    throw new Error("returnToParam must be a safe query parameter name");
  }
  const consentPath =
    options.consentPath !== undefined
      ? validateRelativePath(options.consentPath, "consentPath")
      : undefined;
  const jwksPath = options.jwksPath ?? "/.well-known/jwks.json";
  const jwksCacheMaxAge = options.jwksCacheMaxAgeSeconds ?? 300;
  const assertionTtl = options.assertionTtlSeconds ?? DEFAULT_ASSERTION_TTL_SECONDS;
  const authCodeTtl = options.authCodeTtlSeconds ?? DEFAULT_OIDC_AUTH_CODE_TTL_SECONDS;
  const idTokenTtl = options.idTokenTtlSeconds ?? DEFAULT_OIDC_ID_TOKEN_TTL_SECONDS;
  const requireEmailVerifiedForAssertions = options.requireEmailVerifiedForAssertions ?? true;
  const allowV1OnUserInfo = options.allowV1OnUserInfo ?? false;
  const scopesSupported = options.scopesSupported ?? DEFAULT_FEDERATION_SCOPES;
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const maxJsonBytes = options.maxJsonBytes ?? MAX_AUTH_JSON_BYTES;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const getNow = options.now ?? (() => new Date());

  const userInfoAudiences = Array.from(
    new Set([
      ...options.allowedAudiences,
      ...Array.from(clientMap.values()).map((c) => c.audience ?? c.clientId),
    ]),
  );

  const signingAlgs: FederationIdTokenAlg[] = options.es256SigningKey
    ? ["ML-DSA-65", "ES256"]
    : ["ML-DSA-65"];

  function getCodeStore(env: D1AuthEnv): FederationCodeStore {
    return options.codeStore ?? createD1FederationCodeStore(env.DB);
  }

  async function checkRateLimit(
    request: Request,
    env: D1AuthEnv,
    suffix: string,
  ): Promise<Response | null> {
    const limited = await isRateLimited(
      env.AUTH_RATE_LIMIT,
      buildRateLimitKey(request, `${prefix}${suffix}`),
      { failClosed: rateLimitFailClosed },
    );
    if (limited) {
      return jsonResponse({ error: "rate_limited" }, 429, { "Retry-After": "60" });
    }
    return null;
  }

  async function guardMutation(
    request: Request,
    env: D1AuthEnv,
    suffix: string,
  ): Promise<Response | null> {
    if (!checkSameOriginCsrf(request)) {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    return await checkRateLimit(request, env, suffix);
  }

  /**
   * `POST <prefix>/assertion`: exchanges the caller's host-only `cs_session`
   * cookie for a short-lived, audience-scoped `ML-DSA-65` (`v2`) assertion.
   */
  async function handleIssueAssertion(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/assertion");
    if (blocked) return blocked;

    const now = getNow();
    const member = await readSessionMember(env.DB, request, {
      now,
      cookieName: sessionCookieName,
    });
    if (!member) {
      return jsonResponse({ error: "unauthorized" }, 401, NO_STORE_HEADERS);
    }

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }

    const audience = typeof body.data["audience"] === "string" ? body.data["audience"] : "";
    if (!allowedAudienceSet.has(audience)) {
      return jsonResponse({ error: "audience_not_allowed" }, 403, NO_STORE_HEADERS);
    }

    const emailVerified = member.email_verified_at !== null;
    if (requireEmailVerifiedForAssertions && !emailVerified) {
      return jsonResponse({ error: "email_not_verified" }, 403, NO_STORE_HEADERS);
    }

    const includeEmail = body.data["include_email"] === true;
    const includeProfile = body.data["include_profile"] === true;
    const requestedScopes =
      body.data["scopes"] !== undefined ? parseScopeList(body.data["scopes"]) : undefined;
    if (
      requestedScopes &&
      (requestedScopes.length > MAX_ASSERTION_SCOPES ||
        !requestedScopes.every((s) => scopesSupported.includes(s)))
    ) {
      return jsonResponse({ error: "invalid_scope" }, 400, NO_STORE_HEADERS);
    }

    const nowSeconds = Math.floor(now.getTime() / 1000);
    const token = await issueVerifiedMemberAssertionV2(
      {
        sub: member.id,
        iss: issuer,
        aud: audience,
        emailVerified,
        ...(includeEmail ? { email: member.email } : {}),
        ...(includeProfile && member.display_name ? { displayName: member.display_name } : {}),
        ...(requestedScopes && requestedScopes.length > 0 ? { scopes: requestedScopes } : {}),
      },
      { kid: options.keyring.active.kid, privateKey: options.keyring.active.privateKey },
      {
        nowSeconds,
        ttlSeconds: assertionTtl,
        requireEmailVerified: requireEmailVerifiedForAssertions,
      },
    );

    const headers = attachVerifiedSessionHeader(
      new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        Pragma: "no-cache",
      }),
      token,
    );
    return new Response(
      JSON.stringify({
        token,
        header: VERIFIED_SESSION_HEADER,
        version: "v2",
        algorithm: "ML-DSA-65",
        kid: options.keyring.active.kid,
        iss: issuer,
        aud: audience,
        sub: member.id,
        email_verified: emailVerified,
        expires_in: assertionTtl,
      }),
      { status: 200, headers },
    );
  }

  /** `GET /.well-known/openid-configuration` */
  function handleOpenIdConfiguration(): Response {
    const normalizedJwksPath = jwksPath.startsWith("/") ? jwksPath : `/${jwksPath}`;
    const doc = buildOpenIdConfiguration({
      issuer,
      authorizationEndpoint: options.authorizationEndpoint ?? `${endpointBase}${prefix}/authorize`,
      tokenEndpoint: `${endpointBase}${prefix}/token`,
      jwksUri: `${endpointBase}${normalizedJwksPath}`,
      userinfoEndpoint: `${endpointBase}${prefix}/userinfo`,
      signingAlgs,
      scopesSupported,
    });
    return jsonResponse(doc, 200, { "Cache-Control": "public, max-age=300" });
  }

  /** `GET /.well-known/jwks.json` */
  async function handleJwks(): Promise<Response> {
    const doc = await buildFederationJwks({
      mlDsa65Keys: options.keyring.verifyKeys,
      es256Keys: options.es256VerifyKeys,
    });
    return jsonResponse(doc, 200, {
      "Cache-Control": `public, max-age=${jwksCacheMaxAge}`,
    });
  }

  /**
   * Browser-facing `GET <prefix>/authorize` handler for minimal OIDC
   * federation clients. Strictly validates `client_id` and `redirect_uri`
   * before redirecting anywhere, redirects unauthenticated callers to
   * `loginPath`, and renders/delegates explicit consent.
   */
  async function handleAuthorizeGet(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/authorize");
    if (limited) return limited;

    const url = new URL(request.url);
    const params = url.searchParams;
    const clientId = params.get("client_id")?.trim() ?? "";
    const client = clientMap.get(clientId);
    if (!client) {
      return await buildInlineAuthorizeError(
        request,
        "invalid_client",
        400,
        "Unknown or missing client_id",
        options.renderError,
      );
    }

    const redirectUri = params.get("redirect_uri")?.trim() ?? "";
    if (!redirectUri || !matchesFederationRedirectUri(redirectUri, client.redirectUris)) {
      return await buildInlineAuthorizeError(
        request,
        "invalid_redirect_uri",
        400,
        "Invalid or unregistered redirect_uri",
        options.renderError,
      );
    }

    // Validate state before any error redirect so malformed state is never echoed.
    const rawState = params.get("state");
    if (rawState !== null) {
      if (rawState.length === 0 || rawState.length > MAX_STATE_LENGTH || CONTROL_PATTERN.test(rawState)) {
        return buildCallbackRedirect(redirectUri, { error: "invalid_request" });
      }
    }
    const state = rawState ?? undefined;

    const responseType = params.get("response_type");
    if (!responseType) {
      return buildCallbackRedirect(redirectUri, { error: "invalid_request", state });
    }
    if (responseType !== "code") {
      return buildCallbackRedirect(redirectUri, { error: "unsupported_response_type", state });
    }

    const codeChallenge = params.get("code_challenge")?.trim() ?? "";
    const codeChallengeMethod = params.get("code_challenge_method")?.trim() ?? "";
    if (codeChallengeMethod !== "S256" || !PKCE_CHALLENGE_PATTERN.test(codeChallenge)) {
      return buildCallbackRedirect(redirectUri, { error: "invalid_request", state });
    }

    const rawScope = params.get("scope");
    const parsedScopes = rawScope !== null ? parseRawScopeTokens(rawScope) : { ok: false as const };
    const allowedScopes = new Set(client.allowedScopes ?? scopesSupported);
    if (
      !parsedScopes.ok ||
      parsedScopes.scopes.length === 0 ||
      parsedScopes.scopes.length > MAX_ASSERTION_SCOPES ||
      !parsedScopes.scopes.includes("openid") ||
      !parsedScopes.scopes.every((s) => allowedScopes.has(s))
    ) {
      return buildCallbackRedirect(redirectUri, { error: "invalid_scope", state });
    }

    const rawNonce = params.get("nonce");
    let nonce: string | undefined;
    if (rawNonce !== null) {
      if (
        rawNonce.length === 0 ||
        rawNonce.length > MAX_NONCE_LENGTH ||
        CONTROL_PATTERN.test(rawNonce)
      ) {
        return buildCallbackRedirect(redirectUri, { error: "invalid_request", state });
      }
      nonce = rawNonce;
    }

    const now = getNow();
    const member = await readSessionMember(env.DB, request, {
      now,
      cookieName: sessionCookieName,
    });
    if (!member) {
      const returnPath = sanitizeReturnPath(url);
      if (!returnPath) {
        return await buildInlineAuthorizeError(
          request,
          "invalid_request",
          400,
          "Authorization URL exceeds maximum length",
          options.renderError,
        );
      }
      const loginUrl = new URL(loginPath, url.origin);
      loginUrl.searchParams.set(returnToParam, returnPath);
      return new Response(null, {
        status: 302,
        headers: {
          Location: `${loginUrl.pathname}${loginUrl.search}`,
          "Cache-Control": "no-store",
          Pragma: "no-cache",
        },
      });
    }

    if (client.requireEmailVerified !== false && member.email_verified_at === null) {
      return await buildInlineAuthorizeError(
        request,
        "email_not_verified",
        403,
        "Verify your email address before authorizing this client",
        options.renderError,
      );
    }

    const consentCtx: FederationAuthorizeConsentContext = {
      request,
      authorizeAction,
      member,
      client,
      redirectUri,
      codeChallenge,
      codeChallengeMethod: "S256",
      scopes: parsedScopes.scopes,
      state,
      nonce,
    };

    if (options.renderConsent) {
      const rendered = await options.renderConsent(consentCtx);
      return ensureNoStoreHeaders(rendered);
    }

    if (consentPath) {
      const consentUrl = new URL(consentPath, url.origin);
      consentUrl.searchParams.set("response_type", "code");
      consentUrl.searchParams.set("client_id", client.clientId);
      consentUrl.searchParams.set("redirect_uri", redirectUri);
      consentUrl.searchParams.set("code_challenge", codeChallenge);
      consentUrl.searchParams.set("code_challenge_method", "S256");
      consentUrl.searchParams.set("scope", parsedScopes.scopes.join(" "));
      if (state !== undefined) consentUrl.searchParams.set("state", state);
      if (nonce !== undefined) consentUrl.searchParams.set("nonce", nonce);
      return new Response(null, {
        status: 302,
        headers: {
          Location: `${consentUrl.pathname}${consentUrl.search}`,
          "Cache-Control": "no-store",
          Pragma: "no-cache",
        },
      });
    }

    return renderDefaultFederationConsentHtml(consentCtx);
  }

  /**
   * `POST <prefix>/authorize`: creates a single-use PKCE `S256` authorization
   * code for a registered OIDC client from the caller's host-only `cs_session`.
   * Supports both CSRF-protected HTML form `302` redirects and JSON SPA calls.
   */
  async function handleAuthorize(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/authorize");
    if (blocked) return blocked;

    const now = getNow();
    const member = await readSessionMember(env.DB, request, {
      now,
      cookieName: sessionCookieName,
    });
    if (!member) {
      return jsonResponse({ error: "unauthorized" }, 401, NO_STORE_HEADERS);
    }

    const ct = request.headers.get("Content-Type")?.toLowerCase() ?? "";
    const isForm = ct.includes("application/x-www-form-urlencoded");
    const parsed = await readFormOrJson(request, maxJsonBytes);
    if (!parsed.ok) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }
    const f = parsed.fields;

    const rawResponseMode = f["response_mode"];
    if (
      rawResponseMode !== undefined &&
      rawResponseMode !== "json" &&
      rawResponseMode !== "redirect"
    ) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }
    const redirectMode = rawResponseMode === "redirect" || (rawResponseMode !== "json" && isForm);

    const clientId = typeof f["client_id"] === "string" ? f["client_id"].trim() : "";
    const client = clientMap.get(clientId);
    if (!client) {
      return jsonResponse({ error: "invalid_client" }, 400, NO_STORE_HEADERS);
    }

    const redirectUri = typeof f["redirect_uri"] === "string" ? f["redirect_uri"].trim() : "";
    if (!matchesFederationRedirectUri(redirectUri, client.redirectUris)) {
      return jsonResponse({ error: "invalid_redirect_uri" }, 400, NO_STORE_HEADERS);
    }

    let state: string | undefined;
    if (f["state"] !== undefined) {
      const rawState = f["state"];
      if (
        typeof rawState !== "string" ||
        rawState.length > MAX_STATE_LENGTH ||
        CONTROL_PATTERN.test(rawState)
      ) {
        return redirectMode
          ? buildCallbackRedirect(redirectUri, { error: "invalid_request" })
          : jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
      }
      state = rawState;
    }

    const decision = f["decision"];
    if (decision === "deny") {
      if (redirectMode) {
        return buildCallbackRedirect(redirectUri, { error: "access_denied", state });
      }
      const callbackUrl = buildCallbackUrlString(redirectUri, { error: "access_denied", state });
      return jsonResponse(
        {
          error: "access_denied",
          redirect_uri: redirectUri,
          callback_url: callbackUrl,
          ...(state !== undefined ? { state } : {}),
        },
        403,
        NO_STORE_HEADERS,
      );
    }
    if (decision !== undefined && decision !== "approve") {
      return redirectMode
        ? buildCallbackRedirect(redirectUri, { error: "invalid_request", state })
        : jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }

    const responseType = f["response_type"];
    if (responseType !== undefined && responseType !== "code") {
      return redirectMode
        ? buildCallbackRedirect(redirectUri, { error: "unsupported_response_type", state })
        : jsonResponse({ error: "unsupported_response_type" }, 400, NO_STORE_HEADERS);
    }

    const codeChallenge = typeof f["code_challenge"] === "string" ? f["code_challenge"].trim() : "";
    const codeChallengeMethod =
      typeof f["code_challenge_method"] === "string" ? f["code_challenge_method"].trim() : "";
    if (codeChallengeMethod !== "S256" || !PKCE_CHALLENGE_PATTERN.test(codeChallenge)) {
      return redirectMode
        ? buildCallbackRedirect(redirectUri, { error: "invalid_request", state })
        : jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }

    const rawScopeInput = f["scope"] ?? f["scopes"];
    const parsedScopes = parseRawScopeTokens(rawScopeInput);
    const allowedScopes = new Set(client.allowedScopes ?? scopesSupported);
    if (
      !parsedScopes.ok ||
      parsedScopes.scopes.length === 0 ||
      parsedScopes.scopes.length > MAX_ASSERTION_SCOPES ||
      !parsedScopes.scopes.includes("openid") ||
      !parsedScopes.scopes.every((s) => allowedScopes.has(s))
    ) {
      return redirectMode
        ? buildCallbackRedirect(redirectUri, { error: "invalid_scope", state })
        : jsonResponse({ error: "invalid_scope" }, 400, NO_STORE_HEADERS);
    }
    const requestedScopes = parsedScopes.scopes;

    if (client.requireEmailVerified !== false && member.email_verified_at === null) {
      return jsonResponse({ error: "email_not_verified" }, 403, NO_STORE_HEADERS);
    }

    let nonce: string | null = null;
    if (f["nonce"] !== undefined) {
      const rawNonce = f["nonce"];
      if (
        typeof rawNonce !== "string" ||
        rawNonce.length === 0 ||
        rawNonce.length > MAX_NONCE_LENGTH ||
        CONTROL_PATTERN.test(rawNonce)
      ) {
        return redirectMode
          ? buildCallbackRedirect(redirectUri, { error: "invalid_request", state })
          : jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
      }
      nonce = rawNonce;
    }

    const sessionRow = await env.DB.prepare(
      "SELECT created_at FROM member_sessions WHERE token_hash = ?",
    )
      .bind(member.token_hash)
      .first<{ created_at: string }>();
    const parsedSessionMs = sessionRow ? Date.parse(sessionRow.created_at) : Number.NaN;
    const authTime = Number.isFinite(parsedSessionMs)
      ? Math.floor(parsedSessionMs / 1000)
      : Math.floor(now.getTime() / 1000);

    const rawCode = generateOpaqueToken(32);
    const codeHash = await sha256Hex(rawCode);
    const expiresAt = new Date(now.getTime() + authCodeTtl * 1000).toISOString();
    await getCodeStore(env).saveCode({
      codeHash,
      memberId: member.id,
      clientId: client.clientId,
      redirectUri,
      codeChallenge,
      scopes: requestedScopes,
      nonce,
      authTime,
      expiresAt,
      createdAt: now.toISOString(),
    });

    if (redirectMode) {
      return buildCallbackRedirect(redirectUri, { code: rawCode, state });
    }

    const callbackUrl = buildCallbackUrlString(redirectUri, { code: rawCode, state });
    return jsonResponse(
      {
        code: rawCode,
        ...(state !== undefined ? { state } : {}),
        redirect_uri: redirectUri,
        callback_url: callbackUrl,
        scope: requestedScopes.join(" "),
        expires_in: authCodeTtl,
      },
      200,
      NO_STORE_HEADERS,
    );
  }

  /**
   * `POST <prefix>/token`: atomically exchanges a single-use PKCE `S256`
   * authorization code for a `v2` (`ML-DSA-65`) access assertion and an OIDC
   * `id_token` (`ML-DSA-65` by default, or `ES256` if configured per client).
   */
  async function handleToken(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/token");
    if (limited) return limited;

    const parsed = await readFormOrJson(request, maxJsonBytes);
    if (!parsed.ok) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }

    const f = parsed.fields;
    if (f["grant_type"] !== "authorization_code") {
      return jsonResponse({ error: "unsupported_grant_type" }, 400, NO_STORE_HEADERS);
    }

    const clientId = typeof f["client_id"] === "string" ? f["client_id"] : "";
    const code = typeof f["code"] === "string" ? f["code"] : "";
    const redirectUri = typeof f["redirect_uri"] === "string" ? f["redirect_uri"] : "";
    const codeVerifier = typeof f["code_verifier"] === "string" ? f["code_verifier"] : "";

    const client = clientMap.get(clientId);
    if (!client || !code || !redirectUri || !codeVerifier) {
      return jsonResponse({ error: "invalid_grant" }, 400, NO_STORE_HEADERS);
    }

    const now = getNow();
    const record = await getCodeStore(env).consumeCode(code, client.clientId, now);
    if (!record) {
      return jsonResponse({ error: "invalid_grant" }, 400, NO_STORE_HEADERS);
    }
    if (record.redirectUri !== redirectUri) {
      return jsonResponse({ error: "invalid_grant" }, 400, NO_STORE_HEADERS);
    }
    const pkceOk = await verifyPkceS256(codeVerifier, record.codeChallenge);
    if (!pkceOk) {
      return jsonResponse({ error: "invalid_grant" }, 400, NO_STORE_HEADERS);
    }

    const member = await env.DB.prepare("SELECT * FROM community_members WHERE id = ?")
      .bind(record.memberId)
      .first<MemberRow>();
    if (!member) {
      return jsonResponse({ error: "invalid_grant" }, 400, NO_STORE_HEADERS);
    }

    const emailVerified = member.email_verified_at !== null;
    if (client.requireEmailVerified !== false && !emailVerified) {
      return jsonResponse({ error: "invalid_grant" }, 400, NO_STORE_HEADERS);
    }

    const nowSeconds = Math.floor(now.getTime() / 1000);
    const hasEmailScope = record.scopes.includes("email");
    const hasProfileScope = record.scopes.includes("profile");
    const targetAud = client.audience ?? client.clientId;

    const accessToken = await issueVerifiedMemberAssertionV2(
      {
        sub: member.id,
        iss: issuer,
        aud: targetAud,
        emailVerified,
        scopes: record.scopes,
        ...(hasEmailScope ? { email: member.email } : {}),
        ...(hasProfileScope && member.display_name ? { displayName: member.display_name } : {}),
      },
      { kid: options.keyring.active.kid, privateKey: options.keyring.active.privateKey },
      {
        nowSeconds,
        ttlSeconds: assertionTtl,
        requireEmailVerified: client.requireEmailVerified !== false,
      },
    );

    const idTokenAlg = client.idTokenAlg ?? "ML-DSA-65";
    const idToken = await signFederationIdToken(
      {
        iss: issuer,
        sub: member.id,
        aud: client.clientId,
        auth_time: record.authTime,
        email_verified: emailVerified,
        ...(record.nonce ? { nonce: record.nonce } : {}),
        ...(hasEmailScope ? { email: member.email } : {}),
        ...(hasProfileScope && member.display_name ? { name: member.display_name } : {}),
      },
      idTokenAlg === "ES256"
        ? {
            alg: "ES256",
            kid: options.es256SigningKey!.kid,
            privateKey: options.es256SigningKey!.privateKey,
          }
        : {
            alg: "ML-DSA-65",
            kid: options.keyring.active.kid,
            privateKey: options.keyring.active.privateKey,
          },
      {
        nowSeconds,
        ttlSeconds: idTokenTtl,
      },
    );

    return jsonResponse(
      {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: assertionTtl,
        id_token: idToken,
        scope: record.scopes.join(" "),
        verified_session_header: VERIFIED_SESSION_HEADER,
      },
      200,
      NO_STORE_HEADERS,
    );
  }

  /**
   * `GET <prefix>/userinfo`: returns scope-filtered member claims for a valid
   * `Bearer` or `X-CS-Verified-Session` assertion with the `openid` scope.
   */
  async function handleUserInfo(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/userinfo");
    if (limited) return limited;

    const token = extractVerifiedSessionToken(request, { acceptAuthorizationBearer: true });
    if (!token) {
      return jsonResponse({ error: "invalid_token" }, 401, {
        ...NO_STORE_HEADERS,
        "WWW-Authenticate": 'Bearer error="invalid_token"',
      });
    }

    const verified = await verifyVerifiedMemberAssertion(token, toDualVerifyKeyring(options.keyring), {
      expectedIss: issuer,
      expectedAud: userInfoAudiences,
      expectedScopes: ["openid"],
      allowV1: allowV1OnUserInfo,
      requireEmailVerified: false,
      nowSeconds: Math.floor(getNow().getTime() / 1000),
    });
    if (!verified.ok) {
      return jsonResponse({ error: "invalid_token" }, 401, {
        ...NO_STORE_HEADERS,
        "WWW-Authenticate": 'Bearer error="invalid_token"',
      });
    }

    const member = await env.DB.prepare("SELECT * FROM community_members WHERE id = ?")
      .bind(verified.claims.sub)
      .first<MemberRow>();
    if (!member) {
      return jsonResponse({ error: "invalid_token" }, 401, {
        ...NO_STORE_HEADERS,
        "WWW-Authenticate": 'Bearer error="invalid_token"',
      });
    }

    const tokenAudList = Array.isArray(verified.claims.aud)
      ? verified.claims.aud
      : [verified.claims.aud];
    const matchingClients = Array.from(clientMap.values()).filter((c) =>
      tokenAudList.includes(c.audience ?? c.clientId),
    );
    const matchesStandalone = tokenAudList.some((a) => allowedAudienceSet.has(a));
    const needsVerifiedEmail =
      matchingClients.length > 0 && matchesStandalone
        ? requireEmailVerifiedForAssertions ||
          matchingClients.some((c) => c.requireEmailVerified !== false)
        : matchingClients.length > 0
          ? matchingClients.some((c) => c.requireEmailVerified !== false)
          : requireEmailVerifiedForAssertions;
    if (needsVerifiedEmail && (!verified.claims.emailVerified || member.email_verified_at === null)) {
      return jsonResponse({ error: "invalid_token" }, 401, {
        ...NO_STORE_HEADERS,
        "WWW-Authenticate": 'Bearer error="invalid_token"',
      });
    }

    const scopes = new Set(verified.claims.scopes ?? []);
    const info: Record<string, unknown> = { sub: member.id };
    if (scopes.has("email")) {
      info["email"] = member.email;
      info["email_verified"] = member.email_verified_at !== null;
    }
    if (scopes.has("profile") && member.display_name) {
      info["name"] = member.display_name;
    }
    return jsonResponse(info, 200, NO_STORE_HEADERS);
  }

  return {
    handleIssueAssertion,
    handleOpenIdConfiguration,
    handleJwks,
    handleAuthorizeGet,
    handleAuthorize,
    handleToken,
    handleUserInfo,
  };
}
