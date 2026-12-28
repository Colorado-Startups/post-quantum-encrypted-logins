/**
 * Ready-to-mount Cloudflare Worker HTTP handlers for OAuth 2.1 PKCE/DCR
 * (RFC 7591 / RFC 8414 / RFC 9728 PRM), 1-time pairing-code linking across
 * all 20 AI apps, per-app 1-click revocation, and split-auth `/mcp` guards.
 */

import {
  buildRateLimitKey,
  checkSameOriginCsrf,
  isRateLimited,
  jsonResponse,
  MAX_AUTH_JSON_BYTES,
  readBodyCapped,
  readJsonBodyCapped,
  readSessionMember,
  type D1AuthEnv,
  type SessionMember,
} from "../cloudflare-d1/index.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import { isCimdClientId, normalizeResourceUrl, resourceMatches } from "./cimd.js";
import {
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
  buildWwwAuthenticateHeader,
  isValidOAuth21RedirectUri,
  matchesRegisteredRedirectUri,
  parseScopeString,
  validateRequestedScopes,
} from "./metadata.js";
import {
  DEFAULT_AI_CONNECTOR_SCOPES,
  listAiClients,
  resolveAiClientId,
} from "./registry.js";
import {
  createAuthorizationCode,
  createPairingCode,
  DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
  DEFAULT_AUTH_CODE_TTL_SECONDS,
  DEFAULT_MAX_DCR_CLIENTS,
  DEFAULT_PAIRING_CODE_TTL_SECONDS,
  DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
  exchangeAuthorizationCode,
  listMemberAiGrants,
  redeemPairingCode,
  refreshAiClientGrant,
  registerDcrClient,
  resolveOAuthClient,
  revokeMemberAiGrant,
  revokeTokenByValue,
  verifyAiConnectorAccessToken,
  type DcrClientRecord,
} from "./store.js";

const NO_STORE_HEADERS: HeadersInit = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

const PKCE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;
const CONTROL_PATTERN = /[\u0000-\u001f\u007f]/;
const MAX_STATE_LENGTH = 512;
const MAX_RETURN_PATH_LENGTH = 2048;

const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface AiAuthorizeErrorContext {
  request: Request;
  error: string;
  status: number;
  errorDescription?: string | undefined;
}

export interface AiAuthorizeConsentContext {
  request: Request;
  /** Relative POST target for submitting the consent form. */
  authorizeAction: string;
  member: SessionMember;
  client: DcrClientRecord;
  isCimd: boolean;
  clientHost: string | null;
  clientUri: string | null;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scopes: string[];
  resource: string;
  state?: string | undefined;
  aiClientId?: string | undefined;
}

export interface AiConnectorHandlerOptions {
  /** Authorization server issuer origin (for example, `https://auth.example.org`). */
  issuer: string;
  /** Canonical MCP resource URL (for example, `https://auth.example.org/mcp`). */
  resource: string;
  /** Optional display name in RFC 9728 metadata. */
  resourceName?: string | undefined;
  /** Optional docs URL in RFC 9728 metadata. */
  resourceDocumentation?: string | undefined;
  /** Optional custom authorization endpoint URL (defaults to `${issuer}${prefix}/authorize`). */
  authorizationEndpoint?: string | undefined;
  /** Relative login path for unauthenticated `GET /authorize` redirects. Defaults to `/login`. */
  loginPath?: string | undefined;
  /** Query parameter name carrying the sanitized return path on login redirects. Defaults to `next`. */
  returnToParam?: string | undefined;
  /** Optional relative consent page path for authenticated `GET /authorize` redirects. */
  consentPath?: string | undefined;
  /** Optional callback to render a custom consent page response for `GET /authorize`. */
  renderConsent?:
    | ((ctx: AiAuthorizeConsentContext) => Response | Promise<Response>)
    | undefined;
  /** Optional callback to render a custom inline error response for `GET /authorize`. */
  renderError?:
    | ((ctx: AiAuthorizeErrorContext) => Response | Promise<Response>)
    | undefined;
  /** Require verified email before authorizing codes in `GET`/`POST /authorize`. Defaults to `false`. */
  requireEmailVerified?: boolean | undefined;
  /** Optional custom fetch implementation for CIMD metadata resolution. */
  cimdFetch?: typeof fetch | undefined;
  /** Optional CIMD cache TTL in seconds. Defaults to `300`. */
  cimdCacheTtlSeconds?: number | undefined;
  /** Optional User-Agent header sent on CIMD fetches. */
  cimdUserAgent?: string | undefined;
  /** Route prefix for OAuth 2.1 endpoints. Defaults to `/api/ai-oauth`. */
  routePrefix?: string | undefined;
  /** Well-known path for RFC 9728 PRM. Defaults to `/.well-known/oauth-protected-resource`. */
  resourceMetadataPath?: string | undefined;
  /** Supported scopes. Defaults to `DEFAULT_AI_CONNECTOR_SCOPES`. */
  scopesSupported?: readonly string[] | undefined;
  /** Maximum DCR clients retained before LRU eviction. Defaults to 500. */
  maxDcrClients?: number | undefined;
  authCodeTtlSeconds?: number | undefined;
  pairingCodeTtlSeconds?: number | undefined;
  accessTokenTtlSeconds?: number | undefined;
  refreshTokenTtlSeconds?: number | undefined;
  sessionCookieName?: string | undefined;
  maxJsonBytes?: number | undefined;
  rateLimitFailClosed?: boolean | undefined;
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
    if (/^[a-z][a-z0-9+.-]{1,31}:$/.test(parsed.protocol)) {
      return `form-action 'self' ${parsed.protocol}`;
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

function buildCallbackRedirect(
  redirectUri: string,
  params: Record<string, string | undefined>,
): Response {
  const callback = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) callback.searchParams.set(key, value);
  }
  return new Response(null, {
    status: 302,
    headers: {
      Location: callback.toString(),
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
    },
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

function wantsHtml(request: Request): boolean {
  const accept = request.headers.get("Accept")?.toLowerCase() ?? "";
  return accept.includes("text/html");
}

async function buildInlineAuthorizeError(
  request: Request,
  error: string,
  status: number,
  errorDescription: string | undefined,
  renderError: AiConnectorHandlerOptions["renderError"],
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

function renderDefaultAiConsentHtml(ctx: AiAuthorizeConsentContext): Response {
  const scopeItems = ctx.scopes.map((scope) => `<li><code>${escapeHtml(scope)}</code></li>`).join("");
  const hostRow = ctx.clientHost
    ? `<dt>Host</dt><dd>${escapeHtml(ctx.clientHost)}</dd>`
    : "";
  const stateInput =
    ctx.state !== undefined
      ? `<input type="hidden" name="state" value="${escapeHtml(ctx.state)}">`
      : "";
  const aiClientInput =
    ctx.aiClientId !== undefined
      ? `<input type="hidden" name="ai_client_id" value="${escapeHtml(ctx.aiClientId)}">`
      : "";
  const formActionCsp = formActionDirectiveForRedirect(ctx.redirectUri);
  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize Access</title></head>
<body>
  <main>
    <h1>Authorize ${escapeHtml(ctx.client.clientName)}</h1>
    <p>Review the requested access before continuing.</p>
    <dl>
      <dt>Client</dt><dd>${escapeHtml(ctx.client.clientName)}</dd>
      <dt>Client ID</dt><dd><code>${escapeHtml(ctx.client.clientId)}</code></dd>
      ${hostRow}
      <dt>Account</dt><dd>${escapeHtml(ctx.member.email)}</dd>
      <dt>Resource</dt><dd><code>${escapeHtml(ctx.resource)}</code></dd>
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
      <input type="hidden" name="resource" value="${escapeHtml(ctx.resource)}">
      ${stateInput}
      ${aiClientInput}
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

function splitRawScopes(value: unknown): string[] {
  if (typeof value === "string") {
    return value.trim().split(/\s+/).filter(Boolean);
  }
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === "string");
  }
  return [];
}

function resolveDefaultAiScopes(allowedScopes: readonly string[]): string[] {
  const preferred = ["mcp:read", "mcp:tools"].filter((s) => allowedScopes.includes(s));
  return preferred.length > 0 ? preferred : [...allowedScopes];
}

function mapClientResolveStatus(code: string): number {
  return code === "client_capacity_exceeded" ? 503 : code === "cimd_fetch_failed" ? 502 : 400;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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

function parseScopesInput(value: unknown): string[] {
  if (typeof value === "string") return parseScopeString(value);
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === "string");
  }
  return [];
}

function extractBearerToken(request: Request): { present: boolean; token: string | null } {
  const header = request.headers.get("Authorization");
  if (header === null) return { present: false, token: null };
  const trimmed = header.trim();
  if (!/^Bearer\s+/i.test(trimmed)) return { present: true, token: null };
  const token = trimmed.replace(/^Bearer\s+/i, "").trim();
  return { present: true, token: token.length > 0 ? token : null };
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return value.slice(0, end);
}

export function createAiConnectorHandlers(options: AiConnectorHandlerOptions) {
  const issuer = trimTrailingSlashes(options.issuer);
  const canonicalResource = normalizeResourceUrl(options.resource) ?? options.resource;
  const prefix = trimTrailingSlashes(options.routePrefix ?? "/api/ai-oauth");
  const authorizeAction = `${prefix}/authorize`;
  const loginPath = validateRelativePath(options.loginPath ?? "/login", "loginPath");
  const returnToParam = options.returnToParam ?? "next";
  if (!returnToParam || /[\s\u0000-\u001f\u007f=&?#]/.test(returnToParam)) {
    throw new Error("returnToParam must be a safe query parameter name");
  }
  const consentPath =
    options.consentPath !== undefined
      ? validateRelativePath(options.consentPath, "consentPath")
      : undefined;
  const requireEmailVerified = options.requireEmailVerified ?? false;
  const resourceMetadataPath =
    options.resourceMetadataPath ?? "/.well-known/oauth-protected-resource";
  const resourceMetadataUrl = `${issuer}${resourceMetadataPath.startsWith("/") ? "" : "/"}${resourceMetadataPath}`;
  const scopesSupported = options.scopesSupported ?? DEFAULT_AI_CONNECTOR_SCOPES;
  const maxDcrClients = options.maxDcrClients ?? DEFAULT_MAX_DCR_CLIENTS;
  const authCodeTtl = options.authCodeTtlSeconds ?? DEFAULT_AUTH_CODE_TTL_SECONDS;
  const pairingCodeTtl = options.pairingCodeTtlSeconds ?? DEFAULT_PAIRING_CODE_TTL_SECONDS;
  const accessTokenTtl = options.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
  const refreshTokenTtl = options.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const maxJsonBytes = options.maxJsonBytes ?? MAX_AUTH_JSON_BYTES;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const getNow = options.now ?? (() => new Date());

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
      return jsonResponse({ error: "rate-limit" }, 429, { "Retry-After": "60" });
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

  function handleProtectedResourceMetadata(): Response {
    const doc = buildProtectedResourceMetadata({
      resource: options.resource,
      authorizationServers: [issuer],
      scopesSupported,
      resourceName: options.resourceName,
      resourceDocumentation: options.resourceDocumentation,
    });
    return jsonResponse(doc, 200, { "Cache-Control": "public, max-age=300" });
  }

  function handleAuthorizationServerMetadata(): Response {
    const doc = buildAuthorizationServerMetadata({
      issuer,
      authorizationEndpoint: options.authorizationEndpoint ?? `${issuer}${prefix}/authorize`,
      tokenEndpoint: `${issuer}${prefix}/token`,
      registrationEndpoint: `${issuer}${prefix}/register`,
      revocationEndpoint: `${issuer}${prefix}/revoke`,
      scopesSupported,
    });
    return jsonResponse(doc, 200, { "Cache-Control": "public, max-age=300" });
  }

  function handleListApps(): Response {
    return jsonResponse({ apps: listAiClients() }, 200, {
      "Cache-Control": "public, max-age=300",
    });
  }

  async function handleRegister(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/register");
    if (limited) return limited;

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid_client_metadata" }, 400);
    }

    const rawClientName = body.data["client_name"];
    if (rawClientName !== undefined && typeof rawClientName !== "string") {
      return jsonResponse({ error: "invalid_client_name" }, 400);
    }
    const clientName = rawClientName;
    const rawRedirects = body.data["redirect_uris"];
    const redirectUris = Array.isArray(rawRedirects)
      ? rawRedirects.filter((item): item is string => typeof item === "string")
      : [];
    const aiClientId =
      typeof body.data["ai_client_id"] === "string" ? body.data["ai_client_id"] : undefined;
    const scopeInput = body.data["scope"] ?? body.data["scopes"];
    const scopes = scopeInput !== undefined ? parseScopesInput(scopeInput) : undefined;

    const authMethod = body.data["token_endpoint_auth_method"];
    if (authMethod !== undefined && authMethod !== "none") {
      return jsonResponse(
        {
          error: "invalid_client_metadata",
          error_description: "Only public PKCE clients (token_endpoint_auth_method=none) are supported",
        },
        400,
      );
    }

    const result = await registerDcrClient(
      env.DB,
      {
        clientName,
        redirectUris,
        aiClientId,
        scopes,
      },
      {
        maxClients: maxDcrClients,
        allowedScopes: scopesSupported,
        now: getNow(),
      },
    );
    if (!result.ok) {
      const status = result.code === "client_capacity_exceeded" ? 503 : 400;
      return jsonResponse({ error: result.code }, status);
    }

    const c = result.client;
    return jsonResponse(
      {
        client_id: c.clientId,
        client_id_issued_at: Math.floor(Date.parse(c.createdAt) / 1000),
        client_name: c.clientName,
        ai_client_id: c.aiClientId,
        redirect_uris: c.redirectUris,
        scope: c.allowedScopes.join(" "),
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
      201,
      NO_STORE_HEADERS,
    );
  }

  /**
   * Browser-facing `GET <prefix>/authorize` handler: strictly validates
   * `client_id` and `redirect_uri` before redirecting anywhere, redirects
   * unauthenticated callers to `loginPath` with a sanitized return path, and
   * renders/delegates explicit consent for authenticated sessions.
   */
  async function handleAuthorizeGet(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/authorize");
    if (limited) return limited;

    const url = new URL(request.url);
    const params = url.searchParams;
    const clientId = params.get("client_id")?.trim() ?? "";
    const redirectUri = params.get("redirect_uri")?.trim() ?? "";
    const now = getNow();

    // 1. Validate client_id and redirect_uri presence before any redirect or outbound fetch.
    if (!clientId) {
      return await buildInlineAuthorizeError(
        request,
        "invalid_client",
        400,
        "Missing client_id parameter",
        options.renderError,
      );
    }
    if (!redirectUri) {
      return await buildInlineAuthorizeError(
        request,
        "invalid_redirect_uri",
        400,
        "Missing redirect_uri parameter",
        options.renderError,
      );
    }

    // For CIMD URLs, require an authenticated session before making any
    // outbound metadata fetch so anonymous callers cannot trigger fetches.
    let member: SessionMember | null = null;
    const isCimdRequest = isCimdClientId(clientId);
    if (isCimdRequest) {
      if (!isValidOAuth21RedirectUri(redirectUri)) {
        return await buildInlineAuthorizeError(
          request,
          "invalid_redirect_uri",
          400,
          "Invalid or unregistered redirect_uri",
          options.renderError,
        );
      }
      member = await readSessionMember(env.DB, request, {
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
    }

    const resolved = await resolveOAuthClient(env.DB, clientId, {
      allowedScopes: scopesSupported,
      maxClients: maxDcrClients,
      cacheTtlSeconds: options.cimdCacheTtlSeconds,
      fetchFn: options.cimdFetch,
      userAgent: options.cimdUserAgent,
      now,
    });
    if (!resolved.ok) {
      return await buildInlineAuthorizeError(
        request,
        resolved.code,
        mapClientResolveStatus(resolved.code),
        "Client could not be verified",
        options.renderError,
      );
    }

    // 2. Always validate redirect_uri against registered URIs before any callback redirect.
    if (!matchesRegisteredRedirectUri(redirectUri, resolved.client.redirectUris)) {
      return await buildInlineAuthorizeError(
        request,
        "invalid_redirect_uri",
        400,
        "Invalid or unregistered redirect_uri",
        options.renderError,
      );
    }

    // 3. Validate state first so malformed state is never echoed on error redirects.
    const rawState = params.get("state");
    if (rawState !== null) {
      if (rawState.length === 0 || rawState.length > MAX_STATE_LENGTH || CONTROL_PATTERN.test(rawState)) {
        return buildCallbackRedirect(redirectUri, { error: "invalid_request" });
      }
    }
    const state = rawState ?? undefined;

    // 4. Validate response_type.
    const responseType = params.get("response_type");
    if (!responseType) {
      return buildCallbackRedirect(redirectUri, { error: "invalid_request", state });
    }
    if (responseType !== "code") {
      return buildCallbackRedirect(redirectUri, { error: "unsupported_response_type", state });
    }

    // 5. Validate PKCE S256 challenge.
    const codeChallenge = params.get("code_challenge")?.trim() ?? "";
    const codeChallengeMethod = params.get("code_challenge_method")?.trim() ?? "";
    if (codeChallengeMethod !== "S256" || !PKCE_CHALLENGE_PATTERN.test(codeChallenge)) {
      return buildCallbackRedirect(redirectUri, { error: "invalid_request", state });
    }

    // 6. Validate requested scopes strictly (defaulting when omitted/blank).
    const rawScope = params.get("scope");
    const requestedScopes =
      rawScope !== null && rawScope.trim() !== ""
        ? splitRawScopes(rawScope)
        : resolveDefaultAiScopes(resolved.client.allowedScopes);
    const scopeCheck = validateRequestedScopes(requestedScopes, resolved.client.allowedScopes);
    if (!scopeCheck.ok) {
      return buildCallbackRedirect(redirectUri, { error: "invalid_scope", state });
    }

    // 7. Validate optional resource parameter against canonical server resource.
    const rawResource = params.get("resource");
    let resource = canonicalResource;
    if (rawResource !== null && rawResource.trim() !== "") {
      const normalized = normalizeResourceUrl(rawResource);
      if (!normalized || !resourceMatches(canonicalResource, normalized)) {
        return buildCallbackRedirect(redirectUri, { error: "invalid_resource", state });
      }
      resource = normalized;
    }

    // 8. Validate optional ai_client_id hint.
    const rawAiClientId = params.get("ai_client_id");
    let aiClientId: string | undefined;
    if (rawAiClientId !== null && rawAiClientId.trim() !== "") {
      const canonical = resolveAiClientId(rawAiClientId);
      if (!canonical) {
        return buildCallbackRedirect(redirectUri, { error: "invalid_request", state });
      }
      aiClientId = canonical;
    }

    // 9. Require authenticated member session (redirect to loginPath otherwise).
    if (!member) {
      member = await readSessionMember(env.DB, request, {
        now,
        cookieName: sessionCookieName,
      });
    }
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

    if (requireEmailVerified && member.email_verified_at === null) {
      return await buildInlineAuthorizeError(
        request,
        "email_not_verified",
        403,
        "Verify your email address before authorizing this client",
        options.renderError,
      );
    }

    const consentCtx: AiAuthorizeConsentContext = {
      request,
      authorizeAction,
      member,
      client: resolved.client,
      isCimd: resolved.isCimd,
      clientHost: resolved.clientHost,
      clientUri: resolved.clientUri,
      redirectUri,
      codeChallenge,
      codeChallengeMethod: "S256",
      scopes: scopeCheck.scopes,
      resource,
      state,
      aiClientId,
    };

    if (options.renderConsent) {
      const rendered = await options.renderConsent(consentCtx);
      return ensureNoStoreHeaders(rendered);
    }

    if (consentPath) {
      const consentUrl = new URL(consentPath, url.origin);
      consentUrl.searchParams.set("response_type", "code");
      consentUrl.searchParams.set("client_id", resolved.client.clientId);
      consentUrl.searchParams.set("redirect_uri", redirectUri);
      consentUrl.searchParams.set("code_challenge", codeChallenge);
      consentUrl.searchParams.set("code_challenge_method", "S256");
      consentUrl.searchParams.set("scope", scopeCheck.scopes.join(" "));
      consentUrl.searchParams.set("resource", resource);
      if (state !== undefined) consentUrl.searchParams.set("state", state);
      if (aiClientId !== undefined) consentUrl.searchParams.set("ai_client_id", aiClientId);
      return new Response(null, {
        status: 302,
        headers: {
          Location: `${consentUrl.pathname}${consentUrl.search}`,
          "Cache-Control": "no-store",
          Pragma: "no-cache",
        },
      });
    }

    return renderDefaultAiConsentHtml(consentCtx);
  }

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
    if (requireEmailVerified && member.email_verified_at === null) {
      return jsonResponse({ error: "email_not_verified" }, 403, NO_STORE_HEADERS);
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
    const redirectUri = typeof f["redirect_uri"] === "string" ? f["redirect_uri"].trim() : "";

    // Always validate client_id and redirect_uri before any redirect.
    if (!clientId) {
      return jsonResponse({ error: "invalid_client" }, 400, NO_STORE_HEADERS);
    }
    const resolved = await resolveOAuthClient(env.DB, clientId, {
      allowedScopes: scopesSupported,
      maxClients: maxDcrClients,
      cacheTtlSeconds: options.cimdCacheTtlSeconds,
      fetchFn: options.cimdFetch,
      userAgent: options.cimdUserAgent,
      now,
    });
    if (!resolved.ok) {
      return jsonResponse({ error: resolved.code }, mapClientResolveStatus(resolved.code), NO_STORE_HEADERS);
    }
    if (!redirectUri || !matchesRegisteredRedirectUri(redirectUri, resolved.client.redirectUris)) {
      return jsonResponse({ error: "invalid_redirect_uri" }, 400, NO_STORE_HEADERS);
    }

    // Validate state so malformed values are never echoed.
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
    const rawResource = typeof f["resource"] === "string" ? f["resource"].trim() : undefined;
    const aiClientId =
      typeof f["ai_client_id"] === "string" && f["ai_client_id"].trim() !== ""
        ? f["ai_client_id"].trim()
        : undefined;
    const rawScopeInput = f["scope"] ?? f["scopes"];
    const scopes =
      rawScopeInput !== undefined &&
      !(typeof rawScopeInput === "string" && rawScopeInput.trim() === "")
        ? splitRawScopes(rawScopeInput)
        : redirectMode
          ? resolveDefaultAiScopes(resolved.client.allowedScopes)
          : [];

    let resource = rawResource && rawResource !== "" ? rawResource : undefined;
    if (resource !== undefined && redirectMode) {
      const normalized = normalizeResourceUrl(resource);
      if (!normalized || !resourceMatches(canonicalResource, normalized)) {
        return buildCallbackRedirect(redirectUri, { error: "invalid_resource", state });
      }
      resource = normalized;
    }

    const issued = await createAuthorizationCode(env.DB, {
      memberId: member.id,
      clientId: resolved.client.clientId,
      redirectUri,
      codeChallenge,
      codeChallengeMethod,
      scopes,
      resource,
      aiClientId,
      ttlSeconds: authCodeTtl,
      now,
    });
    if (!issued.ok) {
      if (redirectMode) {
        const oauthError =
          issued.code === "invalid_pkce" || issued.code === "invalid_ai_client"
            ? "invalid_request"
            : issued.code;
        return buildCallbackRedirect(redirectUri, { error: oauthError, state });
      }
      return jsonResponse({ error: issued.code }, 400, NO_STORE_HEADERS);
    }

    const callbackUrl = buildCallbackUrlString(redirectUri, { code: issued.code, state });
    if (redirectMode) {
      return buildCallbackRedirect(redirectUri, { code: issued.code, state });
    }

    return jsonResponse(
      {
        code: issued.code,
        ...(state !== undefined ? { state } : {}),
        redirect_uri: redirectUri,
        callback_url: callbackUrl,
        scope: issued.scopes.join(" "),
        expires_in: authCodeTtl,
      },
      200,
      NO_STORE_HEADERS,
    );
  }

  async function handleToken(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/token");
    if (limited) return limited;

    const parsed = await readFormOrJson(request, maxJsonBytes);
    if (!parsed.ok) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }
    const f = parsed.fields;
    const grantType = typeof f["grant_type"] === "string" ? f["grant_type"] : "";

    if (grantType === "authorization_code") {
      const code = typeof f["code"] === "string" ? f["code"] : "";
      const clientId = typeof f["client_id"] === "string" ? f["client_id"] : "";
      const redirectUri = typeof f["redirect_uri"] === "string" ? f["redirect_uri"] : "";
      const codeVerifier = typeof f["code_verifier"] === "string" ? f["code_verifier"] : "";
      const resource = typeof f["resource"] === "string" ? f["resource"] : undefined;

      const exchanged = await exchangeAuthorizationCode(env.DB, {
        code,
        clientId,
        redirectUri,
        codeVerifier,
        resource,
        accessTokenTtlSeconds: accessTokenTtl,
        refreshTokenTtlSeconds: refreshTokenTtl,
        now: getNow(),
      });
      if (!exchanged.ok) {
        return jsonResponse({ error: exchanged.code }, 400, NO_STORE_HEADERS);
      }

      return jsonResponse(
        {
          access_token: exchanged.accessToken,
          token_type: "Bearer",
          expires_in: exchanged.expiresIn,
          refresh_token: exchanged.refreshToken,
          scope: exchanged.scopes.join(" "),
          grant_id: exchanged.grantId,
          ...(exchanged.aiClientId ? { ai_client_id: exchanged.aiClientId } : {}),
        },
        200,
        NO_STORE_HEADERS,
      );
    }

    if (grantType === "refresh_token") {
      const refreshToken = typeof f["refresh_token"] === "string" ? f["refresh_token"] : "";
      const clientId = typeof f["client_id"] === "string" ? f["client_id"] : undefined;
      const scopeInput = f["scope"] ?? f["scopes"];
      const scopes = scopeInput !== undefined ? parseScopesInput(scopeInput) : undefined;

      const refreshed = await refreshAiClientGrant(env.DB, {
        refreshToken,
        clientId,
        scopes,
        accessTokenTtlSeconds: accessTokenTtl,
        refreshTokenTtlSeconds: refreshTokenTtl,
        now: getNow(),
      });
      if (!refreshed.ok) {
        return jsonResponse({ error: refreshed.code }, 400, NO_STORE_HEADERS);
      }

      return jsonResponse(
        {
          access_token: refreshed.accessToken,
          token_type: "Bearer",
          expires_in: refreshed.expiresIn,
          refresh_token: refreshed.refreshToken,
          scope: refreshed.scopes.join(" "),
          grant_id: refreshed.grantId,
          ...(refreshed.aiClientId ? { ai_client_id: refreshed.aiClientId } : {}),
        },
        200,
        NO_STORE_HEADERS,
      );
    }

    return jsonResponse({ error: "unsupported_grant_type" }, 400, NO_STORE_HEADERS);
  }

  async function handleRevoke(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/revoke");
    if (limited) return limited;

    const parsed = await readFormOrJson(request, maxJsonBytes);
    if (!parsed.ok) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }
    const token = typeof parsed.fields["token"] === "string" ? parsed.fields["token"] : "";
    const clientId =
      typeof parsed.fields["client_id"] === "string" ? parsed.fields["client_id"] : undefined;
    if (token) {
      await revokeTokenByValue(env.DB, token, { clientId, now: getNow() });
    }
    // RFC 7009: always return 200 regardless of whether the token existed.
    return jsonResponse({ ok: true }, 200, NO_STORE_HEADERS);
  }

  async function handleCreatePairingCode(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/pairing/create");
    if (blocked) return blocked;

    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid_request" }, 400);
    }
    const aiClientId =
      typeof body.data["ai_client_id"] === "string" ? body.data["ai_client_id"] : "";
    const label = typeof body.data["label"] === "string" ? body.data["label"] : undefined;
    const scopeInput = body.data["scope"] ?? body.data["scopes"];
    const scopes = scopeInput !== undefined ? parseScopesInput(scopeInput) : undefined;
    const resource =
      typeof body.data["resource"] === "string" ? body.data["resource"] : undefined;
    const ttlSeconds =
      typeof body.data["ttl_seconds"] === "number" ? body.data["ttl_seconds"] : pairingCodeTtl;

    const created = await createPairingCode(env.DB, {
      memberId: member.id,
      aiClientId,
      label,
      scopes,
      resource,
      ttlSeconds,
      pepper: env.PASSWORD_PEPPER,
      allowedScopes: scopesSupported,
      now: getNow(),
    });
    if (!created.ok) {
      return jsonResponse({ error: created.code }, 400);
    }

    return jsonResponse(
      {
        pairing_code: created.pairingCode,
        ai_client_id: created.aiClientId,
        scope: created.scopes.join(" "),
        expires_at: created.expiresAt,
      },
      201,
      NO_STORE_HEADERS,
    );
  }

  async function handleRedeemPairingCode(request: Request, env: D1AuthEnv): Promise<Response> {
    const limited = await checkRateLimit(request, env, "/pairing/redeem");
    if (limited) return limited;

    const parsed = await readFormOrJson(request, maxJsonBytes);
    if (!parsed.ok) {
      return jsonResponse({ error: "invalid_request" }, 400, NO_STORE_HEADERS);
    }
    const pairingCode =
      typeof parsed.fields["pairing_code"] === "string" ? parsed.fields["pairing_code"] : "";
    const aiClientId =
      typeof parsed.fields["ai_client_id"] === "string"
        ? parsed.fields["ai_client_id"]
        : undefined;
    const label = typeof parsed.fields["label"] === "string" ? parsed.fields["label"] : undefined;

    const redeemed = await redeemPairingCode(env.DB, {
      pairingCode,
      aiClientId,
      label,
      pepper: env.PASSWORD_PEPPER,
      accessTokenTtlSeconds: accessTokenTtl,
      refreshTokenTtlSeconds: refreshTokenTtl,
      now: getNow(),
    });
    if (!redeemed.ok) {
      return jsonResponse({ error: redeemed.code }, 400, NO_STORE_HEADERS);
    }

    return jsonResponse(
      {
        access_token: redeemed.accessToken,
        token_type: "Bearer",
        expires_in: redeemed.expiresIn,
        refresh_token: redeemed.refreshToken,
        scope: redeemed.scopes.join(" "),
        grant_id: redeemed.grantId,
        ai_client_id: redeemed.aiClientId,
      },
      200,
      NO_STORE_HEADERS,
    );
  }

  async function handleListGrants(request: Request, env: D1AuthEnv): Promise<Response> {
    const now = getNow();
    const member = await readSessionMember(env.DB, request, {
      now,
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    const grants = await listMemberAiGrants(env.DB, member.id, { now });
    return jsonResponse({ grants }, 200, NO_STORE_HEADERS);
  }

  async function handleRevokeGrant(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/grants/revoke");
    if (blocked) return blocked;

    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) return jsonResponse({ error: "unauthorized" }, 401);

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid_request" }, 400);
    }

    let revoked = 0;
    if (body.data["revoke_all"] === true) {
      revoked = await revokeMemberAiGrant(env.DB, member.id, { revokeAll: true }, getNow());
    } else if (typeof body.data["grant_id"] === "string" && body.data["grant_id"].length > 0) {
      revoked = await revokeMemberAiGrant(
        env.DB,
        member.id,
        { grantId: body.data["grant_id"] },
        getNow(),
      );
    } else if (
      typeof body.data["ai_client_id"] === "string" &&
      body.data["ai_client_id"].length > 0
    ) {
      revoked = await revokeMemberAiGrant(
        env.DB,
        member.id,
        { aiClientId: body.data["ai_client_id"] },
        getNow(),
      );
    } else {
      return jsonResponse({ error: "invalid_request" }, 400);
    }

    return jsonResponse({ ok: true, revoked }, 200, NO_STORE_HEADERS);
  }

  /**
   * Split-auth helper for `/mcp` endpoints: allows keyless anonymous access
   * ONLY when `allowAnonymousReadOnly: true` AND no `Authorization` header was
   * sent. Never silently downgrades a malformed, expired, or revoked Bearer
   * token to anonymous access.
   */
  async function authorizeMcpRequest(
    request: Request,
    env: D1AuthEnv,
    reqOpts?: {
      allowAnonymousReadOnly?: boolean | undefined;
      requiredScopes?: readonly string[] | undefined;
      expectedResource?: string | undefined;
    },
  ): Promise<
    | { ok: true; anonymous: true }
    | {
        ok: true;
        anonymous: false;
        grantId: string;
        memberId: string;
        clientId: string | null;
        aiClientId: string | null;
        scopes: string[];
      }
    | { ok: false; response: Response }
  > {
    const bearer = extractBearerToken(request);
    if (!bearer.present) {
      if (reqOpts?.allowAnonymousReadOnly) {
        return { ok: true, anonymous: true };
      }
      const wwwAuth = buildWwwAuthenticateHeader({
        resourceMetadataUrl,
        scope: reqOpts?.requiredScopes?.join(" "),
      });
      return {
        ok: false,
        response: jsonResponse({ error: "unauthorized" }, 401, { "WWW-Authenticate": wwwAuth }),
      };
    }

    if (!bearer.token) {
      const wwwAuth = buildWwwAuthenticateHeader({
        resourceMetadataUrl,
        error: "invalid_token",
        errorDescription: "Malformed Authorization Bearer header",
      });
      return {
        ok: false,
        response: jsonResponse({ error: "invalid_token" }, 401, { "WWW-Authenticate": wwwAuth }),
      };
    }

    let effectiveExpectedResource = canonicalResource;
    if (reqOpts?.expectedResource !== undefined) {
      effectiveExpectedResource = reqOpts.expectedResource;
    } else {
      try {
        const parsedReq = new URL(request.url);
        const reqResource = normalizeResourceUrl(`${parsedReq.origin}${parsedReq.pathname}`);
        if (reqResource && resourceMatches(canonicalResource, reqResource)) {
          effectiveExpectedResource = reqResource;
        }
      } catch {
        // Keep configured canonicalResource fallback.
      }
    }

    const verified = await verifyAiConnectorAccessToken(env.DB, bearer.token, {
      expectedResource: effectiveExpectedResource,
      requiredScopes: reqOpts?.requiredScopes,
      now: getNow(),
    });
    if (!verified.ok) {
      if (verified.code === "insufficient_scope") {
        const wwwAuth = buildWwwAuthenticateHeader({
          resourceMetadataUrl,
          error: "insufficient_scope",
          scope: verified.required?.join(" "),
        });
        return {
          ok: false,
          response: jsonResponse({ error: "insufficient_scope" }, 403, {
            "WWW-Authenticate": wwwAuth,
          }),
        };
      }
      const wwwAuth = buildWwwAuthenticateHeader({
        resourceMetadataUrl,
        error: "invalid_token",
        errorDescription: "Access token is invalid, expired, or revoked",
      });
      return {
        ok: false,
        response: jsonResponse({ error: "invalid_token" }, 401, { "WWW-Authenticate": wwwAuth }),
      };
    }

    return {
      ok: true,
      anonymous: false,
      grantId: verified.grantId,
      memberId: verified.memberId,
      clientId: verified.clientId,
      aiClientId: verified.aiClientId,
      scopes: verified.scopes,
    };
  }

  return {
    handleProtectedResourceMetadata,
    handleAuthorizationServerMetadata,
    handleListApps,
    handleRegister,
    handleAuthorizeGet,
    handleAuthorize,
    handleToken,
    handleRevoke,
    handleCreatePairingCode,
    handleRedeemPairingCode,
    handleListGrants,
    handleRevokeGrant,
    authorizeMcpRequest,
  };
}
