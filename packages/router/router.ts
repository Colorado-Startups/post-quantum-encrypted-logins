/**
 * Unified zero-dependency Cloudflare Worker authentication router composing
 * core D1 auth, account lifecycle, WebAuthn L3 passkeys, TOTP MFA, OAuth 2.0/OIDC,
 * AI connectors (OAuth 2.1 PKCE/DCR/CIMD), and ML-DSA-65 federation behind one
 * Web Standards `fetch` handler plus a scheduled cleanup runner.
 *
 * Strictly excludes `founders_waitlist` and product domain tables.
 * Zero runtime dependencies and zero `node:*` imports.
 */

import {
  createAiConnectorHandlers,
  type AiConnectorHandlerOptions,
} from "../ai-connectors/handlers.js";
import {
  createAccountLifecycleHandlers,
  createD1AuthHandlers,
  jsonResponse,
  pruneExpiredAuthRecords,
  type AccountLifecycleHandlerOptions,
  type D1AuthEnv,
  type D1AuthHandlerOptions,
  type ExecutionContextLike,
  type PruneExpiredAuthRecordsResult,
} from "../cloudflare-d1/index.js";
import {
  enforcePostQuantumTls,
  type DualVerifyKeyring,
  type EnforceEdgeTlsOptions,
  type MlDsa65SigningKey,
} from "../core/pq-crypto.js";
import {
  createFederationIdpHandlers,
  type FederationIdpHandlerOptions,
} from "../federation/handlers.js";
import { isOAuthProviderId, type OAuthEnv, type OAuthProviderId } from "../oauth/catalog.js";
import { createOAuthHandlers, type OAuthHandlerOptions } from "../oauth/handlers.js";
import { createTotpHandlers, type TotpHandlerOptions } from "../totp/handlers.js";
import { createWebAuthnHandlers, type WebAuthnHandlerOptions } from "../webauthn/handlers.js";

export type PqAuthRouterEnv = D1AuthEnv & Partial<OAuthEnv>;

export interface ScheduledControllerLike {
  cron?: string | undefined;
  scheduledTime?: number | undefined;
  noRetry?: (() => void) | undefined;
}

export interface ScheduledCleanupOptions {
  /** Override cleanup timestamp (Date or factory). Defaults to `controller.scheduledTime` or `new Date()`. */
  now?: Date | (() => Date) | undefined;
  /** Optional hook invoked with per-table deletion counts after pruning. */
  onPruned?:
    | ((
        result: PruneExpiredAuthRecordsResult,
        controller: ScheduledControllerLike,
      ) => Promise<void> | void)
    | undefined;
}

export interface PqAuthRouterConfig {
  /** Shared route prefix for core D1 auth and account lifecycle. Defaults to `"/api/auth"`. */
  routePrefix?: string | undefined;
  /** Shared host-only session cookie name across enabled modules. */
  sessionCookieName?: string | undefined;
  /** Shared host-only logged-in hint cookie name across enabled modules. */
  loggedInCookieName?: string | undefined;
  /** Whether cookies set `Secure`. Defaults to `true`. */
  secureCookies?: boolean | undefined;
  /** Shared maximum JSON request body size in bytes. */
  maxJsonBytes?: number | undefined;
  /** Shared rate-limiter fail-closed setting across enabled modules. */
  rateLimitFailClosed?: boolean | undefined;
  /** Shared deterministic clock provider across enabled modules. */
  now?: (() => Date) | undefined;
  /** Shared ML-DSA-65 signing key for step-up token issuance (`webauthn`, `totp`). */
  stepUpSigningKey?: MlDsa65SigningKey | undefined;
  /** Shared verification keyring for `requireStepUp` (`accountLifecycle`, `webauthn`, `totp`). */
  stepUpVerifyKeyring?: DualVerifyKeyring | undefined;
  /** Shared max age for step-up authentication proofs in seconds. */
  stepUpMaxAgeSeconds?: number | undefined;
  /** Shared fresh-session fallback toggle for `requireStepUp`. */
  allowFreshSessionForStepUp?: boolean | undefined;
  /** Optional edge TLS inspection/enforcement policy (`observe` or `enforce`). */
  tls?: EnforceEdgeTlsOptions | false | undefined;
  /** Core D1 auth routes (`/join`, `/login`, `/verify`, `/logout`, `/me`, `/reset`). */
  coreAuth?: D1AuthHandlerOptions | boolean | undefined;
  /**
   * Account lifecycle routes (`DELETE /account`, `GET /account/export`).
   * Auto-enabled when `coreAuth` is enabled unless explicitly set to `false`.
   */
  accountLifecycle?: AccountLifecycleHandlerOptions | boolean | undefined;
  /** WebAuthn L3 passkey routes (`/api/auth/passkey/*`). */
  webauthn?: WebAuthnHandlerOptions | false | undefined;
  /** ML-KEM-768 encrypted TOTP MFA routes (`/api/auth/totp/*`). */
  totp?: TotpHandlerOptions | false | undefined;
  /** 15-provider OAuth 2.0 / OIDC sign-in routes (`/api/auth/oauth/*`). */
  oauth?: OAuthHandlerOptions | boolean | undefined;
  /** OAuth 2.1 PKCE/DCR/CIMD AI connector routes (`/api/ai-oauth/*` + well-known). */
  aiConnectors?: AiConnectorHandlerOptions | false | undefined;
  /** ML-DSA-65 verified-member assertion and OIDC federation routes (`/api/federation/*` + well-known). */
  federation?: FederationIdpHandlerOptions | false | undefined;
  /** Optional fallback handler for unmatched paths (defaults to JSON `404`). */
  notFound?:
    | ((
        request: Request,
        env: PqAuthRouterEnv,
        ctx?: ExecutionContextLike,
      ) => Response | Promise<Response>)
    | undefined;
  /** Optional hook invoked after scheduled cleanup pruning completes. */
  onScheduledPrune?:
    | ((
        result: PruneExpiredAuthRecordsResult,
        controller: ScheduledControllerLike,
      ) => Promise<void> | void)
    | undefined;
}

export interface PqAuthRouterHandlers {
  coreAuth?: ReturnType<typeof createD1AuthHandlers> | undefined;
  accountLifecycle?: ReturnType<typeof createAccountLifecycleHandlers> | undefined;
  webauthn?: ReturnType<typeof createWebAuthnHandlers> | undefined;
  totp?: ReturnType<typeof createTotpHandlers> | undefined;
  oauth?: ReturnType<typeof createOAuthHandlers> | undefined;
  aiConnectors?: ReturnType<typeof createAiConnectorHandlers> | undefined;
  federation?: ReturnType<typeof createFederationIdpHandlers> | undefined;
}

export interface PqAuthRouter {
  fetch(
    request: Request,
    env: PqAuthRouterEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response>;
  scheduled(
    controller: ScheduledControllerLike,
    env: PqAuthRouterEnv,
    ctx?: ExecutionContextLike,
  ): Promise<void>;
  prune(env: Pick<D1AuthEnv, "DB">, now?: Date): Promise<PruneExpiredAuthRecordsResult>;
  handlers: PqAuthRouterHandlers;
}

type RouteHandler = (
  request: Request,
  env: PqAuthRouterEnv,
  ctx?: ExecutionContextLike,
) => Response | Promise<Response>;

const CONTROL_OR_WS_PATTERN = /[\s\u0000-\u001f\u007f]/;

function normalizeRoutePrefix(raw: string, label: string): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    !raw.startsWith("/") ||
    raw.includes("?") ||
    raw.includes("#") ||
    raw.includes("\\") ||
    CONTROL_OR_WS_PATTERN.test(raw)
  ) {
    throw new Error(`${label} must be a valid path prefix starting with "/"`);
  }
  let end = raw.length;
  while (end > 1 && raw.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return raw.slice(0, end);
}

function normalizeWellKnownPath(raw: string, label: string): string {
  const withLeadingSlash = raw.startsWith("/") ? raw : `/${raw}`;
  return normalizeRoutePrefix(withLeadingSlash, label);
}

function normalizePathname(pathname: string): string {
  if (pathname.length > 1 && pathname.endsWith("/") && !pathname.endsWith("//")) {
    return pathname.slice(0, -1);
  }
  return pathname;
}

function joinPrefix(prefix: string, suffix: string): string {
  const cleanSuffix = suffix.startsWith("/") ? suffix : `/${suffix}`;
  if (prefix === "/") return cleanSuffix;
  return `${prefix}${cleanSuffix}`;
}

function resolveScheduledNow(
  controller: ScheduledControllerLike,
  nowOpt: Date | (() => Date) | undefined,
): Date {
  if (typeof nowOpt === "function") return nowOpt();
  if (nowOpt instanceof Date) return nowOpt;
  if (typeof controller.scheduledTime === "number" && Number.isFinite(controller.scheduledTime)) {
    return new Date(controller.scheduledTime);
  }
  return new Date();
}

function cloneWithHeader(response: Response, name: string, value: string): Response {
  const headers = new Headers(response.headers);
  headers.set(name, value);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function methodNotAllowed(allowedMethods: readonly string[]): Response {
  return jsonResponse(
    { error: "method_not_allowed" },
    405,
    { Allow: allowedMethods.join(", ") },
  );
}

/**
 * Runs scheduled cleanup of expired/consumed auth records for Cloudflare
 * Workers Cron Triggers (`scheduled(controller, env, ctx)`).
 */
export async function handleScheduledCleanup(
  controller: ScheduledControllerLike,
  env: Pick<D1AuthEnv, "DB">,
  ctx?: ExecutionContextLike,
  options?: ScheduledCleanupOptions,
): Promise<PruneExpiredAuthRecordsResult> {
  const now = resolveScheduledNow(controller, options?.now);
  const result = await pruneExpiredAuthRecords(env.DB, now);
  if (options?.onPruned) {
    const notifyPromise = Promise.resolve()
      .then(() => options.onPruned!(result, controller))
      .catch(() => {});
    if (ctx) {
      ctx.waitUntil(notifyPromise);
    } else {
      await notifyPromise;
    }
  }
  return result;
}

function extractSingleSegment(pathname: string, prefix: string): string | null {
  const base = prefix === "/" ? "/" : `${prefix}/`;
  if (!pathname.startsWith(base)) return null;
  const rest = pathname.slice(base.length);
  if (rest.length === 0 || rest.includes("/")) return null;
  return rest;
}

/**
 * Creates a unified Cloudflare Worker authentication router composing any
 * combination of SDK modules behind a single Web Standards `fetch` handler
 * plus `scheduled` cleanup support.
 */
export function createPqAuthRouter(config: PqAuthRouterConfig = {}): PqAuthRouter {
  const coreEnabled = config.coreAuth !== undefined && config.coreAuth !== false;
  const coreOpts: D1AuthHandlerOptions | undefined =
    coreEnabled ? (typeof config.coreAuth === "object" ? config.coreAuth : {}) : undefined;
  const defaultCorePrefix = normalizeRoutePrefix(
    coreOpts?.routePrefix ?? config.routePrefix ?? "/api/auth",
    "coreAuth.routePrefix",
  );

  const lifecycleEnabled =
    config.accountLifecycle === true ||
    typeof config.accountLifecycle === "object" ||
    (config.accountLifecycle === undefined && coreEnabled);
  const lifecycleOpts: AccountLifecycleHandlerOptions | undefined = lifecycleEnabled
    ? typeof config.accountLifecycle === "object"
      ? config.accountLifecycle
      : {}
    : undefined;

  const oauthEnabled = config.oauth !== undefined && config.oauth !== false;
  const oauthOpts: OAuthHandlerOptions | undefined =
    oauthEnabled ? (typeof config.oauth === "object" ? config.oauth : {}) : undefined;

  const webauthnOpts = config.webauthn && typeof config.webauthn === "object" ? config.webauthn : undefined;
  const totpOpts = config.totp && typeof config.totp === "object" ? config.totp : undefined;
  const aiOpts =
    config.aiConnectors && typeof config.aiConnectors === "object"
      ? config.aiConnectors
      : undefined;
  const federationOpts =
    config.federation && typeof config.federation === "object" ? config.federation : undefined;

  const handlers: PqAuthRouterHandlers = {};
  const staticRoutes = new Map<string, Map<string, RouteHandler>>();

  function register(path: string, method: string, handler: RouteHandler): void {
    const normalizedPath = normalizePathname(path);
    const upperMethod = method.toUpperCase();
    let methods = staticRoutes.get(normalizedPath);
    if (!methods) {
      methods = new Map<string, RouteHandler>();
      staticRoutes.set(normalizedPath, methods);
    }
    if (methods.has(upperMethod)) {
      throw new Error(`Duplicate route registration: ${upperMethod} ${normalizedPath}`);
    }
    methods.set(upperMethod, handler);
  }

  // Track dynamic route prefixes for post-static matching.
  let webauthnPrefix: string | null = null;
  let oauthPrefix: string | null = null;
  let effectiveCoreCookieDefaults: {
    sessionCookieName?: string | undefined;
    loggedInCookieName?: string | undefined;
    secureCookies?: boolean | undefined;
  } = {};

  // 1. Core D1 auth.
  if (coreOpts) {
    const merged: D1AuthHandlerOptions = {
      ...(config.sessionCookieName !== undefined
        ? { sessionCookieName: config.sessionCookieName }
        : {}),
      ...(config.loggedInCookieName !== undefined
        ? { loggedInCookieName: config.loggedInCookieName }
        : {}),
      ...(config.secureCookies !== undefined ? { secureCookies: config.secureCookies } : {}),
      ...(config.maxJsonBytes !== undefined ? { maxJsonBytes: config.maxJsonBytes } : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...coreOpts,
      routePrefix: defaultCorePrefix,
    };
    effectiveCoreCookieDefaults = {
      ...(merged.sessionCookieName !== undefined
        ? { sessionCookieName: merged.sessionCookieName }
        : {}),
      ...(merged.loggedInCookieName !== undefined
        ? { loggedInCookieName: merged.loggedInCookieName }
        : {}),
      ...(merged.secureCookies !== undefined ? { secureCookies: merged.secureCookies } : {}),
    };
    const core = createD1AuthHandlers(merged);
    handlers.coreAuth = core;
    register(joinPrefix(defaultCorePrefix, "/join"), "POST", (req, env, ctx) =>
      core.handleJoin(req, env, ctx),
    );
    register(joinPrefix(defaultCorePrefix, "/login"), "POST", (req, env, ctx) =>
      core.handleLogin(req, env, ctx),
    );
    register(joinPrefix(defaultCorePrefix, "/verify"), "POST", (req, env) =>
      core.handleVerify(req, env),
    );
    register(joinPrefix(defaultCorePrefix, "/logout"), "POST", (req, env) =>
      core.handleLogout(req, env),
    );
    register(joinPrefix(defaultCorePrefix, "/me"), "GET", (req, env) => core.handleMe(req, env));
    register(joinPrefix(defaultCorePrefix, "/reset"), "POST", (req, env, ctx) =>
      core.handlePasswordReset(req, env, ctx),
    );
  }

  // 2. Account lifecycle (step-up-gated delete + sanitized export).
  if (lifecycleOpts) {
    const lifecyclePrefix = normalizeRoutePrefix(
      lifecycleOpts.routePrefix ?? defaultCorePrefix,
      "accountLifecycle.routePrefix",
    );
    const merged: AccountLifecycleHandlerOptions = {
      ...(effectiveCoreCookieDefaults.sessionCookieName !== undefined
        ? { sessionCookieName: effectiveCoreCookieDefaults.sessionCookieName }
        : config.sessionCookieName !== undefined
          ? { sessionCookieName: config.sessionCookieName }
          : {}),
      ...(effectiveCoreCookieDefaults.loggedInCookieName !== undefined
        ? { loggedInCookieName: effectiveCoreCookieDefaults.loggedInCookieName }
        : config.loggedInCookieName !== undefined
          ? { loggedInCookieName: config.loggedInCookieName }
          : {}),
      ...(effectiveCoreCookieDefaults.secureCookies !== undefined
        ? { secureCookies: effectiveCoreCookieDefaults.secureCookies }
        : config.secureCookies !== undefined
          ? { secureCookies: config.secureCookies }
          : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.stepUpVerifyKeyring !== undefined
        ? { stepUpVerifyKeyring: config.stepUpVerifyKeyring }
        : {}),
      ...(config.stepUpMaxAgeSeconds !== undefined
        ? { stepUpMaxAgeSeconds: config.stepUpMaxAgeSeconds }
        : {}),
      ...(config.allowFreshSessionForStepUp !== undefined
        ? { allowFreshSessionForStepUp: config.allowFreshSessionForStepUp }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...lifecycleOpts,
      routePrefix: lifecyclePrefix,
    };
    const lifecycle = createAccountLifecycleHandlers(merged);
    handlers.accountLifecycle = lifecycle;
    register(joinPrefix(lifecyclePrefix, "/account"), "DELETE", (req, env) =>
      lifecycle.handleDeleteAccount(req, env),
    );
    register(joinPrefix(lifecyclePrefix, "/account/export"), "GET", (req, env) =>
      lifecycle.handleExportAccount(req, env),
    );
  }

  // 3. WebAuthn L3 passkeys.
  if (webauthnOpts) {
    webauthnPrefix = normalizeRoutePrefix(
      webauthnOpts.routePrefix ?? "/api/auth/passkey",
      "webauthn.routePrefix",
    );
    const merged: WebAuthnHandlerOptions = {
      ...(config.sessionCookieName !== undefined
        ? { sessionCookieName: config.sessionCookieName }
        : {}),
      ...(config.loggedInCookieName !== undefined
        ? { loggedInCookieName: config.loggedInCookieName }
        : {}),
      ...(config.secureCookies !== undefined ? { secureCookies: config.secureCookies } : {}),
      ...(config.maxJsonBytes !== undefined ? { maxJsonBytes: config.maxJsonBytes } : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.stepUpSigningKey !== undefined
        ? { stepUpSigningKey: config.stepUpSigningKey }
        : {}),
      ...(config.stepUpVerifyKeyring !== undefined
        ? { stepUpVerifyKeyring: config.stepUpVerifyKeyring }
        : {}),
      ...(config.stepUpMaxAgeSeconds !== undefined
        ? { stepUpMaxAgeSeconds: config.stepUpMaxAgeSeconds }
        : {}),
      ...(config.allowFreshSessionForStepUp !== undefined
        ? { allowFreshSessionForStepUp: config.allowFreshSessionForStepUp }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...webauthnOpts,
      routePrefix: webauthnPrefix,
    };
    const webauthn = createWebAuthnHandlers(merged);
    handlers.webauthn = webauthn;
    register(joinPrefix(webauthnPrefix, "/register/options"), "POST", (req, env) =>
      webauthn.handleRegisterOptions(req, env),
    );
    register(joinPrefix(webauthnPrefix, "/register/verify"), "POST", (req, env) =>
      webauthn.handleRegisterVerify(req, env),
    );
    register(joinPrefix(webauthnPrefix, "/authenticate/options"), "POST", (req, env) =>
      webauthn.handleAuthenticateOptions(req, env),
    );
    register(joinPrefix(webauthnPrefix, "/authenticate/verify"), "POST", (req, env) =>
      webauthn.handleAuthenticateVerify(req, env),
    );
    register(joinPrefix(webauthnPrefix, "/list"), "GET", (req, env) =>
      webauthn.handleListPasskeys(req, env),
    );
  }

  // 4. ML-KEM-768 encrypted TOTP MFA.
  if (totpOpts) {
    const totpPrefix = normalizeRoutePrefix(
      totpOpts.routePrefix ?? "/api/auth/totp",
      "totp.routePrefix",
    );
    const merged: TotpHandlerOptions = {
      ...(config.sessionCookieName !== undefined
        ? { sessionCookieName: config.sessionCookieName }
        : {}),
      ...(config.maxJsonBytes !== undefined ? { maxJsonBytes: config.maxJsonBytes } : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.stepUpSigningKey !== undefined
        ? { stepUpSigningKey: config.stepUpSigningKey }
        : {}),
      ...(config.stepUpVerifyKeyring !== undefined
        ? { stepUpVerifyKeyring: config.stepUpVerifyKeyring }
        : {}),
      ...(config.stepUpMaxAgeSeconds !== undefined
        ? { stepUpMaxAgeSeconds: config.stepUpMaxAgeSeconds }
        : {}),
      ...(config.allowFreshSessionForStepUp !== undefined
        ? { allowFreshSessionForStepUp: config.allowFreshSessionForStepUp }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...totpOpts,
      routePrefix: totpPrefix,
    };
    const totp = createTotpHandlers(merged);
    handlers.totp = totp;
    register(joinPrefix(totpPrefix, "/enroll"), "POST", (req, env) => totp.handleEnroll(req, env));
    register(joinPrefix(totpPrefix, "/confirm"), "POST", (req, env) =>
      totp.handleConfirm(req, env),
    );
    register(joinPrefix(totpPrefix, "/verify"), "POST", (req, env) => totp.handleVerify(req, env));
    register(joinPrefix(totpPrefix, "/recovery-codes/rotate"), "POST", (req, env) =>
      totp.handleRotateRecoveryCodes(req, env),
    );
    register(totpPrefix, "DELETE", (req, env) => totp.handleDisable(req, env));
  }

  // 5. OAuth 2.0 / OIDC (15 providers).
  if (oauthOpts) {
    oauthPrefix = normalizeRoutePrefix(
      oauthOpts.routePrefix ?? "/api/auth/oauth",
      "oauth.routePrefix",
    );
    const merged: OAuthHandlerOptions = {
      ...(config.sessionCookieName !== undefined
        ? { sessionCookieName: config.sessionCookieName }
        : {}),
      ...(config.loggedInCookieName !== undefined
        ? { loggedInCookieName: config.loggedInCookieName }
        : {}),
      ...(config.secureCookies !== undefined ? { secureCookies: config.secureCookies } : {}),
      ...(config.maxJsonBytes !== undefined ? { maxJsonBytes: config.maxJsonBytes } : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...oauthOpts,
      routePrefix: oauthPrefix,
    };
    const oauth = createOAuthHandlers(merged);
    handlers.oauth = oauth;
    register(joinPrefix(oauthPrefix, "/providers"), "GET", (req, env) =>
      oauth.handleProviders(req, env as OAuthEnv),
    );
    register(joinPrefix(oauthPrefix, "/complete"), "POST", (req, env, ctx) =>
      oauth.handleComplete(req, env as OAuthEnv, ctx),
    );
    register(joinPrefix(oauthPrefix, "/identities"), "GET", (req, env) =>
      oauth.handleListIdentities(req, env as OAuthEnv),
    );
    register(joinPrefix(oauthPrefix, "/unlink"), "POST", (req, env) =>
      oauth.handleUnlink(req, env as OAuthEnv),
    );
  }

  // 6. AI Connectors (OAuth 2.1 PKCE/DCR/CIMD).
  if (aiOpts) {
    const aiPrefix = normalizeRoutePrefix(
      aiOpts.routePrefix ?? "/api/ai-oauth",
      "aiConnectors.routePrefix",
    );
    const resourceMetadataPath = normalizeWellKnownPath(
      aiOpts.resourceMetadataPath ?? "/.well-known/oauth-protected-resource",
      "aiConnectors.resourceMetadataPath",
    );
    const merged: AiConnectorHandlerOptions = {
      ...(config.sessionCookieName !== undefined
        ? { sessionCookieName: config.sessionCookieName }
        : {}),
      ...(config.maxJsonBytes !== undefined ? { maxJsonBytes: config.maxJsonBytes } : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...aiOpts,
      routePrefix: aiPrefix,
      resourceMetadataPath,
    };
    const ai = createAiConnectorHandlers(merged);
    handlers.aiConnectors = ai;
    register("/.well-known/oauth-authorization-server", "GET", () =>
      ai.handleAuthorizationServerMetadata(),
    );
    register(resourceMetadataPath, "GET", () => ai.handleProtectedResourceMetadata());
    register(joinPrefix(aiPrefix, "/apps"), "GET", () => ai.handleListApps());
    register(joinPrefix(aiPrefix, "/register"), "POST", (req, env) => ai.handleRegister(req, env));
    register(joinPrefix(aiPrefix, "/authorize"), "GET", (req, env) =>
      ai.handleAuthorizeGet(req, env),
    );
    register(joinPrefix(aiPrefix, "/authorize"), "POST", (req, env) =>
      ai.handleAuthorize(req, env),
    );
    register(joinPrefix(aiPrefix, "/token"), "POST", (req, env) => ai.handleToken(req, env));
    register(joinPrefix(aiPrefix, "/revoke"), "POST", (req, env) => ai.handleRevoke(req, env));
    register(joinPrefix(aiPrefix, "/pairing/create"), "POST", (req, env) =>
      ai.handleCreatePairingCode(req, env),
    );
    register(joinPrefix(aiPrefix, "/pairing/redeem"), "POST", (req, env) =>
      ai.handleRedeemPairingCode(req, env),
    );
    register(joinPrefix(aiPrefix, "/grants"), "GET", (req, env) => ai.handleListGrants(req, env));
    register(joinPrefix(aiPrefix, "/grants/revoke"), "POST", (req, env) =>
      ai.handleRevokeGrant(req, env),
    );
  }

  // 7. Cross-origin ML-DSA-65 federation & minimal OIDC IdP.
  if (federationOpts) {
    let issuerBasePath = "";
    try {
      const parsedIssuer = new URL(federationOpts.issuer);
      const rawPath = normalizePathname(parsedIssuer.pathname);
      issuerBasePath = rawPath === "/" ? "" : rawPath;
    } catch {
      issuerBasePath = "";
    }
    const fedPrefix = normalizeRoutePrefix(
      federationOpts.routePrefix ?? "/api/federation",
      "federation.routePrefix",
    );
    const jwksPath = normalizeWellKnownPath(
      federationOpts.jwksPath ?? "/.well-known/jwks.json",
      "federation.jwksPath",
    );
    const mountFedPrefix = issuerBasePath ? joinPrefix(issuerBasePath, fedPrefix) : fedPrefix;
    const mountJwksPath = issuerBasePath ? joinPrefix(issuerBasePath, jwksPath) : jwksPath;
    const mountDiscoveryPath = issuerBasePath
      ? joinPrefix(issuerBasePath, "/.well-known/openid-configuration")
      : "/.well-known/openid-configuration";
    const merged: FederationIdpHandlerOptions = {
      ...(config.sessionCookieName !== undefined
        ? { sessionCookieName: config.sessionCookieName }
        : {}),
      ...(config.maxJsonBytes !== undefined ? { maxJsonBytes: config.maxJsonBytes } : {}),
      ...(config.rateLimitFailClosed !== undefined
        ? { rateLimitFailClosed: config.rateLimitFailClosed }
        : {}),
      ...(config.now !== undefined ? { now: config.now } : {}),
      ...federationOpts,
      routePrefix: fedPrefix,
      jwksPath,
    };
    const federation = createFederationIdpHandlers(merged);
    handlers.federation = federation;
    register(mountDiscoveryPath, "GET", () =>
      federation.handleOpenIdConfiguration(),
    );
    register(mountJwksPath, "GET", () => federation.handleJwks());
    register(joinPrefix(mountFedPrefix, "/assertion"), "POST", (req, env) =>
      federation.handleIssueAssertion(req, env),
    );
    register(joinPrefix(mountFedPrefix, "/authorize"), "GET", (req, env) =>
      federation.handleAuthorizeGet(req, env),
    );
    register(joinPrefix(mountFedPrefix, "/authorize"), "POST", (req, env) =>
      federation.handleAuthorize(req, env),
    );
    register(joinPrefix(mountFedPrefix, "/token"), "POST", (req, env) =>
      federation.handleToken(req, env),
    );
    register(joinPrefix(mountFedPrefix, "/userinfo"), "GET", (req, env) =>
      federation.handleUserInfo(req, env),
    );
  }

  function matchOAuthDynamic(
    pathname: string,
    method: string,
  ):
    | { kind: "match"; handler: RouteHandler }
    | { kind: "method_not_allowed"; allowed: string[] }
    | null {
    if (!oauthPrefix || !handlers.oauth) return null;
    const base = oauthPrefix === "/" ? "/" : `${oauthPrefix}/`;
    if (!pathname.startsWith(base)) return null;
    const rest = pathname.slice(base.length);
    const slashIdx = rest.indexOf("/");
    if (slashIdx <= 0) return null;
    const provider = rest.slice(0, slashIdx);
    const action = rest.slice(slashIdx + 1);
    if (action !== "start" && action !== "callback") return null;
    if (!isOAuthProviderId(provider)) return null;

    const typedProvider: OAuthProviderId = provider;
    const oauthHandlers = handlers.oauth;
    if (action === "start") {
      if (method === "GET") {
        return {
          kind: "match",
          handler: (req, env) => oauthHandlers.handleStart(typedProvider, req, env as OAuthEnv),
        };
      }
      return { kind: "method_not_allowed", allowed: ["GET"] };
    }

    const allowed = typedProvider === "apple" ? ["GET", "POST"] : ["GET"];
    if (allowed.includes(method)) {
      return {
        kind: "match",
        handler: (req, env, ctx) =>
          oauthHandlers.handleCallback(typedProvider, req, env as OAuthEnv, ctx),
      };
    }
    return { kind: "method_not_allowed", allowed };
  }

  function matchWebAuthnDynamic(
    pathname: string,
    method: string,
  ):
    | { kind: "match"; handler: RouteHandler }
    | { kind: "method_not_allowed"; allowed: string[] }
    | null {
    if (!webauthnPrefix || !handlers.webauthn) return null;
    const segment = extractSingleSegment(pathname, webauthnPrefix);
    if (segment === null) return null;

    if (method !== "DELETE") {
      return { kind: "method_not_allowed", allowed: ["DELETE"] };
    }

    let credentialId: string;
    try {
      credentialId = decodeURIComponent(segment);
    } catch {
      return {
        kind: "match",
        handler: () => jsonResponse({ error: "invalid" }, 400),
      };
    }

    const webauthnHandlers = handlers.webauthn;
    return {
      kind: "match",
      handler: (req, env) => webauthnHandlers.handleDeletePasskey(req, env, credentialId),
    };
  }

  async function dispatch(
    request: Request,
    env: PqAuthRouterEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    let pathname: string;
    try {
      pathname = normalizePathname(new URL(request.url).pathname);
    } catch {
      return jsonResponse({ error: "invalid_request" }, 400);
    }
    const method = request.method.toUpperCase();

    // 1. Static route match.
    const staticEntry = staticRoutes.get(pathname);
    if (staticEntry) {
      const handler = staticEntry.get(method);
      if (handler) {
        return await handler(request, env, ctx);
      }
      return methodNotAllowed(Array.from(staticEntry.keys()));
    }

    // 2. Dynamic OAuth provider routes.
    const oauthMatch = matchOAuthDynamic(pathname, method);
    if (oauthMatch) {
      if (oauthMatch.kind === "match") {
        return await oauthMatch.handler(request, env, ctx);
      }
      return methodNotAllowed(oauthMatch.allowed);
    }

    // 3. Dynamic WebAuthn passkey delete route.
    const webauthnMatch = matchWebAuthnDynamic(pathname, method);
    if (webauthnMatch) {
      if (webauthnMatch.kind === "match") {
        return await webauthnMatch.handler(request, env, ctx);
      }
      return methodNotAllowed(webauthnMatch.allowed);
    }

    if (config.notFound) {
      return await config.notFound(request, env, ctx);
    }
    return jsonResponse({ error: "not_found" }, 404);
  }

  const tlsPolicy = config.tls !== undefined && config.tls !== false ? config.tls : null;

  return {
    handlers,
    async fetch(
      request: Request,
      env: PqAuthRouterEnv,
      ctx?: ExecutionContextLike,
    ): Promise<Response> {
      let tlsHeaderName: string | null = null;
      let tlsHeaderValue: string | null = null;
      if (tlsPolicy) {
        const tlsResult = enforcePostQuantumTls(request, tlsPolicy);
        if (!tlsResult.allowed && tlsResult.response) {
          return tlsResult.response;
        }
        tlsHeaderName = tlsResult.headerName;
        tlsHeaderValue = tlsResult.headerValue;
      }

      const response = await dispatch(request, env, ctx);
      if (tlsHeaderName && tlsHeaderValue) {
        return cloneWithHeader(response, tlsHeaderName, tlsHeaderValue);
      }
      return response;
    },
    async scheduled(
      controller: ScheduledControllerLike,
      env: PqAuthRouterEnv,
      ctx?: ExecutionContextLike,
    ): Promise<void> {
      await handleScheduledCleanup(controller, env, ctx, {
        now: config.now,
        onPruned: config.onScheduledPrune,
      });
    },
    async prune(
      env: Pick<D1AuthEnv, "DB">,
      now?: Date,
    ): Promise<PruneExpiredAuthRecordsResult> {
      return await pruneExpiredAuthRecords(env.DB, now ?? config.now?.() ?? new Date());
    },
  };
}

/**
 * Convenience alias returning a drop-in Cloudflare Worker module object
 * (`{ fetch, scheduled, prune, handlers }`).
 */
export function createPqAuthWorker(config: PqAuthRouterConfig = {}): PqAuthRouter {
  return createPqAuthRouter(config);
}
