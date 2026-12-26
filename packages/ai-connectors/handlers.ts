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
} from "../cloudflare-d1/index.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import {
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
  buildWwwAuthenticateHeader,
  parseScopeString,
} from "./metadata.js";
import { DEFAULT_AI_CONNECTOR_SCOPES, listAiClients } from "./registry.js";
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
  revokeMemberAiGrant,
  revokeTokenByValue,
  verifyAiConnectorAccessToken,
} from "./store.js";

const NO_STORE_HEADERS: HeadersInit = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface AiConnectorHandlerOptions {
  /** Authorization server issuer origin (for example, `https://auth.example.org`). */
  issuer: string;
  /** Canonical MCP resource URL (for example, `https://auth.example.org/mcp`). */
  resource: string;
  /** Optional display name in RFC 9728 metadata. */
  resourceName?: string | undefined;
  /** Optional docs URL in RFC 9728 metadata. */
  resourceDocumentation?: string | undefined;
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
  const prefix = trimTrailingSlashes(options.routePrefix ?? "/api/ai-oauth");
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
      authorizationEndpoint: `${issuer}${prefix}/authorize`,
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

  async function handleAuthorize(request: Request, env: D1AuthEnv): Promise<Response> {
    const blocked = await guardMutation(request, env, "/authorize");
    if (blocked) return blocked;

    const member = await readSessionMember(env.DB, request, {
      now: getNow(),
      cookieName: sessionCookieName,
    });
    if (!member) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }

    const body = await readJsonBodyCapped(request, maxJsonBytes);
    if (!body.ok || !isPlainObject(body.data)) {
      return jsonResponse({ error: "invalid_request" }, 400);
    }

    const responseType = body.data["response_type"];
    if (responseType !== undefined && responseType !== "code") {
      return jsonResponse({ error: "unsupported_response_type" }, 400);
    }

    const clientId = typeof body.data["client_id"] === "string" ? body.data["client_id"] : "";
    const redirectUri =
      typeof body.data["redirect_uri"] === "string" ? body.data["redirect_uri"] : "";
    const codeChallenge =
      typeof body.data["code_challenge"] === "string" ? body.data["code_challenge"] : "";
    const codeChallengeMethod =
      typeof body.data["code_challenge_method"] === "string"
        ? body.data["code_challenge_method"]
        : "";
    const state = typeof body.data["state"] === "string" ? body.data["state"] : undefined;
    const resource =
      typeof body.data["resource"] === "string" ? body.data["resource"] : undefined;
    const aiClientId =
      typeof body.data["ai_client_id"] === "string" ? body.data["ai_client_id"] : undefined;
    const scopes = parseScopesInput(body.data["scope"] ?? body.data["scopes"]);

    const issued = await createAuthorizationCode(env.DB, {
      memberId: member.id,
      clientId,
      redirectUri,
      codeChallenge,
      codeChallengeMethod,
      scopes,
      resource,
      aiClientId,
      ttlSeconds: authCodeTtl,
      now: getNow(),
    });
    if (!issued.ok) {
      return jsonResponse({ error: issued.code }, 400);
    }

    return jsonResponse(
      {
        code: issued.code,
        ...(state !== undefined ? { state } : {}),
        redirect_uri: redirectUri,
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

    const verified = await verifyAiConnectorAccessToken(env.DB, bearer.token, {
      expectedResource: options.resource,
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
