import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  createAiConnectorHandlers,
  createPairingCode,
  DEFAULT_PAIRING_CODE_TTL_SECONDS,
  listMemberAiGrants,
  registerDcrClient,
} from "../../packages/ai-connectors/index.js";
import {
  createD1AuthHandlers,
  sha256Hex,
  type AuthEmailDispatch,
  type D1AuthEnv,
} from "../../packages/cloudflare-d1/index.js";
import { createPkce } from "../../packages/oauth/index.js";

const ORIGIN = "https://auth.example.org";
const RESOURCE = "https://auth.example.org/mcp";
const TEST_PEPPER = "worker-ai-connectors-pepper";

function postJson(path: string, body: unknown, cookie?: string): Request {
  return new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: JSON.stringify(body),
  });
}

function getCookie(res: Response, name: string): string {
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0] ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  throw new Error(`Missing cookie ${name}`);
}

async function createSignedInMember(email: string, d1Env: D1AuthEnv): Promise<string> {
  const sent: AuthEmailDispatch[] = [];
  const auth = createD1AuthHandlers({
    onSendAuthEmail: (d) => {
      sent.push(d);
    },
  });
  await auth.handleJoin(postJson("/api/auth/join", { email }), d1Env);
  const res = await auth.handleVerify(postJson("/api/auth/verify", { token: sent[0]!.token }), d1Env);
  return getCookie(res, "cs_session");
}

describe("AI connectors OAuth 2.1 PKCE/DCR & pairing codes (workerd)", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM ai_client_grants"),
      env.DB.prepare("DELETE FROM ai_pairing_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_auth_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_clients"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM community_members"),
    ]);
  });

  it("serves RFC 9728 PRM, RFC 8414 AS metadata, 23 apps, and enforces DCR LRU cap", async () => {
    const handlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      maxDcrClients: 2,
    });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    const prm = (await handlers.handleProtectedResourceMetadata().json()) as {
      resource: string;
      authorization_servers: string[];
    };
    expect(prm.resource).toBe(RESOURCE);
    expect(prm.authorization_servers).toEqual([ORIGIN]);

    const asMeta = (await handlers.handleAuthorizationServerMetadata().json()) as {
      code_challenge_methods_supported: string[];
    };
    expect(asMeta.code_challenge_methods_supported).toEqual(["S256"]);

    const apps = (await handlers.handleListApps().json()) as { apps: Array<{ id: string }> };
    expect(apps.apps).toHaveLength(23);

    // Reject banned redirect URI
    const badReg = await handlers.handleRegister(
      postJson("/api/ai-oauth/register", {
        client_name: "Bad",
        redirect_uris: ["javascript:alert(1)"],
      }),
      d1Env,
    );
    expect(badReg.status).toBe(400);

    // Register 3 clients with maxDcrClients=2 -> oldest evicted
    const r1 = await registerDcrClient(
      env.DB,
      { clientName: "Oldest", redirectUris: ["http://127.0.0.1/cb"] },
      { maxClients: 2, now: new Date("2026-12-25T10:00:00Z") },
    );
    const r2 = await registerDcrClient(
      env.DB,
      { clientName: "Second", redirectUris: ["http://127.0.0.1/cb"] },
      { maxClients: 2, now: new Date("2026-12-25T10:01:00Z") },
    );
    const r3 = await registerDcrClient(
      env.DB,
      { clientName: "Newest", redirectUris: ["http://127.0.0.1/cb"] },
      { maxClients: 2, now: new Date("2026-12-25T10:02:00Z") },
    );
    expect(r1.ok && r2.ok && r3.ok).toBe(true);
    const rows = await env.DB.prepare("SELECT client_name FROM ai_oauth_clients ORDER BY client_name ASC").all<{
      client_name: string;
    }>();
    expect(rows.results?.map((r) => r.client_name)).toEqual(["Newest", "Second"]);

    // Active clients with live refresh tokens MUST NOT be evicted even after access token expiry.
    const memberCookie = await createSignedInMember("active-dcr@example.org", d1Env);
    const activeHandlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      maxDcrClients: 1,
      accessTokenTtlSeconds: 60,
      refreshTokenTtlSeconds: 86_400,
      now: () => new Date("2026-12-25T10:00:00Z"),
    });
    await env.DB.prepare("DELETE FROM ai_oauth_clients").run();
    const actReg = (await (
      await activeHandlers.handleRegister(
        postJson("/api/ai-oauth/register", {
          client_name: "Active Client",
          redirect_uris: ["http://127.0.0.1/cb"],
          scope: "mcp:read",
        }),
        d1Env,
      )
    ).json()) as { client_id: string };
    const pkceAct = await createPkce();
    const actCode = (await (
      await activeHandlers.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: actReg.client_id,
            redirect_uri: "http://127.0.0.1/cb",
            code_challenge: pkceAct.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read",
          },
          memberCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };
    await activeHandlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: actCode.code,
        client_id: actReg.client_id,
        redirect_uri: "http://127.0.0.1/cb",
        code_verifier: pkceAct.codeVerifier,
      }),
      d1Env,
    );

    // 2 hours later: access token expired, refresh token still live -> 503 client_capacity_exceeded.
    const laterHandlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      maxDcrClients: 1,
      now: () => new Date("2026-12-25T12:00:00Z"),
    });
    const capRes = await laterHandlers.handleRegister(
      postJson("/api/ai-oauth/register", {
        client_name: "Attacker Client",
        redirect_uris: ["http://127.0.0.1/cb"],
        scope: "mcp:read",
      }),
      d1Env,
    );
    expect(capRes.status).toBe(503);
    expect(await capRes.json()).toEqual({ error: "client_capacity_exceeded" });

    // Unknown ai_client_id in authorize returns 400 invalid_ai_client
    const badAi = await laterHandlers.handleAuthorize(
      postJson(
        "/api/ai-oauth/authorize",
        {
          client_id: actReg.client_id,
          redirect_uri: "http://127.0.0.1/cb",
          code_challenge: pkceAct.codeChallenge,
          code_challenge_method: "S256",
          scope: "mcp:read",
          ai_client_id: "not-a-real-ai-app",
        },
        memberCookie,
      ),
      d1Env,
    );
    expect(badAi.status).toBe(400);
    expect(await badAi.json()).toEqual({ error: "invalid_ai_client" });

    // Optional client_name defaults cleanly (RFC 7591 §2), and read-only default pairing intersects scopesSupported
    const unnamedReg = await handlers.handleRegister(
      postJson("/api/ai-oauth/register", {
        ai_client_id: "goose",
        redirect_uris: ["http://127.0.0.1/cb"],
        scope: "mcp:read",
      }),
      d1Env,
    );
    expect(unnamedReg.status).toBe(201);
    const unnamedBody = (await unnamedReg.json()) as { client_name: string; client_id: string };
    expect(unnamedBody.client_name).toBe("Goose");

    const roHandlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: "https://mcp.example.org",
      scopesSupported: ["mcp:read"],
    });
    const roPair = await roHandlers.handleCreatePairingCode(
      postJson("/api/ai-oauth/pairing/create", { ai_client_id: "ollama" }, memberCookie),
      d1Env,
    );
    expect(roPair.status).toBe(201);
    expect(((await roPair.json()) as { scope: string }).scope).toBe("mcp:read");

    // Bare origin resource URI preserves exact string across authorize -> token exchange
    const barePkce = await createPkce();
    const bareAuth = (await (
      await roHandlers.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: unnamedBody.client_id,
            redirect_uri: "http://127.0.0.1/cb",
            code_challenge: barePkce.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read",
            resource: "https://mcp.example.org",
          },
          memberCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };
    const bareTok = await roHandlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: bareAuth.code,
        client_id: unnamedBody.client_id,
        redirect_uri: "http://127.0.0.1/cb",
        code_verifier: barePkce.codeVerifier,
        resource: "https://mcp.example.org",
      }),
      d1Env,
    );
    expect(bareTok.status).toBe(200);

    // Client with valid access token but expired refresh token stays protected from LRU eviction
    await env.DB.batch([
      env.DB.prepare("DELETE FROM ai_client_grants"),
      env.DB.prepare("DELETE FROM ai_oauth_auth_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_clients"),
    ]);
    const shortRefresh = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      maxDcrClients: 2,
      accessTokenTtlSeconds: 3_600,
      refreshTokenTtlSeconds: 600,
      now: () => new Date("2026-12-25T10:00:00Z"),
    });
    const sr1 = (await (
      await shortRefresh.handleRegister(
        postJson("/api/ai-oauth/register", {
          client_name: "Live Access",
          redirect_uris: ["http://127.0.0.1/cb"],
          scope: "mcp:read",
        }),
        d1Env,
      )
    ).json()) as { client_id: string };
    const srPkce = await createPkce();
    const srCode = (await (
      await shortRefresh.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: sr1.client_id,
            redirect_uri: "http://127.0.0.1/cb",
            code_challenge: srPkce.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read",
          },
          memberCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };
    await shortRefresh.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: srCode.code,
        client_id: sr1.client_id,
        redirect_uri: "http://127.0.0.1/cb",
        code_verifier: srPkce.codeVerifier,
      }),
      d1Env,
    );
    await registerDcrClient(
      env.DB,
      { clientName: "Idle Newer", redirectUris: ["http://127.0.0.1/cb"] },
      { maxClients: 2, now: new Date("2026-12-25T10:05:00Z") },
    );
    const afterEvict = await registerDcrClient(
      env.DB,
      { clientName: "Third", redirectUris: ["http://127.0.0.1/cb"] },
      { maxClients: 2, now: new Date("2026-12-25T10:20:00Z") },
    );
    expect(afterEvict.ok).toBe(true);
    const surviving = await env.DB.prepare(
      "SELECT client_name FROM ai_oauth_clients ORDER BY client_name ASC",
    ).all<{ client_name: string }>();
    expect(surviving.results?.map((r) => r.client_name)).toEqual(["Live Access", "Third"]);
  });

  it("completes OAuth 2.1 PKCE S256 authorize -> token -> refresh rotation and rejects plain/replay/escalation", async () => {
    const handlers = createAiConnectorHandlers({ issuer: ORIGIN, resource: RESOURCE });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const sessionCookie = await createSignedInMember("alice@example.org", d1Env);

    const regRes = await handlers.handleRegister(
      postJson("/api/ai-oauth/register", {
        client_name: "Goose Local",
        ai_client_id: "goose",
        redirect_uris: ["http://127.0.0.1/callback"],
        scope: "mcp:read mcp:tools",
      }),
      d1Env,
    );
    expect(regRes.status).toBe(201);
    const client = (await regRes.json()) as { client_id: string };

    // Reject plain PKCE
    const pkce = await createPkce();
    const plainRes = await handlers.handleAuthorize(
      postJson(
        "/api/ai-oauth/authorize",
        {
          client_id: client.client_id,
          redirect_uri: "http://127.0.0.1:43210/callback",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "plain",
          scope: "mcp:read",
        },
        sessionCookie,
      ),
      d1Env,
    );
    expect(plainRes.status).toBe(400);

    // Issue code with RFC 8252 ephemeral port redirect
    const authRes = await handlers.handleAuthorize(
      postJson(
        "/api/ai-oauth/authorize",
        {
          client_id: client.client_id,
          redirect_uri: "http://127.0.0.1:43210/callback",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "S256",
          scope: "mcp:read mcp:tools",
          resource: RESOURCE,
          state: "st-1",
        },
        sessionCookie,
      ),
      d1Env,
    );
    expect(authRes.status).toBe(200);
    const issued = (await authRes.json()) as { code: string };

    // Wrong verifier burns the code atomically
    const badPkce = await createPkce();
    const wrongExchange = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: issued.code,
        client_id: client.client_id,
        redirect_uri: "http://127.0.0.1:43210/callback",
        code_verifier: badPkce.codeVerifier,
      }),
      d1Env,
    );
    expect(wrongExchange.status).toBe(400);
    const retryGood = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: issued.code,
        client_id: client.client_id,
        redirect_uri: "http://127.0.0.1:43210/callback",
        code_verifier: pkce.codeVerifier,
      }),
      d1Env,
    );
    expect(retryGood.status).toBe(400);

    // Fresh auth code -> valid exchange -> verify SHA-256-only storage
    const pkce2 = await createPkce();
    const auth2 = (await (
      await handlers.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: client.client_id,
            redirect_uri: "http://127.0.0.1:43210/callback",
            code_challenge: pkce2.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read mcp:tools",
            resource: RESOURCE,
          },
          sessionCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };

    const tokRes = await handlers.handleToken(
      new Request(`${ORIGIN}/api/ai-oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: auth2.code,
          client_id: client.client_id,
          redirect_uri: "http://127.0.0.1:43210/callback",
          code_verifier: pkce2.codeVerifier,
          resource: RESOURCE,
        }).toString(),
      }),
      d1Env,
    );
    expect(tokRes.status).toBe(200);
    const tokens = (await tokRes.json()) as {
      access_token: string;
      refresh_token: string;
      grant_id: string;
    };

    const stored = await env.DB.prepare(
      "SELECT access_token_hash, refresh_token_hash FROM ai_client_grants WHERE id = ?",
    )
      .bind(tokens.grant_id)
      .first<{ access_token_hash: string; refresh_token_hash: string }>();
    expect(stored?.access_token_hash).toBe(await sha256Hex(tokens.access_token));
    expect(stored?.refresh_token_hash).toBe(await sha256Hex(tokens.refresh_token));

    // Scope escalation on refresh fails
    const escalate = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: client.client_id,
        scope: "mcp:write",
      }),
      d1Env,
    );
    expect(escalate.status).toBe(400);

    // Valid refresh rotates tokens and invalidates old refresh token
    const rotatedRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: client.client_id,
        scope: "mcp:read",
      }),
      d1Env,
    );
    expect(rotatedRes.status).toBe(200);
    const rotated = (await rotatedRes.json()) as { access_token: string; refresh_token: string };
    expect(rotated.access_token).not.toBe(tokens.access_token);

    const replayRefresh = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: client.client_id,
      }),
      d1Env,
    );
    expect(replayRefresh.status).toBe(400);

    // Split-auth /mcp guard: anonymous allowed only when header omitted
    const anonOk = await handlers.authorizeMcpRequest(new Request(RESOURCE), d1Env, {
      allowAnonymousReadOnly: true,
    });
    expect(anonOk.ok && anonOk.anonymous).toBe(true);

    // Insufficient scope -> 403 with WWW-Authenticate
    const lowScope = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${rotated.access_token}` } }),
      d1Env,
      { allowAnonymousReadOnly: true, requiredScopes: ["mcp:tools"] },
    );
    expect(lowScope.ok).toBe(false);
    if (!lowScope.ok) {
      expect(lowScope.response.status).toBe(403);
      expect(lowScope.response.headers.get("WWW-Authenticate")).toContain("insufficient_scope");
    }

    // RFC 7009 revoke invalidates access token; never downgraded to anonymous
    const revokeRes = await handlers.handleRevoke(
      postJson("/api/ai-oauth/revoke", { token: rotated.access_token, client_id: client.client_id }),
      d1Env,
    );
    expect(revokeRes.status).toBe(200);
    const afterRevoke = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${rotated.access_token}` } }),
      d1Env,
      { allowAnonymousReadOnly: true },
    );
    expect(afterRevoke.ok).toBe(false);
    if (!afterRevoke.ok) {
      expect(afterRevoke.response.status).toBe(401);
      expect(afterRevoke.response.headers.get("WWW-Authenticate")).toContain("resource_metadata=");
    }
  });

  it("handles 1-time pairing-code linking, expiry, mismatch, cross-member isolation, and 1-click revoke", async () => {
    let clock = new Date("2026-12-25T12:00:00Z");
    const handlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      now: () => clock,
    });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const aliceCookie = await createSignedInMember("alice@example.org", d1Env);
    const bobCookie = await createSignedInMember("bob@example.org", d1Env);

    // Create pairing code for Ollama
    const createRes = await handlers.handleCreatePairingCode(
      postJson(
        "/api/ai-oauth/pairing/create",
        { ai_client_id: "ollmcp", label: "Mac Mini", scope: "mcp:read mcp:tools", ttl_seconds: 120 },
        aliceCookie,
      ),
      d1Env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { pairing_code: string; ai_client_id: string };
    expect(created.ai_client_id).toBe("ollama");

    // Wrong ai_client_id rejected without burning code
    const wrongApp = await handlers.handleRedeemPairingCode(
      postJson("/api/ai-oauth/pairing/redeem", {
        pairing_code: created.pairing_code,
        ai_client_id: "claude",
      }),
      d1Env,
    );
    expect(wrongApp.status).toBe(400);

    // Redeem with matching app succeeds
    const redeemRes = await handlers.handleRedeemPairingCode(
      postJson("/api/ai-oauth/pairing/redeem", {
        pairing_code: created.pairing_code.toLowerCase(),
        ai_client_id: "ollama",
      }),
      d1Env,
    );
    expect(redeemRes.status).toBe(200);
    const redeemed = (await redeemRes.json()) as { access_token: string; grant_id: string };

    // Single-use replay fails
    const replay = await handlers.handleRedeemPairingCode(
      postJson("/api/ai-oauth/pairing/redeem", { pairing_code: created.pairing_code }),
      d1Env,
    );
    expect(replay.status).toBe(400);

    // Expired pairing code fails
    const expiringRes = await handlers.handleCreatePairingCode(
      postJson("/api/ai-oauth/pairing/create", { ai_client_id: "jan", ttl_seconds: 60 }, aliceCookie),
      d1Env,
    );
    const expiring = (await expiringRes.json()) as { pairing_code: string };
    clock = new Date(clock.getTime() + 61_000);
    const expiredRedeem = await handlers.handleRedeemPairingCode(
      postJson("/api/ai-oauth/pairing/redeem", { pairing_code: expiring.pairing_code }),
      d1Env,
    );
    expect(expiredRedeem.status).toBe(400);

    // List grants omits token hashes
    const listRes = await handlers.handleListGrants(
      new Request(`${ORIGIN}/api/ai-oauth/grants`, { headers: { Cookie: aliceCookie } }),
      d1Env,
    );
    const listText = await listRes.text();
    expect(listText).not.toContain("access_token_hash");
    expect(listText).not.toContain(await sha256Hex(redeemed.access_token));

    // Bob cannot revoke Alice's grant
    const bobRevoke = await handlers.handleRevokeGrant(
      postJson("/api/ai-oauth/grants/revoke", { grant_id: redeemed.grant_id }, bobCookie),
      d1Env,
    );
    expect((await bobRevoke.json()) as { revoked: number }).toEqual({ ok: true, revoked: 0 });

    // Alice 1-click revoke succeeds and invalidates Bearer token
    const aliceRevoke = await handlers.handleRevokeGrant(
      postJson("/api/ai-oauth/grants/revoke", { ai_client_id: "ollama" }, aliceCookie),
      d1Env,
    );
    expect((await aliceRevoke.json()) as { revoked: number }).toEqual({ ok: true, revoked: 1 });

    const denied = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${redeemed.access_token}` } }),
      d1Env,
    );
    expect(denied.ok).toBe(false);

    // Confirm founders_waitlist table remains absent and untouched
    const tableCheck = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name='founders_waitlist'",
    ).first();
    expect(tableCheck).toBeNull();
  });

  it("handles non-finite pairing ttlSeconds and filters expired grants by default", async () => {
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    await createSignedInMember("grants@example.org", d1Env);
    const member = await env.DB.prepare("SELECT id FROM community_members WHERE email = ?")
      .bind("grants@example.org")
      .first<{ id: string }>();
    const memberId = member!.id;
    const now = new Date("2026-12-26T12:00:00Z");
    const expectedExpiry = new Date(
      now.getTime() + DEFAULT_PAIRING_CODE_TTL_SECONDS * 1000,
    ).toISOString();

    const nanTtl = await createPairingCode(env.DB, {
      memberId,
      aiClientId: "gemini-cli",
      ttlSeconds: Number.NaN,
      pepper: TEST_PEPPER,
      now,
    });
    expect(nanTtl.ok).toBe(true);
    if (nanTtl.ok) {
      expect(nanTtl.aiClientId).toBe("gemini");
      expect(nanTtl.expiresAt).toBe(expectedExpiry);
    }

    const infTtl = await createPairingCode(env.DB, {
      memberId,
      aiClientId: "hermes",
      ttlSeconds: Number.POSITIVE_INFINITY,
      pepper: TEST_PEPPER,
      now,
    });
    expect(infTtl.ok).toBe(true);
    if (infTtl.ok) {
      expect(infTtl.expiresAt).toBe(expectedExpiry);
    }

    const pastIso = new Date(now.getTime() - 60_000).toISOString();
    const futureIso = new Date(now.getTime() + 3_600_000).toISOString();
    const nowIso = now.toISOString();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO ai_client_grants
           (id, member_id, ai_client_id, link_method, scopes, access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at, revoked_at, created_at, updated_at)
         VALUES
           ('g-expired-both', ?, 'hermes', 'pairing_code', '["mcp:read"]', 'at-1', 'rt-1', ?, ?, NULL, ?, ?),
           ('g-expired-null-rt', ?, 'goose', 'pairing_code', '["mcp:read"]', 'at-2', NULL, ?, NULL, NULL, ?, ?),
           ('g-refresh-live', ?, 'claude', 'pairing_code', '["mcp:read"]', 'at-3', 'rt-3', ?, ?, NULL, ?, ?),
           ('g-access-live', ?, 'antigravity', 'pairing_code', '["mcp:read"]', 'at-4', NULL, ?, NULL, NULL, ?, ?)`,
      ).bind(
        memberId,
        pastIso,
        pastIso,
        nowIso,
        nowIso,
        memberId,
        pastIso,
        nowIso,
        nowIso,
        memberId,
        pastIso,
        futureIso,
        nowIso,
        nowIso,
        memberId,
        futureIso,
        nowIso,
        nowIso,
      ),
    ]);

    const active = await listMemberAiGrants(env.DB, memberId, { now });
    expect(active.map((g) => g.id).sort()).toEqual(["g-access-live", "g-refresh-live"]);

    const withExpired = await listMemberAiGrants(env.DB, memberId, {
      includeExpired: true,
      now,
    });
    expect(withExpired.map((g) => g.id).sort()).toEqual([
      "g-access-live",
      "g-expired-both",
      "g-expired-null-rt",
      "g-refresh-live",
    ]);
  });

  it("preserves original approved refresh_scopes across downscoped refreshes (#19)", async () => {
    const handlers = createAiConnectorHandlers({ issuer: ORIGIN, resource: RESOURCE });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const sessionCookie = await createSignedInMember("refresh-scopes@example.org", d1Env);

    const reg = (await (
      await handlers.handleRegister(
        postJson("/api/ai-oauth/register", {
          client_name: "Scope Rotation Client",
          redirect_uris: ["http://127.0.0.1/callback"],
          scope: "mcp:read mcp:tools",
        }),
        d1Env,
      )
    ).json()) as { client_id: string };
    const pkce = await createPkce();
    const auth = (await (
      await handlers.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: reg.client_id,
            redirect_uri: "http://127.0.0.1:41111/callback",
            code_challenge: pkce.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read mcp:tools",
            resource: RESOURCE,
          },
          sessionCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };
    const initial = (await (
      await handlers.handleToken(
        postJson("/api/ai-oauth/token", {
          grant_type: "authorization_code",
          code: auth.code,
          client_id: reg.client_id,
          redirect_uri: "http://127.0.0.1:41111/callback",
          code_verifier: pkce.codeVerifier,
        }),
        d1Env,
      )
    ).json()) as { access_token: string; refresh_token: string; grant_id: string; scope: string };
    expect(initial.scope).toBe("mcp:read mcp:tools");

    // Narrow access token scope to mcp:read.
    const narrowRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: initial.refresh_token,
        client_id: reg.client_id,
        scope: "mcp:read",
      }),
      d1Env,
    );
    expect(narrowRes.status).toBe(200);
    const narrow = (await narrowRes.json()) as {
      access_token: string;
      refresh_token: string;
      scope: string;
    };
    expect(narrow.scope).toBe("mcp:read");

    // Narrowed access token can read, but cannot invoke mcp:tools.
    const allowedRead = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${narrow.access_token}` } }),
      d1Env,
      { requiredScopes: ["mcp:read"] },
    );
    expect(allowedRead.ok).toBe(true);

    const deniedTools = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${narrow.access_token}` } }),
      d1Env,
      { requiredScopes: ["mcp:tools"] },
    );
    expect(deniedTools.ok).toBe(false);
    if (!deniedTools.ok) expect(deniedTools.response.status).toBe(403);

    // Subsequent refresh requesting original mcp:tools succeeds again (RFC 6749 §6).
    const restoredRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: narrow.refresh_token,
        client_id: reg.client_id,
        scope: "mcp:read mcp:tools",
      }),
      d1Env,
    );
    expect(restoredRes.status).toBe(200);
    const restored = (await restoredRes.json()) as {
      access_token: string;
      refresh_token: string;
      scope: string;
    };
    expect(restored.scope).toBe("mcp:read mcp:tools");
    const allowedTools = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${restored.access_token}` } }),
      d1Env,
      { requiredScopes: ["mcp:tools"] },
    );
    expect(allowedTools.ok).toBe(true);

    // Escalation beyond originally approved refresh_scopes is still rejected.
    const escalated = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: restored.refresh_token,
        client_id: reg.client_id,
        scope: "mcp:write",
      }),
      d1Env,
    );
    expect(escalated.status).toBe(400);

    // Legacy row with refresh_scopes IS NULL backfills atomically via COALESCE(refresh_scopes, ?).
    await env.DB.prepare("UPDATE ai_client_grants SET refresh_scopes = NULL WHERE id = ?")
      .bind(initial.grant_id)
      .run();
    const legacyNarrowRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: restored.refresh_token,
        client_id: reg.client_id,
        scope: "mcp:read",
      }),
      d1Env,
    );
    expect(legacyNarrowRes.status).toBe(200);
    const legacyNarrow = (await legacyNarrowRes.json()) as { refresh_token: string };
    const backfilled = await env.DB.prepare(
      "SELECT scopes, refresh_scopes FROM ai_client_grants WHERE id = ?",
    )
      .bind(initial.grant_id)
      .first<{ scopes: string; refresh_scopes: string | null }>();
    expect(JSON.parse(backfilled!.scopes)).toEqual(["mcp:read"]);
    expect(JSON.parse(backfilled!.refresh_scopes!)).toEqual(["mcp:read", "mcp:tools"]);

    const legacyRestoreRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "refresh_token",
        refresh_token: legacyNarrow.refresh_token,
        client_id: reg.client_id,
      }),
      d1Env,
    );
    expect(legacyRestoreRes.status).toBe(200);
    expect(((await legacyRestoreRes.json()) as { scope: string }).scope).toBe("mcp:read mcp:tools");
  });

  it("normalizes equivalent HTTP(S) resource URLs on exchange, pairing, and MCP verification (#20)", async () => {
    const handlers = createAiConnectorHandlers({ issuer: ORIGIN, resource: RESOURCE });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const sessionCookie = await createSignedInMember("resource-norm@example.org", d1Env);

    const reg = (await (
      await handlers.handleRegister(
        postJson("/api/ai-oauth/register", {
          client_name: "Resource Norm Client",
          redirect_uris: ["http://127.0.0.1/callback"],
          scope: "mcp:read",
        }),
        d1Env,
      )
    ).json()) as { client_id: string };

    // Authorize with uppercase host + explicit default :443 port
    const pkce = await createPkce();
    const auth = (await (
      await handlers.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: reg.client_id,
            redirect_uri: "http://127.0.0.1:42222/callback",
            code_challenge: pkce.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read",
            resource: "HTTPS://AUTH.EXAMPLE.ORG:443/mcp",
          },
          sessionCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };

    // Token exchange with canonical resource URL succeeds
    const tokRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: auth.code,
        client_id: reg.client_id,
        redirect_uri: "http://127.0.0.1:42222/callback",
        code_verifier: pkce.codeVerifier,
        resource: RESOURCE,
      }),
      d1Env,
    );
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as { access_token: string; grant_id: string };

    const stored = await env.DB.prepare("SELECT resource FROM ai_client_grants WHERE id = ?")
      .bind(tok.grant_id)
      .first<{ resource: string }>();
    expect(stored?.resource).toBe(RESOURCE);

    // Distinct path is still rejected on code exchange
    const pkceDiff = await createPkce();
    const authDiff = (await (
      await handlers.handleAuthorize(
        postJson(
          "/api/ai-oauth/authorize",
          {
            client_id: reg.client_id,
            redirect_uri: "http://127.0.0.1:42222/callback",
            code_challenge: pkceDiff.codeChallenge,
            code_challenge_method: "S256",
            scope: "mcp:read",
            resource: RESOURCE,
          },
          sessionCookie,
        ),
        d1Env,
      )
    ).json()) as { code: string };
    const badPathTok = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code: authDiff.code,
        client_id: reg.client_id,
        redirect_uri: "http://127.0.0.1:42222/callback",
        code_verifier: pkceDiff.codeVerifier,
        resource: "https://auth.example.org/other",
      }),
      d1Env,
    );
    expect(badPathTok.status).toBe(400);

    // Pairing code with :443 default port normalizes and passes authorizeMcpRequest
    const pairCreate = (await (
      await handlers.handleCreatePairingCode(
        postJson(
          "/api/ai-oauth/pairing/create",
          {
            ai_client_id: "goose",
            scope: "mcp:read",
            resource: "https://AUTH.EXAMPLE.ORG:443/mcp",
          },
          sessionCookie,
        ),
        d1Env,
      )
    ).json()) as { pairing_code: string };
    const pairRedeem = (await (
      await handlers.handleRedeemPairingCode(
        postJson("/api/ai-oauth/pairing/redeem", {
          pairing_code: pairCreate.pairing_code,
          ai_client_id: "goose",
        }),
        d1Env,
      )
    ).json()) as { access_token: string; grant_id: string };
    const mcpOk = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${pairRedeem.access_token}` } }),
      d1Env,
    );
    expect(mcpOk.ok).toBe(true);

    // Simulate legacy unnormalized row in D1 -> MCP verification matches :443 equivalent
    await env.DB.prepare("UPDATE ai_client_grants SET resource = ? WHERE id = ?")
      .bind("https://AUTH.EXAMPLE.ORG:443/mcp", pairRedeem.grant_id)
      .run();
    const legacyOk = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${pairRedeem.access_token}` } }),
      d1Env,
    );
    expect(legacyOk.ok).toBe(true);

    // Different resource path on server rejects token
    const otherHandlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: "https://auth.example.org/other",
    });
    const mcpDenied = await otherHandlers.authorizeMcpRequest(
      new Request("https://auth.example.org/other", {
        headers: { Authorization: `Bearer ${tok.access_token}` },
      }),
      d1Env,
    );
    expect(mcpDenied.ok).toBe(false);
    if (!mcpDenied.ok) expect(mcpDenied.response.status).toBe(401);
  });

  it("supports browser GET /authorize, login redirect, CIMD, consent modes, and 302 loopback callback (PQ-15)", async () => {
    const cimdClientId = "https://demo-mcp.example/oauth/client-metadata.json";
    const cimdFetch: typeof fetch = async (input) => {
      if (String(input) !== cimdClientId) return new Response(null, { status: 404 });
      return new Response(
        JSON.stringify({
          client_id: cimdClientId,
          client_name: 'Demo <MCP> & "Friends"',
          client_uri: "https://demo-mcp.example",
          redirect_uris: ["http://127.0.0.1/callback"],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          scope: "mcp:read mcp:tools",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const handlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      cimdFetch,
    });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const sessionCookie = await createSignedInMember("browser-ai@example.org", d1Env);
    const pkce = await createPkce();
    const callbackUri = "http://127.0.0.1:43210/callback";

    // Invalid client_id or redirect_uri returns inline 400 with zero redirect
    const badClientGet = await handlers.handleAuthorizeGet(
      new Request(
        `${ORIGIN}/api/ai-oauth/authorize?response_type=code&client_id=missing&redirect_uri=${encodeURIComponent(callbackUri)}`,
        { headers: { Accept: "text/html" } },
      ),
      d1Env,
    );
    expect(badClientGet.status).toBe(400);
    expect(badClientGet.headers.get("Location")).toBeNull();
    expect(badClientGet.headers.get("Content-Type")).toContain("text/html");
    expect(badClientGet.headers.get("Content-Security-Policy")).toContain("default-src 'none'");

    const badRedirectGet = await handlers.handleAuthorizeGet(
      new Request(
        `${ORIGIN}/api/ai-oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent("https://evil.example/cb")}&code_challenge=${pkce.codeChallenge}&code_challenge_method=S256&scope=mcp:read`,
        { headers: { Cookie: sessionCookie } },
      ),
      d1Env,
    );
    expect(badRedirectGet.status).toBe(400);
    expect(badRedirectGet.headers.get("Location")).toBeNull();

    // Unauthenticated GET /authorize redirects 302 to /login?next=...
    const validParams = new URLSearchParams({
      response_type: "code",
      client_id: cimdClientId,
      redirect_uri: callbackUri,
      code_challenge: pkce.codeChallenge,
      code_challenge_method: "S256",
      scope: "mcp:read mcp:tools",
      resource: "https://AUTH.EXAMPLE.ORG:443/mcp",
      state: "st-browser-1",
    });
    const unauthGet = await handlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${validParams.toString()}`),
      d1Env,
    );
    expect(unauthGet.status).toBe(302);
    const loginLoc = new URL(unauthGet.headers.get("Location")!, ORIGIN);
    expect(loginLoc.pathname).toBe("/login");
    expect(loginLoc.searchParams.get("next")).toContain("/api/ai-oauth/authorize?");

    // Authenticated GET /authorize renders escaped, CSP-hardened consent form
    const consentGet = await handlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${validParams.toString()}`, {
        headers: { Cookie: sessionCookie, Accept: "text/html" },
      }),
      d1Env,
    );
    expect(consentGet.status).toBe(200);
    expect(consentGet.headers.get("Cache-Control")).toBe("no-store");
    expect(consentGet.headers.get("X-Frame-Options")).toBe("DENY");
    expect(consentGet.headers.get("Referrer-Policy")).toBe("same-origin");
    expect(consentGet.headers.get("Content-Security-Policy")).toContain(
      "form-action 'self' http://127.0.0.1:43210",
    );
    const html = await consentGet.text();
    expect(html).toContain("Demo &lt;MCP&gt; &amp; &quot;Friends&quot;");
    expect(html).not.toContain("<MCP>");
    expect(html).toContain('name="decision" value="approve"');
    expect(html).toContain('name="decision" value="deny"');

    // Cross-site form POST fails CSRF check
    const csrfPost = await handlers.handleAuthorize(
      new Request(`${ORIGIN}/api/ai-oauth/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://evil.example",
          "Sec-Fetch-Site": "cross-site",
          Cookie: sessionCookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(validParams), decision: "approve" }).toString(),
      }),
      d1Env,
    );
    expect(csrfPost.status).toBe(403);

    // Deny redirects 302 with error=access_denied and state
    const denyPost = await handlers.handleAuthorize(
      new Request(`${ORIGIN}/api/ai-oauth/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: sessionCookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(validParams), decision: "deny" }).toString(),
      }),
      d1Env,
    );
    expect(denyPost.status).toBe(302);
    const denyLoc = new URL(denyPost.headers.get("Location")!);
    expect(denyLoc.origin + denyLoc.pathname).toBe(callbackUri);
    expect(denyLoc.searchParams.get("error")).toBe("access_denied");
    expect(denyLoc.searchParams.get("state")).toBe("st-browser-1");

    // Approve form POST redirects 302 with code + state -> /token -> /mcp authorized
    const approvePost = await handlers.handleAuthorize(
      new Request(`${ORIGIN}/api/ai-oauth/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: sessionCookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(validParams), decision: "approve" }).toString(),
      }),
      d1Env,
    );
    expect(approvePost.status).toBe(302);
    expect(approvePost.headers.get("Referrer-Policy")).toBe("no-referrer");
    const cbUrl = new URL(approvePost.headers.get("Location")!);
    expect(cbUrl.origin + cbUrl.pathname).toBe(callbackUri);
    expect(cbUrl.searchParams.get("state")).toBe("st-browser-1");
    const code = cbUrl.searchParams.get("code")!;
    expect(code.length).toBeGreaterThan(16);

    const tokRes = await handlers.handleToken(
      new Request(`${ORIGIN}/api/ai-oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: cimdClientId,
          redirect_uri: callbackUri,
          code_verifier: pkce.codeVerifier,
          resource: RESOURCE,
        }).toString(),
      }),
      d1Env,
    );
    expect(tokRes.status).toBe(200);
    const tokens = (await tokRes.json()) as { access_token: string };
    const mcpAuth = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${tokens.access_token}` } }),
      d1Env,
      { requiredScopes: ["mcp:read", "mcp:tools"] },
    );
    expect(mcpAuth.ok).toBe(true);

    // Malformed state is never echoed on error redirect
    const badStateGet = await handlers.handleAuthorizeGet(
      new Request(
        `${ORIGIN}/api/ai-oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent(callbackUri)}&code_challenge=${pkce.codeChallenge}&code_challenge_method=S256&state=${encodeURIComponent("bad\nstate")}`,
        { headers: { Cookie: sessionCookie } },
      ),
      d1Env,
    );
    expect(badStateGet.status).toBe(302);
    const badStateLoc = new URL(badStateGet.headers.get("Location")!);
    expect(badStateLoc.searchParams.get("error")).toBe("invalid_request");
    expect(badStateLoc.searchParams.get("state")).toBeNull();

    // Custom renderConsent and consentPath modes
    const customRenderHandlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      cimdFetch,
      renderConsent: (ctx) =>
        new Response(JSON.stringify({ custom: true, clientId: ctx.client.clientId }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    const customRes = await customRenderHandlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${validParams.toString()}`, {
        headers: { Cookie: sessionCookie },
      }),
      d1Env,
    );
    expect(customRes.status).toBe(200);
    expect(customRes.headers.get("Cache-Control")).toBe("no-store");
    expect(await customRes.json()).toEqual({ custom: true, clientId: cimdClientId });

    const redirectConsentHandlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      cimdFetch,
      consentPath: "/oauth/consent",
    });
    const redirConsentRes = await redirectConsentHandlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${validParams.toString()}`, {
        headers: { Cookie: sessionCookie },
      }),
      d1Env,
    );
    expect(redirConsentRes.status).toBe(302);
    const consentLoc = new URL(redirConsentRes.headers.get("Location")!, ORIGIN);
    expect(consentLoc.pathname).toBe("/oauth/consent");
    expect(consentLoc.searchParams.get("client_id")).toBe(cimdClientId);

    // Alias-family grant revocation revokes legacy alias rows too
    await env.DB.prepare(
      `INSERT INTO ai_client_grants
         (id, member_id, ai_client_id, link_method, scopes, refresh_scopes, access_token_hash, access_expires_at, created_at, updated_at)
       SELECT 'g-alias-1', id, 'gemini-cli', 'pairing_code', '["mcp:read"]', '["mcp:read"]', 'at-alias-1', '2030-01-01T00:00:00Z', '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z'
       FROM community_members WHERE email = 'browser-ai@example.org'`,
    ).run();
    const geminiRevoke = await handlers.handleRevokeGrant(
      postJson("/api/ai-oauth/grants/revoke", { ai_client_id: "gemini" }, sessionCookie),
      d1Env,
    );
    expect(await geminiRevoke.json()).toEqual({ ok: true, revoked: 1 });

    await env.DB.prepare(
      `INSERT INTO ai_client_grants
         (id, member_id, ai_client_id, link_method, scopes, refresh_scopes, access_token_hash, access_expires_at, created_at, updated_at)
       SELECT 'g-alias-2', id, 'windsurf', 'pairing_code', '["mcp:read"]', '["mcp:read"]', 'at-alias-2', '2030-01-01T00:00:00Z', '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z'
       FROM community_members WHERE email = 'browser-ai@example.org'`,
    ).run();
    const antigravityRevoke = await handlers.handleRevokeGrant(
      postJson("/api/ai-oauth/grants/revoke", { ai_client_id: "antigravity" }, sessionCookie),
      d1Env,
    );
    expect(await antigravityRevoke.json()).toEqual({ ok: true, revoked: 1 });
  });

  it("authorizes approved MCP subpath grants directionally and caches CIMD clientUri safely", async () => {
    const cimdClientId = "https://cached-mcp.example/oauth/client-metadata.json";
    let cimdFetchCount = 0;
    const cimdFetch: typeof fetch = async (input) => {
      cimdFetchCount += 1;
      if (String(input) !== cimdClientId) return new Response(null, { status: 404 });
      return new Response(
        JSON.stringify({
          client_id: cimdClientId,
          client_name: "Cached MCP App",
          client_uri: "https://cached-mcp.example/",
          redirect_uris: ["http://127.0.0.1/callback"],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          scope: "mcp:read mcp:tools",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const observedClientUris: Array<string | null> = [];
    const handlers = createAiConnectorHandlers({
      issuer: ORIGIN,
      resource: RESOURCE,
      cimdFetch,
      renderConsent: (ctx) => {
        observedClientUris.push(ctx.clientUri);
        return new Response(JSON.stringify({ clientUri: ctx.clientUri }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const sessionCookie = await createSignedInMember("subpath-cimd@example.org", d1Env);
    const pkce = await createPkce();
    const callbackUri = "http://127.0.0.1:44444/callback";
    const subpathResource = `${RESOURCE}/alpha`;
    const params = new URLSearchParams({
      response_type: "code",
      client_id: cimdClientId,
      redirect_uri: callbackUri,
      code_challenge: pkce.codeChallenge,
      code_challenge_method: "S256",
      scope: "mcp:read",
      resource: subpathResource,
      state: "sub-1",
    });

    // Unauthenticated GET /authorize redirects to /login with ZERO outbound CIMD fetches.
    const unauth = await handlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${params.toString()}`),
      d1Env,
    );
    expect(unauth.status).toBe(302);
    expect(unauth.headers.get("Location")).toContain("/login?next=");
    expect(cimdFetchCount).toBe(0);

    // Cold authenticated GET fetches CIMD once and passes clientUri.
    const cold = await handlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${params.toString()}`, {
        headers: { Cookie: sessionCookie },
      }),
      d1Env,
    );
    expect(cold.status).toBe(200);
    expect(cimdFetchCount).toBe(1);

    // Warm authenticated GET hits D1 cache (no second fetch) and preserves clientUri.
    const warm = await handlers.handleAuthorizeGet(
      new Request(`${ORIGIN}/api/ai-oauth/authorize?${params.toString()}`, {
        headers: { Cookie: sessionCookie },
      }),
      d1Env,
    );
    expect(warm.status).toBe(200);
    expect(cimdFetchCount).toBe(1);
    expect(observedClientUris).toEqual([
      "https://cached-mcp.example/",
      "https://cached-mcp.example/",
    ]);

    // Authenticated GET with unregistered redirect_uri returns inline 400 with zero redirect.
    const badRedir = await handlers.handleAuthorizeGet(
      new Request(
        `${ORIGIN}/api/ai-oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent("https://evil.example/cb")}&code_challenge=${pkce.codeChallenge}&code_challenge_method=S256`,
        { headers: { Cookie: sessionCookie } },
      ),
      d1Env,
    );
    expect(badRedir.status).toBe(400);
    expect(badRedir.headers.get("Location")).toBeNull();

    // Approve subpath grant -> token exchange -> authorizeMcpRequest directional checks.
    const approve = await handlers.handleAuthorize(
      new Request(`${ORIGIN}/api/ai-oauth/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: sessionCookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(params), decision: "approve" }).toString(),
      }),
      d1Env,
    );
    expect(approve.status).toBe(302);
    const code = new URL(approve.headers.get("Location")!).searchParams.get("code")!;

    const tokRes = await handlers.handleToken(
      postJson("/api/ai-oauth/token", {
        grant_type: "authorization_code",
        code,
        client_id: cimdClientId,
        redirect_uri: callbackUri,
        code_verifier: pkce.codeVerifier,
        resource: subpathResource,
      }),
      d1Env,
    );
    expect(tokRes.status).toBe(200);
    const { access_token } = (await tokRes.json()) as { access_token: string };

    // Exact approved subpath (with and without query) succeeds.
    expect(
      (
        await handlers.authorizeMcpRequest(
          new Request(subpathResource, { headers: { Authorization: `Bearer ${access_token}` } }),
          d1Env,
        )
      ).ok,
    ).toBe(true);
    expect(
      (
        await handlers.authorizeMcpRequest(
          new Request(`${subpathResource}?session=1`, {
            headers: { Authorization: `Bearer ${access_token}` },
          }),
          d1Env,
        )
      ).ok,
    ).toBe(true);

    // Parent /mcp and sibling /mcp/beta are rejected with 401.
    const parentDenied = await handlers.authorizeMcpRequest(
      new Request(RESOURCE, { headers: { Authorization: `Bearer ${access_token}` } }),
      d1Env,
    );
    expect(parentDenied.ok).toBe(false);
    if (!parentDenied.ok) expect(parentDenied.response.status).toBe(401);

    const siblingDenied = await handlers.authorizeMcpRequest(
      new Request(`${RESOURCE}/beta`, { headers: { Authorization: `Bearer ${access_token}` } }),
      d1Env,
    );
    expect(siblingDenied.ok).toBe(false);
    if (!siblingDenied.ok) expect(siblingDenied.response.status).toBe(401);
  });
});
