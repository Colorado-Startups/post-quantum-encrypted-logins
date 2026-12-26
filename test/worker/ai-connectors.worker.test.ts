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

  it("serves RFC 9728 PRM, RFC 8414 AS metadata, 20 apps, and enforces DCR LRU cap", async () => {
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
    expect(apps.apps).toHaveLength(20);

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
      expect(nanTtl.aiClientId).toBe("antigravity");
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
});
