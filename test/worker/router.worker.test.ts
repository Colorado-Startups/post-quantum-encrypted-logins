import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  STEP_UP_HEADER,
  createMemoryRateLimiter,
  hashEmailForSuppression,
  isEmailSuppressed,
  type AuthEmailDispatch,
  type D1AuthEnv,
} from "../../packages/cloudflare-d1/index.js";
import {
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
} from "../../packages/core/index.js";
import { createPqAuthWorker } from "../../packages/router/index.js";
import { generateTotpCode } from "../../packages/totp/index.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "worker-router-pepper-value-only";

function sameOriginHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    Origin: ORIGIN,
    "Sec-Fetch-Site": "same-origin",
    "CF-Connecting-IP": "203.0.113.42",
    ...extra,
  };
}

function makeJsonReq(
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Request {
  return new Request(`${ORIGIN}${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...sameOriginHeaders(headers),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

function extractCookiePair(response: Response, name: string): string {
  for (const header of response.headers.getSetCookie()) {
    const pair = header.split(";")[0] ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  throw new Error(`Missing Set-Cookie for ${name}`);
}

describe("PQ-12 unified Worker router workerd + D1 integration", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM federation_auth_codes"),
      env.DB.prepare("DELETE FROM ai_client_grants"),
      env.DB.prepare("DELETE FROM ai_pairing_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_auth_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_clients"),
      env.DB.prepare("DELETE FROM member_recovery_codes"),
      env.DB.prepare("DELETE FROM member_totp_factors"),
      env.DB.prepare("DELETE FROM member_webauthn_challenges"),
      env.DB.prepare("DELETE FROM member_passkeys"),
      env.DB.prepare("DELETE FROM member_oauth_identities"),
      env.DB.prepare("DELETE FROM member_quests"),
      env.DB.prepare("DELETE FROM member_sources"),
      env.DB.prepare("DELETE FROM member_preferences"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM community_members"),
      env.DB.prepare("DELETE FROM email_suppressions"),
    ]);
  });

  it("runs full join -> verify -> TOTP step-up -> AI pairing -> export -> step-up delete flow", async () => {
    let clock = new Date("2026-12-28T12:00:00Z");
    const sent: AuthEmailDispatch[] = [];
    const dsa = await generateMlDsa65KeyPair();
    const kem = await generateMlKem768KeyPair();

    const worker = createPqAuthWorker({
      now: () => clock,
      stepUpSigningKey: { kid: "su1", privateKey: dsa.privateKey },
      stepUpVerifyKeyring: { mlDsa65Keys: [{ kid: "su1", publicKey: dsa.publicKey }] },
      stepUpMaxAgeSeconds: 300,
      allowFreshSessionForStepUp: true,
      tls: { mode: "observe" },
      coreAuth: {
        onSendAuthEmail: (d) => {
          sent.push(d);
        },
      },
      totp: {
        issuer: "Example Auth",
        recipient: { kid: "k1", publicKey: kem.publicKey },
        keyring: [{ kid: "k1", privateKey: kem.privateKey }],
      },
      oauth: {},
      aiConnectors: {
        issuer: ORIGIN,
        resource: `${ORIGIN}/mcp`,
      },
      federation: {
        issuer: ORIGIN,
        allowedAudiences: ["https://app.example.org"],
        keyring: {
          active: { kid: "f1", privateKey: dsa.privateKey, publicKey: dsa.publicKey },
          verifyKeys: [{ kid: "f1", publicKey: dsa.publicKey }],
        },
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Well-known and discovery routes.
    for (const path of [
      "/.well-known/oauth-authorization-server",
      "/.well-known/oauth-protected-resource",
      "/.well-known/openid-configuration",
      "/.well-known/jwks.json",
      "/api/auth/oauth/providers",
      "/api/ai-oauth/apps",
    ]) {
      const res = await worker.fetch(new Request(`${ORIGIN}${path}`), authEnv);
      expect(res.status).toBe(200);
      expect(res.headers.get("X-PQ-TLS-Status")).toBe("unavailable:none");
    }

    // 1. Join + verify.
    const joinRes = await worker.fetch(
      makeJsonReq("POST", "/api/auth/join", {
        email: "lifecycle@example.org",
        password: "correct horse battery staple",
        display_name: "Lifecycle Founder",
        newsletter_opt_in: true,
        consent_terms: true,
        consent_privacy: true,
        source_channel: "router_test",
      }),
      authEnv,
    );
    expect(joinRes.status).toBe(200);
    expect(sent).toHaveLength(1);

    const verifyRes = await worker.fetch(
      makeJsonReq("POST", "/api/auth/verify", {
        token: sent[0]!.token,
        purpose: "verify_email",
      }),
      authEnv,
    );
    expect(verifyRes.status).toBe(200);
    const sessionCookie = extractCookiePair(verifyRes, "cs_session");
    const cookieHeader = { Cookie: sessionCookie };

    const meRes = await worker.fetch(
      new Request(`${ORIGIN}/api/auth/me`, { headers: cookieHeader }),
      authEnv,
    );
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as { member: { id: string; email: string } };
    expect(meJson.member.email).toBe("lifecycle@example.org");

    // 2. Enroll + confirm TOTP.
    const enrollRes = await worker.fetch(
      makeJsonReq("POST", "/api/auth/totp/enroll", undefined, cookieHeader),
      authEnv,
    );
    expect(enrollRes.status).toBe(201);
    const enrollJson = (await enrollRes.json()) as { secret: string };

    const { code: code1 } = await generateTotpCode(enrollJson.secret, {
      timestampSeconds: Math.floor(clock.getTime() / 1000),
    });
    const confirmRes = await worker.fetch(
      makeJsonReq("POST", "/api/auth/totp/confirm", { code: code1 }, cookieHeader),
      authEnv,
    );
    expect(confirmRes.status).toBe(200);
    const confirmJson = (await confirmRes.json()) as { recovery_codes: string[] };
    expect(confirmJson.recovery_codes.length).toBeGreaterThan(0);

    // 3. Create + redeem AI pairing code to produce an active ai_client_grants row.
    const pairCreateRes = await worker.fetch(
      makeJsonReq(
        "POST",
        "/api/ai-oauth/pairing/create",
        { ai_client_id: "claude", label: "Work laptop", scope: "mcp:read" },
        cookieHeader,
      ),
      authEnv,
    );
    expect(pairCreateRes.status).toBe(201);
    const pairCreateJson = (await pairCreateRes.json()) as { pairing_code: string };

    const pairRedeemRes = await worker.fetch(
      makeJsonReq("POST", "/api/ai-oauth/pairing/redeem", {
        pairing_code: pairCreateJson.pairing_code,
        ai_client_id: "claude",
      }),
      authEnv,
    );
    expect(pairRedeemRes.status).toBe(200);
    const pairRedeemJson = (await pairRedeemRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    // 4. Data export requires auth and returns sanitized payload.
    const unauthExport = await worker.fetch(
      new Request(`${ORIGIN}/api/auth/account/export`),
      authEnv,
    );
    expect(unauthExport.status).toBe(401);

    const exportRes = await worker.fetch(
      new Request(`${ORIGIN}/api/auth/account/export`, { headers: cookieHeader }),
      authEnv,
    );
    expect(exportRes.status).toBe(200);
    expect(exportRes.headers.get("Cache-Control")).toContain("no-store");
    const exportText = await exportRes.text();
    const exportJson = JSON.parse(exportText) as {
      member: { email: string };
      mfa: { totp_enabled: boolean; remaining_recovery_codes: number };
      ai_client_grants: Array<{ ai_client_id: string }>;
    };
    expect(exportJson.member.email).toBe("lifecycle@example.org");
    expect(exportJson.mfa.totp_enabled).toBe(true);
    expect(exportJson.mfa.remaining_recovery_codes).toBe(confirmJson.recovery_codes.length);
    expect(exportJson.ai_client_grants).toHaveLength(1);
    expect(exportJson.ai_client_grants[0]?.ai_client_id).toBe("claude");
    for (const secret of [
      "correct horse battery staple",
      "password_hash",
      enrollJson.secret,
      "encrypted_secret",
      confirmJson.recovery_codes[0]!,
      pairRedeemJson.access_token,
      pairRedeemJson.refresh_token,
      "access_token_hash",
      "refresh_token_hash",
    ]) {
      expect(exportText).not.toContain(secret);
    }

    // 5. Advance clock past fresh-session step-up window; enforce CSRF, auth, step-up.
    clock = new Date(clock.getTime() + 10 * 60 * 1000);

    const csrfRes = await worker.fetch(
      new Request(`${ORIGIN}/api/auth/account`, {
        method: "DELETE",
        headers: {
          Origin: "https://evil.example.net",
          "Sec-Fetch-Site": "cross-site",
          ...cookieHeader,
        },
      }),
      authEnv,
    );
    expect(csrfRes.status).toBe(403);

    const unauthDel = await worker.fetch(
      makeJsonReq("DELETE", "/api/auth/account"),
      authEnv,
    );
    expect(unauthDel.status).toBe(401);

    const staleNoStepUp = await worker.fetch(
      makeJsonReq("DELETE", "/api/auth/account", undefined, cookieHeader),
      authEnv,
    );
    expect(staleNoStepUp.status).toBe(403);
    expect(await staleNoStepUp.json()).toMatchObject({ error: "step_up_required" });

    // 6. Verify TOTP to mint ML-DSA-65 step_up_token, then DELETE /api/auth/account.
    const { code: code2 } = await generateTotpCode(enrollJson.secret, {
      timestampSeconds: Math.floor(clock.getTime() / 1000),
    });
    const totpVerifyRes = await worker.fetch(
      makeJsonReq("POST", "/api/auth/totp/verify", { code: code2 }, cookieHeader),
      authEnv,
    );
    expect(totpVerifyRes.status).toBe(200);
    const { step_up_token: stepUpToken } = (await totpVerifyRes.json()) as {
      step_up_token: string;
    };
    expect(stepUpToken.startsWith("v2.")).toBe(true);

    const delRes = await worker.fetch(
      makeJsonReq("DELETE", "/api/auth/account", undefined, {
        ...cookieHeader,
        [STEP_UP_HEADER]: stepUpToken,
      }),
      authEnv,
    );
    expect(delRes.status).toBe(200);
    expect(await delRes.json()).toEqual({
      ok: true,
      deleted: true,
      suppressed: true,
      sessions_revoked: 1,
      ai_grants_revoked: 1,
    });

    // Cleared cookies are strictly host-only (no Domain=).
    const cleared = delRes.headers.getSetCookie();
    expect(cleared).toHaveLength(2);
    for (const c of cleared) {
      expect(c).not.toMatch(/\bDomain=/i);
      expect(c).toContain("Max-Age=0");
    }

    // Old session and old AI bearer token are both rejected.
    expect(
      (await worker.fetch(new Request(`${ORIGIN}/api/auth/me`, { headers: cookieHeader }), authEnv))
        .status,
    ).toBe(401);
    const mcpCheck = await worker.handlers.aiConnectors!.authorizeMcpRequest(
      new Request(`${ORIGIN}/mcp`, {
        headers: { Authorization: `Bearer ${pairRedeemJson.access_token}` },
      }),
      authEnv,
    );
    expect(mcpCheck.ok).toBe(false);

    // Suppression hash retained in D1 with zero raw email.
    expect(await isEmailSuppressed(env.DB, "lifecycle@example.org")).toBe(true);
    const expectedHash = await hashEmailForSuppression("lifecycle@example.org");
    const sup = await env.DB.prepare(
      "SELECT email_sha256 FROM email_suppressions WHERE email_sha256 = ?",
    )
      .bind(expectedHash)
      .first<{ email_sha256: string }>();
    expect(sup?.email_sha256).toBe(expectedHash);

    const memberCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM community_members").first<{
      n: number;
    }>();
    expect(memberCount?.n).toBe(0);
  });

  it("rate-limits DELETE /api/auth/account, enforces PQ TLS 426, and runs scheduled cleanup in D1", async () => {
    const now = new Date("2026-12-28T12:00:00Z");
    const past = "2026-12-28T11:00:00.000Z";
    const future = "2026-12-28T13:00:00.000Z";
    const limiter = createMemoryRateLimiter({ limit: 1, windowMs: 60_000, now: () => now.getTime() });

    let prunedTotal = -1;
    const worker = createPqAuthWorker({
      coreAuth: true,
      tls: { mode: "enforce" },
      onScheduledPrune: (res) => {
        prunedTotal = res.totalDeleted;
      },
    });
    const authEnv: D1AuthEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      AUTH_RATE_LIMIT: limiter,
    };

    // Enforce PQ TLS returns 426 when cf lacks X25519MLKEM768.
    const tlsBlocked = await worker.fetch(new Request(`${ORIGIN}/api/auth/me`), authEnv);
    expect(tlsBlocked.status).toBe(426);

    // Rate limit DELETE /api/auth/account under PQ TLS.
    const makePqDel = () => {
      const req = makeJsonReq("DELETE", "/api/auth/account");
      Object.defineProperty(req, "cf", {
        value: { tlsClientKeyExchangeGroup: "X25519MLKEM768" },
        configurable: true,
      });
      return req;
    };
    expect((await worker.fetch(makePqDel(), authEnv)).status).toBe(401);
    expect((await worker.fetch(makePqDel(), authEnv)).status).toBe(429);

    // Seed expired and active records in D1 and invoke scheduled cleanup.
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO community_members (id, email, created_at, updated_at) VALUES ('m1', 'cron@example.org', ?, ?)`,
      ).bind(past, past),
      env.DB.prepare(
        `INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at)
         VALUES ('s-old', 'm1', ?, ?, ?), ('s-live', 'm1', ?, ?, ?)`,
      ).bind(past, past, past, past, future, past),
      env.DB.prepare(
        `INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, consumed_at, created_at)
         VALUES ('t-old', 'm1', 'magic_login', ?, NULL, ?), ('t-live', 'm1', 'magic_login', ?, NULL, ?)`,
      ).bind(past, past, future, past),
      env.DB.prepare(
        `INSERT INTO member_webauthn_challenges (challenge_hash, member_id, ceremony, rp_id, expected_origin, expires_at, consumed_at, created_at)
         VALUES ('w-old', 'm1', 'registration', 'auth.example.org', ?, ?, NULL, ?)`,
      ).bind(ORIGIN, past, past),
      env.DB.prepare(
        `INSERT INTO ai_oauth_clients (client_id, client_name, redirect_uris, allowed_scopes, created_at, last_used_at)
         VALUES ('c1', 'Client', '["http://127.0.0.1/cb"]', '["mcp:read"]', ?, ?)`,
      ).bind(past, past),
      env.DB.prepare(
        `INSERT INTO ai_oauth_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, consumed_at, created_at)
         VALUES ('a-old', 'm1', 'c1', 'http://127.0.0.1/cb', 'ch', 'S256', '["mcp:read"]', ?, NULL, ?)`,
      ).bind(past, past),
      env.DB.prepare(
        `INSERT INTO ai_pairing_codes (code_hash, member_id, ai_client_id, scopes, expires_at, consumed_at, created_at)
         VALUES ('p-old', 'm1', 'claude', '["mcp:read"]', ?, ?, ?)`,
      ).bind(future, past, past),
      env.DB.prepare(
        `INSERT INTO federation_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, auth_time, expires_at, consumed_at, created_at)
         VALUES ('f-old', 'm1', 'fed', 'https://app.example.org/cb', 'ch', 'S256', '["openid"]', 1, ?, NULL, ?)`,
      ).bind(past, past),
      env.DB.prepare(
        `INSERT INTO email_suppressions (email_sha256, reason, created_at) VALUES ('keep-hash', 'opt_out', ?)`,
      ).bind(past),
    ]);

    const waited: Promise<unknown>[] = [];
    await worker.scheduled(
      { cron: "0 * * * *", scheduledTime: now.getTime() },
      authEnv,
      { waitUntil: (p) => waited.push(p) },
    );
    await Promise.all(waited);

    expect(prunedTotal).toBe(6);
    expect(
      (await env.DB.prepare("SELECT COUNT(*) AS n FROM member_sessions").first<{ n: number }>())?.n,
    ).toBe(1);
    expect(
      (await env.DB.prepare("SELECT COUNT(*) AS n FROM member_auth_tokens").first<{ n: number }>())
        ?.n,
    ).toBe(1);
    expect(
      (
        await env.DB.prepare("SELECT COUNT(*) AS n FROM email_suppressions").first<{ n: number }>()
      )?.n,
    ).toBe(1);
  });
});
