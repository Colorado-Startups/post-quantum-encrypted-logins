import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  MAX_JOIN_QUESTS,
  authenticateWithPassword,
  confirmPasswordReset,
  createD1AuthHandlers,
  createMemberSession,
  createMemoryRateLimiter,
  deleteMemberPreservingSuppression,
  hashEmailForSuppression,
  isEmailSuppressed,
  readSessionMember,
  recordEmailSuppression,
  requestMagicLink,
  requestPasswordReset,
  verifyAuthTokenAndCreateSession,
  type AuthEmailDispatch,
  type D1AuthEnv,
  type D1LikeDatabase,
  type D1LikePreparedStatement,
} from "../../packages/cloudflare-d1/index.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "worker-test-pepper-value-only";

function makeJsonPost(path: string, body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      "CF-Connecting-IP": "203.0.113.10",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

function extractCookiePair(response: Response, name: string): string {
  const cookies = response.headers.getSetCookie();
  for (const cookie of cookies) {
    const first = cookie.split(";")[0] ?? "";
    if (first.startsWith(`${name}=`)) return first;
  }
  throw new Error(`Missing Set-Cookie header for ${name}`);
}

describe("PQ-3 cloudflare-d1 workerd + D1 integration", () => {
  beforeEach(async () => {
    await env.DB.batch([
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

  it("never creates or touches founders_waitlist in the core auth schema", async () => {
    const tables = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    ).all<{ name: string }>();
    const names = (tables.results ?? []).map((r) => r.name);
    expect(names).not.toContain("founders_waitlist");
    expect(names).toContain("community_members");
    expect(names).toContain("member_sessions");
    expect(names).toContain("member_auth_tokens");
    expect(names).toContain("member_preferences");
    expect(names).toContain("member_sources");
    expect(names).toContain("email_suppressions");
    expect(names).toContain("member_quests");
    expect(names).toContain("member_oauth_identities");
  });

  it("handles passwordless join, magic-link verify, replay rejection, logout, and neutral non-overwrite", async () => {
    const sent: AuthEmailDispatch[] = [];
    const handlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Join passwordless
    const joinRes = await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "Founder@Example.org",
        display_name: "Alice Founder",
        newsletter_opt_in: true,
        consent_terms: true,
        consent_privacy: true,
        source_channel: "web_join",
        completed_quests: ["join_community"],
      }),
      authEnv,
    );
    expect(joinRes.status).toBe(200);
    expect(await joinRes.json()).toEqual({ ok: true, status: "accepted" });
    expect(joinRes.headers.get("Cache-Control")).toBe("no-store");
    expect(sent).toHaveLength(1);
    expect(sent[0]?.purpose).toBe("magic_login");
    const firstToken = sent[0]!.token;

    // Duplicate join returns identical neutral response and never overwrites.
    const dupJoinRes = await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "founder@example.org",
        display_name: "Evil Overwrite",
      }),
      authEnv,
    );
    expect(dupJoinRes.status).toBe(200);
    expect(await dupJoinRes.json()).toEqual({ ok: true, status: "accepted" });
    expect(sent).toHaveLength(1);

    const row = await env.DB.prepare("SELECT display_name FROM community_members WHERE email = ?")
      .bind("founder@example.org")
      .first<{ display_name: string }>();
    expect(row?.display_name).toBe("Alice Founder");

    // Verify magic link creates host-only session cookies.
    const verifyRes = await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: firstToken, purpose: "magic_login" }),
      authEnv,
    );
    expect(verifyRes.status).toBe(200);
    const setCookies = verifyRes.headers.getSetCookie();
    expect(setCookies).toHaveLength(2);
    for (const cookie of setCookies) {
      expect(cookie).not.toMatch(/\bDomain=/i);
    }
    const sessionCookie = extractCookiePair(verifyRes, "cs_session");
    const verifyData = (await verifyRes.json()) as {
      ok: boolean;
      purpose: string;
      member: { email: string; email_verified: boolean; has_password: boolean };
    };
    expect(verifyData.ok).toBe(true);
    expect(verifyData.purpose).toBe("magic_login");
    expect(verifyData.member.email_verified).toBe(true);
    expect(verifyData.member.has_password).toBe(false);

    // Replay of consumed token must fail.
    const replayRes = await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: firstToken }),
      authEnv,
    );
    expect(replayRes.status).toBe(400);

    // /me succeeds with session cookie.
    const meRes = await handlers.handleMe(
      new Request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: sessionCookie } }),
      authEnv,
    );
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as { member: Record<string, unknown> };
    expect(meJson.member["password_hash"]).toBeUndefined();

    // Logout revokes session.
    const logoutRes = await handlers.handleLogout(
      makeJsonPost("/api/auth/logout", {}, { Cookie: sessionCookie }),
      authEnv,
    );
    expect(logoutRes.status).toBe(200);
    const meAfterLogout = await handlers.handleMe(
      new Request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: sessionCookie } }),
      authEnv,
    );
    expect(meAfterLogout.status).toBe(401);

    // Magic-link request for unknown email stays neutral 202 and sends nothing.
    const unknownLoginRes = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "nobody@example.org", mode: "magic" }),
      authEnv,
    );
    expect(unknownLoginRes.status).toBe(202);
    expect(sent).toHaveLength(1);
  });

  it("enforces PBKDF2-SHA256 password login, reset revoking all sessions, CSRF, and rate limiting", async () => {
    const sent: AuthEmailDispatch[] = [];
    const handlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const limiter = createMemoryRateLimiter({ limit: 50, windowMs: 60_000 });
    const authEnv: D1AuthEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      AUTH_RATE_LIMIT: limiter,
    };

    // Join with password
    const joinRes = await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "dev@example.org",
        password: "super-strong-passphrase-1",
      }),
      authEnv,
    );
    expect(joinRes.status).toBe(200);
    expect(sent[0]?.purpose).toBe("verify_email");

    // Password login BEFORE email verification MUST be rejected (pre-hijacking defense).
    const unverifiedLogin = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", {
        email: "dev@example.org",
        password: "super-strong-passphrase-1",
      }),
      authEnv,
    );
    expect(unverifiedLogin.status).toBe(401);
    expect(await unverifiedLogin.json()).toEqual({ error: "invalid_credentials" });

    // Redeem verify_email token to verify the mailbox, then log out the verify session
    // so the reset test below cleanly verifies two password-login sessions are revoked.
    const verifyRes = await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: sent[0]!.token, purpose: "verify_email" }),
      authEnv,
    );
    expect(verifyRes.status).toBe(200);
    const verifyCookie = extractCookiePair(verifyRes, "cs_session");
    await handlers.handleLogout(
      makeJsonPost("/api/auth/logout", {}, { Cookie: verifyCookie }),
      authEnv,
    );

    // Wrong password rejected
    const badLogin = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", {
        email: "dev@example.org",
        password: "wrong-passphrase-here",
      }),
      authEnv,
    );
    expect(badLogin.status).toBe(401);

    // Missing account also rejected with equalized timing path
    const missingLogin = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", {
        email: "missing@example.org",
        password: "wrong-passphrase-here",
      }),
      authEnv,
    );
    expect(missingLogin.status).toBe(401);

    // Valid password login creates two independent sessions
    const login1 = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", {
        email: "dev@example.org",
        password: "super-strong-passphrase-1",
      }),
      authEnv,
    );
    const login2 = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", {
        email: "dev@example.org",
        password: "super-strong-passphrase-1",
      }),
      authEnv,
    );
    expect(login1.status).toBe(200);
    expect(login2.status).toBe(200);
    const c1 = extractCookiePair(login1, "cs_session");
    const c2 = extractCookiePair(login2, "cs_session");

    // Duplicate join with password returns identical neutral response (and equalizes PBKDF2 work)
    const dupPwRes = await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "dev@example.org",
        password: "other-strong-passphrase-9",
      }),
      authEnv,
    );
    expect(dupPwRes.status).toBe(200);
    expect(await dupPwRes.json()).toEqual({ ok: true, status: "accepted" });

    // completed_quests is capped at MAX_JOIN_QUESTS
    const manyQuests = Array.from({ length: 50 }, (_, i) => `quest_${i}`);
    await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "quests@example.org",
        completed_quests: manyQuests,
      }),
      authEnv,
    );
    const questCount = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM member_quests q
       INNER JOIN community_members m ON m.id = q.member_id
       WHERE m.email = ?`,
    )
      .bind("quests@example.org")
      .first<{ cnt: number }>();
    expect(questCount?.cnt).toBe(MAX_JOIN_QUESTS);

    // Request password reset; empty pepper must reject BEFORE burning token
    const resetReq = await handlers.handlePasswordReset(
      makeJsonPost("/api/auth/reset", { email: "dev@example.org" }),
      authEnv,
    );
    expect(resetReq.status).toBe(202);
    const resetToken = sent[sent.length - 1]!.token;

    await expect(
      confirmPasswordReset(env.DB, resetToken, "brand-new-passphrase-2", ""),
    ).rejects.toThrow(/PASSWORD_PEPPER/);

    const resetConfirm = await handlers.handlePasswordReset(
      makeJsonPost("/api/auth/reset", {
        token: resetToken,
        password: "brand-new-passphrase-2",
      }),
      authEnv,
    );
    expect(resetConfirm.status).toBe(200);
    expect((await resetConfirm.json()) as { sessions_revoked: number }).toMatchObject({
      ok: true,
      reset: true,
      sessions_revoked: 2,
    });

    // Both old sessions are revoked
    expect(
      (await handlers.handleMe(new Request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: c1 } }), authEnv)).status,
    ).toBe(401);
    expect(
      (await handlers.handleMe(new Request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: c2 } }), authEnv)).status,
    ).toBe(401);

    // Old password fails, new password succeeds
    expect(
      (
        await handlers.handleLogin(
          makeJsonPost("/api/auth/login", { email: "dev@example.org", password: "super-strong-passphrase-1" }),
          authEnv,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await handlers.handleLogin(
          makeJsonPost("/api/auth/login", { email: "dev@example.org", password: "brand-new-passphrase-2" }),
          authEnv,
        )
      ).status,
    ).toBe(200);

    // CSRF cross-site request is rejected with 403
    const csrfRes = await handlers.handleLogin(
      makeJsonPost(
        "/api/auth/login",
        { email: "dev@example.org", mode: "magic" },
        { Origin: "https://attacker.example", "Sec-Fetch-Site": "cross-site" },
      ),
      authEnv,
    );
    expect(csrfRes.status).toBe(403);

    // Rate limit returns 429 with Retry-After: 60
    const tightEnv: D1AuthEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      AUTH_RATE_LIMIT: createMemoryRateLimiter({ limit: 1, windowMs: 60_000 }),
    };
    const r1 = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "dev@example.org", mode: "magic" }),
      tightEnv,
    );
    const r2 = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "dev@example.org", mode: "magic" }),
      tightEnv,
    );
    expect(r1.status).toBe(202);
    expect(r2.status).toBe(429);
    expect(r2.headers.get("Retry-After")).toBe("60");
  });

  it("preserves append-only email suppressions after member deletion and blocks newsletter opt-in on re-join", async () => {
    const handlers = createD1AuthHandlers();
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    await handlers.handleJoin(
      makeJsonPost("/api/auth/join", { email: "optout@example.org", newsletter_opt_in: true }),
      authEnv,
    );
    const member = await env.DB.prepare("SELECT id FROM community_members WHERE email = ?")
      .bind("optout@example.org")
      .first<{ id: string }>();
    expect(member).not.toBeNull();

    const deleted = await deleteMemberPreservingSuppression(env.DB, member!.id, {
      reason: "user_deleted",
    });
    expect(deleted.deleted).toBe(true);
    expect(deleted.suppressed).toBe(true);
    expect(await isEmailSuppressed(env.DB, "OPTOUT@example.org")).toBe(true);

    // Duplicate suppression insert is idempotent (INSERT OR IGNORE)
    expect(await recordEmailSuppression(env.DB, "optout@example.org", "second_reason")).toBe(false);
    const expectedHash = await hashEmailForSuppression("optout@example.org");
    const ledgerRow = await env.DB.prepare(
      "SELECT reason FROM email_suppressions WHERE email_sha256 = ?",
    )
      .bind(expectedHash)
      .first<{ reason: string }>();
    expect(ledgerRow?.reason).toBe("user_deleted");

    // Re-join forces newsletter_opt_in = 0 and resend_sync_status = 'suppressed'
    await handlers.handleJoin(
      makeJsonPost("/api/auth/join", { email: "optout@example.org", newsletter_opt_in: true }),
      authEnv,
    );
    const rejoined = await env.DB.prepare(
      `SELECT m.resend_sync_status, p.newsletter_opt_in
       FROM community_members m
       INNER JOIN member_preferences p ON p.member_id = m.id
       WHERE m.email = ?`,
    )
      .bind("optout@example.org")
      .first<{ resend_sync_status: string; newsletter_opt_in: number }>();
    expect(rejoined).toEqual({ resend_sync_status: "suppressed", newsletter_opt_in: 0 });
  });

  it("blocks unverified password login, revokes pre-verification sessions, and clears unverified credentials on magic_login", async () => {
    const sent: AuthEmailDispatch[] = [];
    const handlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const signupPass = "signup-test-pass";
    const attackPass = "attack-test-pass";

    // Case 1: Pre-existing session on an unverified member is revoked on verify_email.
    await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "preverify@example.org",
        password: signupPass,
      }),
      authEnv,
    );
    const preverifyToken = sent[0]!.token;
    const preverifyMember = await env.DB.prepare("SELECT id FROM community_members WHERE email = ?")
      .bind("preverify@example.org")
      .first<{ id: string }>();
    const preVerifySession = await createMemberSession(env.DB, preverifyMember!.id);

    const verifyRes = await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: preverifyToken, purpose: "verify_email" }),
      authEnv,
    );
    expect(verifyRes.status).toBe(200);
    const freshCookie = extractCookiePair(verifyRes, "cs_session");
    expect(
      (
        await handlers.handleMe(
          new Request(`${ORIGIN}/api/auth/me`, {
            headers: { Cookie: `cs_session=${preVerifySession.token}` },
          }),
          authEnv,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await handlers.handleMe(
          new Request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: freshCookie } }),
          authEnv,
        )
      ).status,
    ).toBe(200);

    // Case 2: Attacker signs up victim email with password; victim claims via magic_login.
    await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "victim@example.org",
        password: attackPass,
      }),
      authEnv,
    );
    const attackerVerifyToken = sent[1]!.token;
    const victimRow = await env.DB.prepare("SELECT id FROM community_members WHERE email = ?")
      .bind("victim@example.org")
      .first<{ id: string }>();
    const attackerPreSession = await createMemberSession(env.DB, victimRow!.id);

    // Attacker password login is blocked before verification.
    expect(
      (
        await handlers.handleLogin(
          makeJsonPost("/api/auth/login", {
            email: "victim@example.org",
            password: attackPass,
          }),
          authEnv,
        )
      ).status,
    ).toBe(401);

    // Victim requests and redeems magic_login.
    await handlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "victim@example.org", mode: "magic" }),
      authEnv,
    );
    const victimMagicToken = sent[2]!.token;
    const magicVerifyRes = await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: victimMagicToken, purpose: "magic_login" }),
      authEnv,
    );
    expect(magicVerifyRes.status).toBe(200);
    const magicBody = (await magicVerifyRes.json()) as {
      member: { email_verified: boolean; has_password: boolean };
    };
    expect(magicBody.member.email_verified).toBe(true);
    expect(magicBody.member.has_password).toBe(false);

    // Attacker session, password, and verify_email token are all invalidated.
    expect(
      (
        await handlers.handleMe(
          new Request(`${ORIGIN}/api/auth/me`, {
            headers: { Cookie: `cs_session=${attackerPreSession.token}` },
          }),
          authEnv,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await handlers.handleLogin(
          makeJsonPost("/api/auth/login", {
            email: "victim@example.org",
            password: attackPass,
          }),
          authEnv,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await handlers.handleVerify(
          makeJsonPost("/api/auth/verify", { token: attackerVerifyToken, purpose: "verify_email" }),
          authEnv,
        )
      ).status,
    ).toBe(400);

    // Case 3: Already-verified member redeeming magic_login keeps existing session & password.
    const verifiedSessionCookie = extractCookiePair(
      await handlers.handleLogin(
        makeJsonPost("/api/auth/login", {
          email: "preverify@example.org",
          password: signupPass,
        }),
        authEnv,
      ),
      "cs_session",
    );
    await handlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "preverify@example.org", mode: "magic" }),
      authEnv,
    );
    const verifiedMagicRes = await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: sent[3]!.token, purpose: "magic_login" }),
      authEnv,
    );
    expect(verifiedMagicRes.status).toBe(200);
    expect(
      (
        await handlers.handleMe(
          new Request(`${ORIGIN}/api/auth/me`, { headers: { Cookie: verifiedSessionCookie } }),
          authEnv,
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await handlers.handleLogin(
          makeJsonPost("/api/auth/login", {
            email: "preverify@example.org",
            password: signupPass,
          }),
          authEnv,
        )
      ).status,
    ).toBe(200);
  });

  it("closes concurrent password-reset, in-flight email sign-in, and fixed-clock replay races atomically", async () => {
    const sent: AuthEmailDispatch[] = [];
    const handlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const passInit = "init-test-pass-0";
    const passOne = "reset-test-pass-1";
    const passTwo = "reset-test-pass-2";

    await handlers.handleJoin(
      makeJsonPost("/api/auth/join", {
        email: "race@example.org",
        password: passInit,
      }),
      authEnv,
    );
    await handlers.handleVerify(
      makeJsonPost("/api/auth/verify", { token: sent[0]!.token, purpose: "verify_email" }),
      authEnv,
    );

    const memberRow = await env.DB.prepare("SELECT id FROM community_members WHERE email = ?")
      .bind("race@example.org")
      .first<{ id: string }>();
    const memberId = memberRow!.id;

    // Helper: wrap DB to interleave a callback right before or after batch().
    function withBatchHook(opts: {
      beforeBatch?: () => Promise<void>;
      afterBatch?: () => Promise<void>;
    }): D1LikeDatabase {
      let firedBefore = false;
      let firedAfter = false;
      return {
        prepare: (query) => env.DB.prepare(query),
        batch: async <T = unknown>(statements: D1LikePreparedStatement[]) => {
          if (!firedBefore && opts.beforeBatch) {
            firedBefore = true;
            await opts.beforeBatch();
          }
          const res = await env.DB.batch<T>(statements);
          if (!firedAfter && opts.afterBatch) {
            firedAfter = true;
            await opts.afterBatch();
          }
          return res;
        },
      };
    }

    // Race 1a (deterministic): reset B completes right before reset A's batch runs.
    const r1 = await requestPasswordReset(env.DB, "race@example.org");
    const r2 = await requestPasswordReset(env.DB, "race@example.org");
    expect(r1.issued && r2.issued).toBe(true);
    if (!r1.issued || !r2.issued) throw new Error("Expected reset tokens");

    const dbBeforeResetA = withBatchHook({
      beforeBatch: async () => {
        const win = await confirmPasswordReset(env.DB, r2.token, passTwo, TEST_PEPPER);
        expect(win.ok).toBe(true);
      },
    });
    const resetARes = await confirmPasswordReset(dbBeforeResetA, r1.token, passOne, TEST_PEPPER);
    expect(resetARes).toEqual({ ok: false, code: "invalid_token" });
    expect((await authenticateWithPassword(env.DB, "race@example.org", passTwo, TEST_PEPPER)).ok).toBe(true);
    expect((await authenticateWithPassword(env.DB, "race@example.org", passOne, TEST_PEPPER)).ok).toBe(false);

    // Race 1b (concurrent Promise.all): exactly one reset succeeds and only its password works.
    const r3 = await requestPasswordReset(env.DB, "race@example.org");
    const r4 = await requestPasswordReset(env.DB, "race@example.org");
    if (!r3.issued || !r4.issued) throw new Error("Expected reset tokens");
    const [res3, res4] = await Promise.all([
      confirmPasswordReset(env.DB, r3.token, passOne, TEST_PEPPER),
      confirmPasswordReset(env.DB, r4.token, passTwo, TEST_PEPPER),
    ]);
    expect([res3.ok, res4.ok].filter(Boolean)).toHaveLength(1);
    const winnerPass = res3.ok ? passOne : passTwo;
    const loserPass = res3.ok ? passTwo : passOne;
    expect((await authenticateWithPassword(env.DB, "race@example.org", winnerPass, TEST_PEPPER)).ok).toBe(true);
    expect((await authenticateWithPassword(env.DB, "race@example.org", loserPass, TEST_PEPPER)).ok).toBe(false);

    // Race 2a (deterministic): password reset completes right before magic_login batch runs.
    await env.DB.prepare("DELETE FROM member_sessions WHERE member_id = ?").bind(memberId).run();
    const magic1 = await requestMagicLink(env.DB, "race@example.org");
    const r5 = await requestPasswordReset(env.DB, "race@example.org");
    if (!magic1.issued || !r5.issued) throw new Error("Expected tokens");
    const dbResetBeforeMagic = withBatchHook({
      beforeBatch: async () => {
        const won = await confirmPasswordReset(env.DB, r5.token, passOne, TEST_PEPPER);
        expect(won.ok).toBe(true);
      },
    });
    const staleMagic = await verifyAuthTokenAndCreateSession(dbResetBeforeMagic, magic1.token, {
      purpose: "magic_login",
    });
    expect(staleMagic).toEqual({ ok: false, code: "invalid_token" });
    const count2a = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM member_sessions WHERE member_id = ?")
      .bind(memberId)
      .first<{ cnt: number }>();
    expect(count2a?.cnt).toBe(0);

    // Race 2b (deterministic): password reset completes right after magic_login batch runs.
    const magic2 = await requestMagicLink(env.DB, "race@example.org");
    const r6 = await requestPasswordReset(env.DB, "race@example.org");
    if (!magic2.issued || !r6.issued) throw new Error("Expected tokens");
    const dbResetAfterMagic = withBatchHook({
      afterBatch: async () => {
        const won = await confirmPasswordReset(env.DB, r6.token, passTwo, TEST_PEPPER);
        expect(won.ok).toBe(true);
      },
    });
    const magicThenWiped = await verifyAuthTokenAndCreateSession(dbResetAfterMagic, magic2.token, {
      purpose: "magic_login",
    });
    expect(magicThenWiped.ok).toBe(true);
    const count2b = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM member_sessions WHERE member_id = ?")
      .bind(memberId)
      .first<{ cnt: number }>();
    expect(count2b?.cnt).toBe(0);
    if (magicThenWiped.ok) {
      expect(
        await readSessionMember(
          env.DB,
          new Request(`${ORIGIN}/api/auth/me`, {
            headers: { Cookie: `cs_session=${magicThenWiped.sessionToken}` },
          }),
        ),
      ).toBeNull();
    }

    // Race 2c (concurrent Promise.all): reset wins and leaves zero surviving sessions.
    const magic3 = await requestMagicLink(env.DB, "race@example.org");
    const r7 = await requestPasswordReset(env.DB, "race@example.org");
    if (!magic3.issued || !r7.issued) throw new Error("Expected tokens");
    const [, concurrentReset] = await Promise.all([
      verifyAuthTokenAndCreateSession(env.DB, magic3.token, { purpose: "magic_login" }),
      confirmPasswordReset(env.DB, r7.token, passOne, TEST_PEPPER),
    ]);
    expect(concurrentReset.ok).toBe(true);
    const count2c = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM member_sessions WHERE member_id = ?")
      .bind(memberId)
      .first<{ cnt: number }>();
    expect(count2c?.cnt).toBe(0);

    // Fixed-clock replay check: replaying consumed password_reset or magic_login at same now fails closed.
    const fixedNow = new Date("2026-12-25T20:00:00Z");
    const rFixed = await requestPasswordReset(env.DB, "race@example.org", { now: fixedNow });
    if (!rFixed.issued) throw new Error("Expected reset token");
    expect(
      (await confirmPasswordReset(env.DB, rFixed.token, passTwo, TEST_PEPPER, { now: fixedNow })).ok,
    ).toBe(true);
    expect(
      await confirmPasswordReset(env.DB, rFixed.token, passOne, TEST_PEPPER, { now: fixedNow }),
    ).toEqual({ ok: false, code: "invalid_token" });
    expect((await authenticateWithPassword(env.DB, "race@example.org", passTwo, TEST_PEPPER)).ok).toBe(true);

    const mFixed = await requestMagicLink(env.DB, "race@example.org", { now: fixedNow });
    if (!mFixed.issued) throw new Error("Expected magic token");
    expect(
      (
        await verifyAuthTokenAndCreateSession(env.DB, mFixed.token, {
          purpose: "magic_login",
          now: fixedNow,
        })
      ).ok,
    ).toBe(true);
    expect(
      await verifyAuthTokenAndCreateSession(env.DB, mFixed.token, {
        purpose: "magic_login",
        now: fixedNow,
      }),
    ).toEqual({ ok: false, code: "invalid_token" });
  });

  it("awaits async onSendAuthEmail when ctx is omitted and uses waitUntil when ctx is supplied", async () => {
    const completed: string[] = [];
    const handlers = createD1AuthHandlers({
      onSendAuthEmail: async (dispatch) => {
        await new Promise((resolve) => setTimeout(resolve, 15));
        completed.push(dispatch.purpose);
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Without ctx, each handler must await onSendAuthEmail before returning.
    const joinRes = await handlers.handleJoin(
      makeJsonPost("/api/auth/join", { email: "await-email@example.org" }),
      authEnv,
    );
    expect(joinRes.status).toBe(200);
    expect(completed).toEqual(["magic_login"]);

    const loginRes = await handlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "await-email@example.org", mode: "magic" }),
      authEnv,
    );
    expect(loginRes.status).toBe(202);
    expect(completed).toEqual(["magic_login", "magic_login"]);

    const resetRes = await handlers.handlePasswordReset(
      makeJsonPost("/api/auth/reset", { email: "await-email@example.org" }),
      authEnv,
    );
    expect(resetRes.status).toBe(202);
    expect(completed).toEqual(["magic_login", "magic_login", "password_reset"]);

    // Rejecting async callback without ctx is awaited and swallowed cleanly.
    let rejectionFinished = false;
    const rejectingHandlers = createD1AuthHandlers({
      onSendAuthEmail: async () => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        rejectionFinished = true;
        throw new Error("smtp down");
      },
    });
    const failJoin = await rejectingHandlers.handleJoin(
      makeJsonPost("/api/auth/join", { email: "reject-email@example.org" }),
      authEnv,
    );
    expect(failJoin.status).toBe(200);
    expect(rejectionFinished).toBe(true);

    // With ctx, handler registers promise via waitUntil and returns before resolution.
    let releaseDeferred!: () => void;
    let deferredResolved = false;
    const waited: Promise<unknown>[] = [];
    const deferredHandlers = createD1AuthHandlers({
      onSendAuthEmail: async () => {
        await new Promise<void>((resolve) => {
          releaseDeferred = resolve;
        });
        deferredResolved = true;
      },
    });
    const ctxLogin = await deferredHandlers.handleLogin(
      makeJsonPost("/api/auth/login", { email: "await-email@example.org", mode: "magic" }),
      authEnv,
      { waitUntil: (p) => { waited.push(p); } },
    );
    expect(ctxLogin.status).toBe(202);
    expect(waited).toHaveLength(1);
    expect(deferredResolved).toBe(false);
    releaseDeferred();
    await Promise.all(waited);
    expect(deferredResolved).toBe(true);
  });
});
