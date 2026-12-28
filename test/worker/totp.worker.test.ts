import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  createD1AuthHandlers,
  createMemoryRateLimiter,
  joinMember,
  type AuthEmailDispatch,
  type D1AuthEnv,
  type D1LikeDatabase,
} from "../../packages/cloudflare-d1/index.js";
import {
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
} from "../../packages/core/pq-crypto.js";
import {
  STEP_UP_HEADER,
  confirmMemberTotp,
  confirmPendingMemberTotpWithRecoveryCodes,
  countRemainingRecoveryCodes,
  createTotpHandlers,
  disableMemberTotp,
  enrollMemberTotp,
  generateTotpCode,
  redeemMemberRecoveryCode,
  replaceMemberRecoveryCodes,
  requireStepUp,
  rotateMemberTotpEnvelope,
  rotateTotpEnvelopesBatch,
  verifyMemberTotp,
} from "../../packages/totp/index.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "worker-totp-test-pepper";

function req(
  method: string,
  path: string,
  opts?: { body?: unknown; cookie?: string; headers?: Record<string, string> },
): Request {
  return new Request(`${ORIGIN}${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      ...(opts?.cookie ? { Cookie: opts.cookie } : {}),
      ...(opts?.headers ?? {}),
    },
    ...(opts?.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
  });
}

function getCookie(res: Response, name: string): string {
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0] ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  throw new Error(`Missing cookie ${name}`);
}

describe("PQ-4 encrypted TOTP & recovery codes D1 store (workerd)", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM member_recovery_codes"),
      env.DB.prepare("DELETE FROM member_totp_factors"),
      env.DB.prepare("DELETE FROM member_passkeys"),
      env.DB.prepare("DELETE FROM member_oauth_identities"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM member_preferences"),
      env.DB.prepare("DELETE FROM member_sources"),
      env.DB.prepare("DELETE FROM community_members"),
    ]);
  });

  it("enrolls, confirms, rejects same-step replay, rotates ML-KEM-768 envelope, and consumes recovery codes", async () => {
    const joined = await joinMember(env.DB, { email: "mfa@example.org" });
    expect(joined.created).toBe(true);
    if (!joined.created) return;

    const k1 = await generateMlKem768KeyPair(true);
    const k2 = await generateMlKem768KeyPair(true);
    const enrolled = await enrollMemberTotp(env.DB, {
      memberId: joined.memberId,
      accountName: "mfa@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
    });

    const ts = 1_700_000_000;
    const code1 = (await generateTotpCode(enrolled.secretBase32, { timestampSeconds: ts })).code;
    const confirm = await confirmMemberTotp(env.DB, {
      memberId: joined.memberId,
      code: code1,
      keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
      timestampSeconds: ts,
    });
    expect(confirm.confirmed).toBe(true);

    // Same-step replay must fail
    const replay = await verifyMemberTotp(env.DB, {
      memberId: joined.memberId,
      code: code1,
      keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
      timestampSeconds: ts,
    });
    expect(replay.valid).toBe(false);

    // Rotate envelope from kem-v1 -> kem-v2
    const rotated = await rotateMemberTotpEnvelope(env.DB, {
      memberId: joined.memberId,
      keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
      newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
    });
    expect(rotated.rotated).toBe(true);
    expect(rotated.encryptedSecret?.startsWith("pqe1.kem-v2.")).toBe(true);

    // Next time step verifies cleanly under kem-v2
    const nextTs = ts + 30;
    const code2 = (await generateTotpCode(enrolled.secretBase32, { timestampSeconds: nextTs })).code;
    const validNext = await verifyMemberTotp(env.DB, {
      memberId: joined.memberId,
      code: code2,
      keyring: [{ kid: "kem-v2", privateKey: k2.privateKey }],
      timestampSeconds: nextTs,
    });
    expect(validNext.valid).toBe(true);

    // Recovery codes: single-use atomic consumption and replacement
    const codes = await replaceMemberRecoveryCodes(env.DB, joined.memberId, TEST_PEPPER, { count: 4 });
    expect(codes).toHaveLength(4);
    expect(await countRemainingRecoveryCodes(env.DB, joined.memberId)).toBe(4);
    expect(await redeemMemberRecoveryCode(env.DB, joined.memberId, codes[0]!, TEST_PEPPER)).toBe(true);
    expect(await redeemMemberRecoveryCode(env.DB, joined.memberId, codes[0]!, TEST_PEPPER)).toBe(false);
    expect(await countRemainingRecoveryCodes(env.DB, joined.memberId)).toBe(3);

    expect(await disableMemberTotp(env.DB, joined.memberId)).toBe(true);
    expect(await countRemainingRecoveryCodes(env.DB, joined.memberId)).toBe(0);
  });

  it("preserves an active verified TOTP factor during unconfirmed re-enrollment", async () => {
    const joined = await joinMember(env.DB, { email: "preserve@example.org" });
    expect(joined.created).toBe(true);
    if (!joined.created) return;

    const kem = await generateMlKem768KeyPair(true);
    const recipient = { kid: "kem-v1", publicKey: kem.publicKey };
    const keyring = [{ kid: "kem-v1", privateKey: kem.privateKey }];
    const ts = 1_700_000_000;

    // 1. Unverified enrollment can be replaced before confirmation.
    await enrollMemberTotp(env.DB, {
      memberId: joined.memberId,
      accountName: "preserve@example.org",
      issuer: "PQ Test",
      recipient,
    });
    const activeEnrolled = await enrollMemberTotp(env.DB, {
      memberId: joined.memberId,
      accountName: "preserve@example.org",
      issuer: "PQ Test",
      recipient,
    });

    const activeCode1 = (await generateTotpCode(activeEnrolled.secretBase32, { timestampSeconds: ts })).code;
    const confirmed = await confirmMemberTotp(env.DB, {
      memberId: joined.memberId,
      code: activeCode1,
      keyring,
      timestampSeconds: ts,
    });
    expect(confirmed.confirmed).toBe(true);

    const beforeRow = await env.DB.prepare(
      "SELECT encrypted_secret, verified_at, last_used_step FROM member_totp_factors WHERE member_id = ?",
    )
      .bind(joined.memberId)
      .first<{ encrypted_secret: string; verified_at: string | null; last_used_step: number | null }>();
    expect(beforeRow?.verified_at).not.toBeNull();

    // 2. Re-enrolling while a verified factor exists must reject without altering D1.
    await expect(
      enrollMemberTotp(env.DB, {
        memberId: joined.memberId,
        accountName: "preserve@example.org",
        issuer: "PQ Test",
        recipient,
      }),
    ).rejects.toThrow(/already exists|disable/i);

    const afterRow = await env.DB.prepare(
      "SELECT encrypted_secret, verified_at, last_used_step FROM member_totp_factors WHERE member_id = ?",
    )
      .bind(joined.memberId)
      .first<{ encrypted_secret: string; verified_at: string | null; last_used_step: number | null }>();
    expect(afterRow).toEqual(beforeRow);

    // 3. Existing verified secret still verifies at the next time step.
    const nextTs = ts + 30;
    const activeCode2 = (await generateTotpCode(activeEnrolled.secretBase32, { timestampSeconds: nextTs })).code;
    const verifiedNext = await verifyMemberTotp(env.DB, {
      memberId: joined.memberId,
      code: activeCode2,
      keyring,
      timestampSeconds: nextTs,
    });
    expect(verifiedNext.valid).toBe(true);

    // 4. Disabling the active factor allows re-enrollment to succeed.
    expect(await disableMemberTotp(env.DB, joined.memberId)).toBe(true);
    const reenrolled = await enrollMemberTotp(env.DB, {
      memberId: joined.memberId,
      accountName: "preserve@example.org",
      issuer: "PQ Test",
      recipient,
    });
    expect(reenrolled.encryptedSecret.startsWith("pqe1.kem-v1.")).toBe(true);
  });

  it("handles full TOTP HTTP lifecycle, step-up enforcement, recovery burn/rotate, rate limits, and lockout guard", async () => {
    const kem = await generateMlKem768KeyPair(true);
    const dsa = await generateMlDsa65KeyPair(true);
    let nowSec = 1_700_000_000;
    const now = () => new Date(nowSec * 1000);

    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({
      now,
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const totpHandlers = createTotpHandlers({
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: kem.publicKey },
      keyring: [{ kid: "kem-v1", privateKey: kem.privateKey }],
      stepUpSigningKey: { kid: "su-v2", privateKey: dsa.privateKey },
      stepUpVerifyKeyring: { mlDsa65Keys: [{ kid: "su-v2", publicKey: dsa.publicKey }] },
      allowEmailMagicLinkFallback: false,
      allowPasskeyAsFallback: true,
      allowOAuthAsFallback: true,
      now,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Join + verify to obtain session A
    await authHandlers.handleJoin(req("POST", "/api/auth/join", { body: { email: "http-totp@example.org" } }), authEnv);
    const verifyA = await authHandlers.handleVerify(
      req("POST", "/api/auth/verify", { body: { token: sent[0]!.token } }),
      authEnv,
    );
    const sessionA = getCookie(verifyA, "cs_session");
    const memberAId = ((await verifyA.json()) as { member: { id: string } }).member.id;

    // Second session B for cross-session step-up binding test
    await authHandlers.handleLogin(
      req("POST", "/api/auth/login", { body: { email: "http-totp@example.org", mode: "magic" } }),
      authEnv,
    );
    const sessionB = getCookie(
      await authHandlers.handleVerify(
        req("POST", "/api/auth/verify", { body: { token: sent[1]!.token } }),
        authEnv,
      ),
      "cs_session",
    );

    // 1. CSRF and unauthenticated checks on POST /enroll
    const csrfBlocked = await totpHandlers.handleEnroll(
      new Request(`${ORIGIN}/api/auth/totp/enroll`, {
        method: "POST",
        headers: { Origin: "https://evil.example.org", "Sec-Fetch-Site": "cross-site", Cookie: sessionA },
      }),
      authEnv,
    );
    expect(csrfBlocked.status).toBe(403);
    const unauthEnroll = await totpHandlers.handleEnroll(req("POST", "/api/auth/totp/enroll"), authEnv);
    expect(unauthEnroll.status).toBe(401);

    // 2. Enroll returns secret + otpauth_uri once and never leaks encrypted_secret
    const enrollRes = await totpHandlers.handleEnroll(
      req("POST", "/api/auth/totp/enroll", { cookie: sessionA }),
      authEnv,
    );
    expect(enrollRes.status).toBe(201);
    expect(enrollRes.headers.get("Cache-Control")).toBe("no-store");
    const enrollRaw = await enrollRes.text();
    expect(enrollRaw).not.toContain("encrypted_secret");
    expect(enrollRaw).not.toContain("pqe1.");
    const enrolled = JSON.parse(enrollRaw) as { secret: string; otpauth_uri: string };
    expect(enrolled.otpauth_uri.startsWith("otpauth://totp/")).toBe(true);

    // 3. Confirm requires pepper, rejects invalid code, and succeeds with 10 recovery codes
    const noPepperConfirm = await totpHandlers.handleConfirm(
      req("POST", "/api/auth/totp/confirm", { cookie: sessionA, body: { code: "000000" } }),
      { DB: env.DB },
    );
    expect(noPepperConfirm.status).toBe(503);

    const badConfirm = await totpHandlers.handleConfirm(
      req("POST", "/api/auth/totp/confirm", { cookie: sessionA, body: { code: "000000" } }),
      authEnv,
    );
    expect(badConfirm.status).toBe(400);

    const code1 = (await generateTotpCode(enrolled.secret, { timestampSeconds: nowSec })).code;
    const confirmRes = await totpHandlers.handleConfirm(
      req("POST", "/api/auth/totp/confirm", { cookie: sessionA, body: { code: code1 } }),
      authEnv,
    );
    expect(confirmRes.status).toBe(200);
    const confirmed = (await confirmRes.json()) as {
      ok: boolean;
      verified: boolean;
      recovery_codes: string[];
      remaining_recovery_codes: number;
      step_up_token?: string;
    };
    expect(confirmed.recovery_codes).toHaveLength(10);
    expect(confirmed.remaining_recovery_codes).toBe(10);
    // Enrollment confirmation MUST NOT mint a step-up proof.
    expect(confirmed.step_up_token).toBeUndefined();

    // Re-enroll and repeat confirm rejected with 409
    expect(
      (await totpHandlers.handleEnroll(req("POST", "/api/auth/totp/enroll", { cookie: sessionA }), authEnv))
        .status,
    ).toBe(409);
    expect(
      (
        await totpHandlers.handleConfirm(
          req("POST", "/api/auth/totp/confirm", { cookie: sessionA, body: { code: code1 } }),
          authEnv,
        )
      ).status,
    ).toBe(409);

    // 4. Verify: both/neither -> 400; same-step TOTP replay -> 401; next step -> 200
    expect(
      (
        await totpHandlers.handleVerify(
          req("POST", "/api/auth/totp/verify", { cookie: sessionA, body: {} }),
          authEnv,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await totpHandlers.handleVerify(
          req("POST", "/api/auth/totp/verify", {
            cookie: sessionA,
            body: { code: code1, recovery_code: confirmed.recovery_codes[0] },
          }),
          authEnv,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await totpHandlers.handleVerify(
          req("POST", "/api/auth/totp/verify", { cookie: sessionA, body: { code: code1 } }),
          authEnv,
        )
      ).status,
    ).toBe(401);

    nowSec += 30;
    const code2 = (await generateTotpCode(enrolled.secret, { timestampSeconds: nowSec })).code;
    const verifyTotpRes = await totpHandlers.handleVerify(
      req("POST", "/api/auth/totp/verify", { cookie: sessionA, body: { code: code2 } }),
      authEnv,
    );
    expect(verifyTotpRes.status).toBe(200);
    const verifyTotpBody = (await verifyTotpRes.json()) as {
      ok: boolean;
      method: string;
      step_up_token: string;
    };
    expect(verifyTotpBody.method).toBe("totp");
    expect(verifyTotpBody.step_up_token.startsWith("v2.su-v2.")).toBe(true);

    // Recovery code burns once
    const recRes1 = await totpHandlers.handleVerify(
      req("POST", "/api/auth/totp/verify", {
        cookie: sessionA,
        body: { recovery_code: confirmed.recovery_codes[0] },
      }),
      authEnv,
    );
    expect(recRes1.status).toBe(200);
    expect(await recRes1.json()).toMatchObject({
      ok: true,
      method: "recovery_code",
      remaining_recovery_codes: 9,
    });
    const recRes2 = await totpHandlers.handleVerify(
      req("POST", "/api/auth/totp/verify", {
        cookie: sessionA,
        body: { recovery_code: confirmed.recovery_codes[0] },
      }),
      authEnv,
    );
    expect(recRes2.status).toBe(401);

    // 5. Step-up enforcement on POST /recovery-codes/rotate
    expect(
      (
        await totpHandlers.handleRotateRecoveryCodes(
          req("POST", "/api/auth/totp/recovery-codes/rotate", { cookie: sessionA }),
          authEnv,
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await totpHandlers.handleRotateRecoveryCodes(
          req("POST", "/api/auth/totp/recovery-codes/rotate", {
            cookie: sessionA,
            headers: { [STEP_UP_HEADER]: "v2.invalid.token.sig" },
          }),
          authEnv,
        )
      ).status,
    ).toBe(403);
    // Token bound to session A must be rejected on session B
    expect(
      (
        await totpHandlers.handleRotateRecoveryCodes(
          req("POST", "/api/auth/totp/recovery-codes/rotate", {
            cookie: sessionB,
            headers: { [STEP_UP_HEADER]: verifyTotpBody.step_up_token },
          }),
          authEnv,
        )
      ).status,
    ).toBe(403);

    const rotateRes = await totpHandlers.handleRotateRecoveryCodes(
      req("POST", "/api/auth/totp/recovery-codes/rotate", {
        cookie: sessionA,
        headers: { [STEP_UP_HEADER]: verifyTotpBody.step_up_token },
      }),
      authEnv,
    );
    expect(rotateRes.status).toBe(200);
    const rotated = (await rotateRes.json()) as {
      ok: boolean;
      recovery_codes: string[];
      remaining_recovery_codes: number;
    };
    expect(rotated.recovery_codes).toHaveLength(10);
    // Old unused code is invalidated after rotation
    expect(
      (
        await totpHandlers.handleVerify(
          req("POST", "/api/auth/totp/verify", {
            cookie: sessionA,
            body: { recovery_code: confirmed.recovery_codes[1] },
          }),
          authEnv,
        )
      ).status,
    ).toBe(401);

    // 6. DELETE / requires step-up and blocks removing last allowed login factor without wiping recovery codes
    expect(
      (await totpHandlers.handleDisable(req("DELETE", "/api/auth/totp", { cookie: sessionA }), authEnv))
        .status,
    ).toBe(403);

    const blockedDisable = await totpHandlers.handleDisable(
      req("DELETE", "/api/auth/totp", {
        cookie: sessionA,
        headers: { [STEP_UP_HEADER]: verifyTotpBody.step_up_token },
      }),
      authEnv,
    );
    expect(blockedDisable.status).toBe(409);
    expect(await blockedDisable.json()).toEqual({ error: "last_login_method" });
    expect(await countRemainingRecoveryCodes(env.DB, memberAId)).toBe(10);

    // Adding a password lets DELETE / succeed and deletes both TOTP factor and recovery codes
    await env.DB.prepare("UPDATE community_members SET password_hash = ? WHERE id = ?")
      .bind("hashed-pw", memberAId)
      .run();
    const okDisable = await totpHandlers.handleDisable(
      req("DELETE", "/api/auth/totp", {
        cookie: sessionA,
        headers: { [STEP_UP_HEADER]: verifyTotpBody.step_up_token },
      }),
      authEnv,
    );
    expect(okDisable.status).toBe(200);
    expect(await okDisable.json()).toEqual({ ok: true, disabled: true });
    expect(await countRemainingRecoveryCodes(env.DB, memberAId)).toBe(0);

    // Rotating recovery codes after TOTP disable must return 404 and leave zero orphan codes
    const postDisableRotate = await totpHandlers.handleRotateRecoveryCodes(
      req("POST", "/api/auth/totp/recovery-codes/rotate", {
        cookie: sessionA,
        headers: { [STEP_UP_HEADER]: verifyTotpBody.step_up_token },
      }),
      authEnv,
    );
    expect(postDisableRotate.status).toBe(404);
    expect(await postDisableRotate.json()).toEqual({ error: "totp_not_enabled" });
    expect(await countRemainingRecoveryCodes(env.DB, memberAId)).toBe(0);

    // 7. Expired step-up token rejected
    nowSec += 400;
    const expiredDisable = await totpHandlers.handleDisable(
      req("DELETE", "/api/auth/totp", {
        cookie: sessionA,
        headers: { [STEP_UP_HEADER]: verifyTotpBody.step_up_token },
      }),
      authEnv,
    );
    expect(expiredDisable.status).toBe(403);

    // 8. Rate-limit 429 + Retry-After + fail-closed behavior
    const limitedHandlers = createTotpHandlers({
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: kem.publicKey },
      keyring: [{ kid: "kem-v1", privateKey: kem.privateKey }],
      rateLimitFailClosed: true,
      now,
    });
    const limiter = createMemoryRateLimiter({ limit: 1, windowMs: 60_000, now: () => nowSec * 1000 });
    expect(
      (
        await limitedHandlers.handleVerify(
          req("POST", "/api/auth/totp/verify", { cookie: sessionA, body: { code: "123456" } }),
          { ...authEnv, AUTH_RATE_LIMIT: limiter },
        )
      ).status,
    ).toBe(401);
    const rateLimitedRes = await limitedHandlers.handleVerify(
      req("POST", "/api/auth/totp/verify", { cookie: sessionA, body: { code: "123456" } }),
      { ...authEnv, AUTH_RATE_LIMIT: limiter },
    );
    expect(rateLimitedRes.status).toBe(429);
    expect(rateLimitedRes.headers.get("Retry-After")).toBe("60");
    const throwingRes = await limitedHandlers.handleVerify(
      req("POST", "/api/auth/totp/verify", { cookie: sessionA, body: { code: "123456" } }),
      {
        ...authEnv,
        AUTH_RATE_LIMIT: {
          async limit() {
            throw new Error("limiter down");
          },
        },
      },
    );
    expect(throwingRes.status).toBe(429);
  });

  it("enforces requireStepUp session-freshness mode when no step-up keyring is supplied", async () => {
    let nowSec = 1_700_000_000;
    const now = () => new Date(nowSec * 1000);
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({
      now,
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    await authHandlers.handleJoin(req("POST", "/api/auth/join", { body: { email: "fresh@example.org" } }), authEnv);
    const sessionCookie = getCookie(
      await authHandlers.handleVerify(req("POST", "/api/auth/verify", { body: { token: sent[0]!.token } }), authEnv),
      "cs_session",
    );

    const freshRes = await requireStepUp(
      req("POST", "/api/sensitive", { cookie: sessionCookie }),
      authEnv,
      { maxAgeSeconds: 300, now },
    );
    expect(freshRes.ok).toBe(true);
    if (freshRes.ok) {
      expect(freshRes.via).toBe("fresh_session");
    }

    // Advance past 300s session freshness window
    nowSec += 301;
    const staleRes = await requireStepUp(
      req("POST", "/api/sensitive", { cookie: sessionCookie }),
      authEnv,
      { maxAgeSeconds: 300, now },
    );
    expect(staleRes.ok).toBe(false);
    if (!staleRes.ok) {
      expect(staleRes.code).toBe("STEP_UP_REQUIRED");
      expect(staleRes.response.status).toBe(403);
    }
  });

  it("requires step-up or fresh session on POST /enroll and pins encrypted_secret on confirm", async () => {
    const kem = await generateMlKem768KeyPair(true);
    let nowSec = 1_700_000_000;
    const now = () => new Date(nowSec * 1000);
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({
      now,
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const totpHandlers = createTotpHandlers({
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: kem.publicKey },
      keyring: [{ kid: "kem-v1", privateKey: kem.privateKey }],
      now,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    await authHandlers.handleJoin(req("POST", "/api/auth/join", { body: { email: "race@example.org" } }), authEnv);
    const verifyRes = await authHandlers.handleVerify(
      req("POST", "/api/auth/verify", { body: { token: sent[0]!.token } }),
      authEnv,
    );
    const sessionCookie = getCookie(verifyRes, "cs_session");
    const memberId = ((await verifyRes.json()) as { member: { id: string } }).member.id;

    // Stale session without X-CS-Step-Up cannot enroll TOTP.
    nowSec += 301;
    const staleEnroll = await totpHandlers.handleEnroll(
      req("POST", "/api/auth/totp/enroll", { cookie: sessionCookie }),
      authEnv,
    );
    expect(staleEnroll.status).toBe(403);
    expect(await staleEnroll.json()).toMatchObject({ error: "step_up_required" });

    // Confirm race: pending enrollment replaced between verify and batch write must fail cleanly.
    const first = await enrollMemberTotp(env.DB, {
      memberId,
      accountName: "race@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: kem.publicKey },
      now: now(),
    });
    const firstCode = (await generateTotpCode(first.secretBase32, { timestampSeconds: nowSec })).code;

    const raceDb: D1LikeDatabase = {
      prepare: env.DB.prepare.bind(env.DB),
      async batch(statements) {
        await enrollMemberTotp(env.DB, {
          memberId,
          accountName: "race@example.org",
          issuer: "PQ Test",
          recipient: { kid: "kem-v1", publicKey: kem.publicKey },
          now: now(),
        });
        return env.DB.batch(statements);
      },
    };
    const raceResult = await confirmPendingMemberTotpWithRecoveryCodes(raceDb, {
      memberId,
      code: firstCode,
      pepper: TEST_PEPPER,
      keyring: [{ kid: "kem-v1", privateKey: kem.privateKey }],
      timestampSeconds: nowSec,
      now: now(),
    });
    expect(raceResult).toEqual({ confirmed: false, code: "invalid_code" });

    const factor = await env.DB.prepare(
      "SELECT verified_at FROM member_totp_factors WHERE member_id = ?",
    )
      .bind(memberId)
      .first<{ verified_at: string | null }>();
    expect(factor?.verified_at).toBeNull();
    expect(await countRemainingRecoveryCodes(env.DB, memberId)).toBe(0);
  });

  it("batch-rotates D1 TOTP envelopes across mixed kids while preserving verification and isolating bad rows", async () => {
    const k1 = await generateMlKem768KeyPair(true);
    const k2 = await generateMlKem768KeyPair(true);
    const ts = 1_700_000_000;
    const now = new Date(ts * 1000);

    const join = async (email: string) => {
      const joined = await joinMember(env.DB, { email }, { now });
      if (!joined.created) throw new Error(`Expected member for ${email}`);
      return joined.memberId;
    };

    const m1 = await join("rot1@example.org");
    const m2 = await join("rot2@example.org");
    const m3 = await join("rot3@example.org");
    const mBad = await join("rotbad@example.org");

    const e1 = await enrollMemberTotp(env.DB, {
      memberId: m1,
      accountName: "rot1@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
      now,
    });
    const e2 = await enrollMemberTotp(env.DB, {
      memberId: m2,
      accountName: "rot2@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
      now,
    });
    const e3 = await enrollMemberTotp(env.DB, {
      memberId: m3,
      accountName: "rot3@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v2", publicKey: k2.publicKey },
      now,
    });
    await enrollMemberTotp(env.DB, {
      memberId: mBad,
      accountName: "rotbad@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
      now,
    });

    for (const [id, secret, kid, priv] of [
      [m1, e1.secretBase32, "kem-v1", k1.privateKey],
      [m2, e2.secretBase32, "kem-v1", k1.privateKey],
      [m3, e3.secretBase32, "kem-v2", k2.privateKey],
    ] as const) {
      const code = (await generateTotpCode(secret, { timestampSeconds: ts })).code;
      const conf = await confirmMemberTotp(env.DB, {
        memberId: id,
        code,
        keyring: [{ kid, privateKey: priv }],
        timestampSeconds: ts,
        now,
      });
      expect(conf.confirmed).toBe(true);
    }

    await env.DB.prepare("UPDATE member_totp_factors SET encrypted_secret = ? WHERE member_id = ?")
      .bind("corrupt-envelope", mBad)
      .run();

    // Rotate in 2-row pages across all 4 rows.
    const page1 = await rotateTotpEnvelopesBatch(
      env.DB,
      [{ kid: "kem-v1", privateKey: k1.privateKey }],
      {
        newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
        batchSize: 2,
        maxBatches: 1,
        now: new Date((ts + 10) * 1000),
      },
    );
    expect(page1.done).toBe(false);
    expect(page1.nextCursor).not.toBeNull();

    // Mid-rotation: dual keyring verifies all three healthy members.
    for (const [id, secret] of [
      [m1, e1.secretBase32],
      [m2, e2.secretBase32],
      [m3, e3.secretBase32],
    ] as const) {
      const code = (await generateTotpCode(secret, { timestampSeconds: ts + 30 })).code;
      expect(
        (
          await verifyMemberTotp(env.DB, {
            memberId: id,
            code,
            keyring: [
              { kid: "kem-v2", privateKey: k2.privateKey },
              { kid: "kem-v1", privateKey: k1.privateKey },
            ],
            timestampSeconds: ts + 30,
          })
        ).valid,
      ).toBe(true);
    }

    const page2 = await rotateTotpEnvelopesBatch(
      env.DB,
      [{ kid: "kem-v1", privateKey: k1.privateKey }],
      {
        newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
        batchSize: 2,
        maxBatches: 1,
        cursor: page1.nextCursor,
        now: new Date((ts + 40) * 1000),
      },
    );
    expect(page2.done).toBe(true);
    expect(page2.nextCursor).toBeNull();

    expect(page1.rotated + page2.rotated).toBe(2);
    expect(page1.skipped + page2.skipped).toBe(1);
    expect(page1.failed + page2.failed).toBe(1);
    expect([...page1.failures, ...page2.failures]).toEqual([
      { memberId: mBad, kid: null, reason: "MALFORMED_ENVELOPE" },
    ]);

    // Idempotent re-run after retiring kem-v1.
    const rerun = await rotateTotpEnvelopesBatch(env.DB, [], {
      newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
    });
    expect(rerun).toMatchObject({ scanned: 4, rotated: 0, skipped: 3, failed: 1, done: true });

    // Post-retirement: kem-v2 alone verifies all three healthy members.
    for (const [id, secret] of [
      [m1, e1.secretBase32],
      [m2, e2.secretBase32],
      [m3, e3.secretBase32],
    ] as const) {
      const code = (await generateTotpCode(secret, { timestampSeconds: ts + 60 })).code;
      expect(
        (
          await verifyMemberTotp(env.DB, {
            memberId: id,
            code,
            keyring: [{ kid: "kem-v2", privateKey: k2.privateKey }],
            timestampSeconds: ts + 60,
          })
        ).valid,
      ).toBe(true);
    }
  });
});
