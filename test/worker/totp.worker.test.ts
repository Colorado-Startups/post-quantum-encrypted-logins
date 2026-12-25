import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import { joinMember } from "../../packages/cloudflare-d1/index.js";
import { generateMlKem768KeyPair } from "../../packages/core/pq-crypto.js";
import {
  confirmMemberTotp,
  countRemainingRecoveryCodes,
  disableMemberTotp,
  enrollMemberTotp,
  generateTotpCode,
  redeemMemberRecoveryCode,
  replaceMemberRecoveryCodes,
  rotateMemberTotpEnvelope,
  verifyMemberTotp,
} from "../../packages/totp/index.js";

const TEST_PEPPER = "worker-totp-test-pepper";

describe("PQ-4 encrypted TOTP & recovery codes D1 store (workerd)", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM member_recovery_codes"),
      env.DB.prepare("DELETE FROM member_totp_factors"),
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
});
