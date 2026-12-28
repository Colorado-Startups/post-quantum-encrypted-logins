import { describe, expect, it } from "vitest";

import {
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
  signTokenV1Hmac,
  signTokenV2,
} from "../../packages/core/pq-crypto.js";
import {
  base32Decode,
  base32Encode,
  enrollEncryptedTotp,
  generateRecoveryCodes,
  generateTotpCode,
  hashRecoveryCode,
  issueStepUpToken,
  rotateEncryptedTotp,
  verifyEncryptedTotp,
  verifyStepUpToken,
} from "../../packages/totp/index.js";
import { COSE_ALG_ES256, COSE_ALG_ML_DSA_65, toSafePasskey } from "../../packages/webauthn/index.js";

const RFC6238_SECRET_ASCII = new TextEncoder().encode("12345678901234567890");

describe("PQ-4 TOTP, ML-KEM-768 envelope, and recovery codes (node)", () => {
  it("matches official RFC 6238 SHA-1 test vectors", async () => {
    const vectors: Array<[number, string]> = [
      [59, "94287082"],
      [1111111109, "07081804"],
      [1111111111, "14050471"],
      [1234567890, "89005924"],
      [2000000000, "69279037"],
    ];
    for (const [ts, expected] of vectors) {
      const { code } = await generateTotpCode(RFC6238_SECRET_ASCII, {
        timestampSeconds: ts,
        digits: 8,
        algorithm: "SHA-1",
      });
      expect(code).toBe(expected);
    }
  });

  it("round-trips Base32 encoding", () => {
    const encoded = base32Encode(RFC6238_SECRET_ASCII);
    const decoded = base32Decode(encoded);
    expect(decoded).not.toBeNull();
    expect(new TextDecoder().decode(decoded!)).toBe("12345678901234567890");
  });

  it("encrypts TOTP seeds with ML-KEM-768, blocks AAD transplant across members, and rotates keys", async () => {
    const k1 = await generateMlKem768KeyPair(true);
    const k2 = await generateMlKem768KeyPair(true);
    const enrolled = await enrollEncryptedTotp({
      memberId: "member-a",
      accountName: "alice@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
    });
    expect(enrolled.encryptedSecret.startsWith("pqe1.kem-v1.")).toBe(true);
    expect(enrolled.otpauthUri.startsWith("otpauth://totp/")).toBe(true);

    const ts = 1_700_000_000;
    const { code } = await generateTotpCode(enrolled.secretBase32, { timestampSeconds: ts });

    // Valid under member-a
    const ok = await verifyEncryptedTotp({
      memberId: "member-a",
      encryptedSecret: enrolled.encryptedSecret,
      code,
      keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
      timestampSeconds: ts,
    });
    expect(ok.valid).toBe(true);

    // Rejected under member-b (AAD mismatch / cross-row transplant)
    const transplanted = await verifyEncryptedTotp({
      memberId: "member-b",
      encryptedSecret: enrolled.encryptedSecret,
      code,
      keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
      timestampSeconds: ts,
    });
    expect(transplanted).toEqual({ valid: false, matchedStep: null });

    // Rotate envelope from kem-v1 to kem-v2
    const rotated = await rotateEncryptedTotp({
      memberId: "member-a",
      encryptedSecret: enrolled.encryptedSecret,
      keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
      newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
    });
    expect(rotated.startsWith("pqe1.kem-v2.")).toBe(true);

    const okAfterRotate = await verifyEncryptedTotp({
      memberId: "member-a",
      encryptedSecret: rotated,
      code,
      keyring: [{ kid: "kem-v2", privateKey: k2.privateKey }],
      timestampSeconds: ts,
    });
    expect(okAfterRotate.valid).toBe(true);
  });

  it("generates unambiguous recovery codes with member-bound peppered hashes", async () => {
    const codes = generateRecoveryCodes(10);
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const code of codes) {
      expect(code).toMatch(/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);
    }
    const hA = await hashRecoveryCode("member-a", codes[0]!, "pepper-1");
    const hANoDash = await hashRecoveryCode("member-a", codes[0]!.replaceAll("-", ""), "pepper-1");
    const hB = await hashRecoveryCode("member-b", codes[0]!, "pepper-1");
    expect(hA).toBe(hANoDash);
    expect(hA).not.toBe(hB);
  });

  it("issues and verifies session-bound ML-DSA-65 step-up tokens and rejects invalid bindings or cross-protocol tokens", async () => {
    const signing = await generateMlDsa65KeyPair(true);
    const keyring = {
      mlDsa65Keys: [{ kid: "su-v2", publicKey: signing.publicKey }],
      hmacV1Keys: [{ kid: "su-v1", secret: "legacy-hmac-secret" }],
    };
    const nowSeconds = 1_700_000_000;

    const issued = await issueStepUpToken(
      {
        memberId: "member-1",
        sessionTokenHash: "session-hash-1",
        method: "totp",
      },
      { kid: "su-v2", privateKey: signing.privateKey },
      { ttlSeconds: 300, nowSeconds },
    );
    expect(issued.token.startsWith("v2.su-v2.")).toBe(true);

    // Valid round-trip
    const ok = await verifyStepUpToken(issued.token, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-1",
      maxAgeSeconds: 300,
      nowSeconds: nowSeconds + 60,
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.claims.method).toBe("totp");
      expect(ok.claims.purpose).toBe("step_up");
    }

    // Wrong member
    const wrongMember = await verifyStepUpToken(issued.token, keyring, {
      expectedMemberId: "member-2",
      expectedSessionTokenHash: "session-hash-1",
      nowSeconds: nowSeconds + 60,
    });
    expect(wrongMember.ok).toBe(false);
    if (!wrongMember.ok) expect(wrongMember.code).toBe("STEP_UP_INVALID");

    // Wrong session hash
    const wrongSession = await verifyStepUpToken(issued.token, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-other",
      nowSeconds: nowSeconds + 60,
    });
    expect(wrongSession.ok).toBe(false);
    if (!wrongSession.ok) expect(wrongSession.code).toBe("STEP_UP_INVALID");

    // Expired
    const expired = await verifyStepUpToken(issued.token, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-1",
      nowSeconds: nowSeconds + 400,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.code).toBe("STEP_UP_EXPIRED");

    // Lifetime exceeds maxAgeSeconds
    const tooLong = await verifyStepUpToken(issued.token, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-1",
      maxAgeSeconds: 120,
      nowSeconds: nowSeconds + 10,
    });
    expect(tooLong.ok).toBe(false);
    if (!tooLong.ok) expect(tooLong.code).toBe("STEP_UP_INVALID");

    // Disallowed method
    const wrongMethod = await verifyStepUpToken(issued.token, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-1",
      allowedMethods: ["passkey"],
      nowSeconds: nowSeconds + 10,
    });
    expect(wrongMethod.ok).toBe(false);
    if (!wrongMethod.ok) expect(wrongMethod.code).toBe("STEP_UP_METHOD_NOT_ALLOWED");

    // Cross-protocol federation v2 token (wrong purpose) must be rejected
    const fedToken = await signTokenV2(
      {
        sub: "member-1",
        sid: "session-hash-1",
        method: "totp",
        jti: "fed-jti-1",
        emailVerified: true,
      },
      { kid: "su-v2", privateKey: signing.privateKey },
      { nowSeconds, ttlSeconds: 300 },
    );
    const crossProtocol = await verifyStepUpToken(fedToken, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-1",
      nowSeconds: nowSeconds + 10,
    });
    expect(crossProtocol.ok).toBe(false);
    if (!crossProtocol.ok) expect(crossProtocol.code).toBe("STEP_UP_INVALID");

    // Legacy v1 HMAC token is rejected by default
    const v1Token = await signTokenV1Hmac(
      {
        purpose: "step_up",
        sub: "member-1",
        sid: "session-hash-1",
        method: "totp",
        jti: "v1-jti-1",
      },
      { kid: "su-v1", secret: "legacy-hmac-secret" },
      { nowSeconds, ttlSeconds: 300 },
    );
    const v1Rejected = await verifyStepUpToken(v1Token, keyring, {
      expectedMemberId: "member-1",
      expectedSessionTokenHash: "session-hash-1",
      nowSeconds: nowSeconds + 10,
    });
    expect(v1Rejected.ok).toBe(false);
    if (!v1Rejected.ok) expect(v1Rejected.code).toBe("STEP_UP_INVALID");
  });

  it("maps passkey rows via toSafePasskey without leaking public_key_cose", () => {
    const pq = toSafePasskey({
      credential_id: "cred-pq-1",
      member_id: "member-1",
      cose_alg: COSE_ALG_ML_DSA_65,
      public_key_cose: "TOP-SECRET-COSE-MATERIAL",
      sign_count: 5,
      aaguid: "00000000-0000-0000-0000-000000000000",
      transports: '["internal","hybrid"]',
      backup_eligible: 1,
      backup_state: 0,
      nickname: "MacBook PQ",
      created_at: "2026-12-28T00:00:00.000Z",
      updated_at: "2026-12-28T00:00:00.000Z",
      last_used_at: null,
    });
    expect(pq).toEqual({
      credential_id: "cred-pq-1",
      cose_alg: COSE_ALG_ML_DSA_65,
      post_quantum: true,
      aaguid: "00000000-0000-0000-0000-000000000000",
      transports: ["internal", "hybrid"],
      backup_eligible: true,
      backup_state: false,
      nickname: "MacBook PQ",
      created_at: "2026-12-28T00:00:00.000Z",
      updated_at: "2026-12-28T00:00:00.000Z",
      last_used_at: null,
    });
    expect("public_key_cose" in pq).toBe(false);

    const malformed = toSafePasskey({
      credential_id: "cred-es-1",
      member_id: "member-1",
      cose_alg: COSE_ALG_ES256,
      public_key_cose: "COSE-ES256",
      sign_count: 0,
      aaguid: null,
      transports: "{not-json",
      backup_eligible: 0,
      backup_state: 1,
      nickname: null,
      created_at: "2026-12-28T00:00:00.000Z",
      updated_at: "2026-12-28T00:00:00.000Z",
      last_used_at: "2026-12-28T01:00:00.000Z",
    });
    expect(malformed.post_quantum).toBe(false);
    expect(malformed.transports).toEqual([]);
    expect(malformed.backup_state).toBe(true);
  });
});
