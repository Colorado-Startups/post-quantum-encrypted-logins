import { describe, expect, it } from "vitest";

import { generateMlKem768KeyPair } from "../../packages/core/pq-crypto.js";
import {
  base32Decode,
  base32Encode,
  enrollEncryptedTotp,
  generateRecoveryCodes,
  generateTotpCode,
  hashRecoveryCode,
  rotateEncryptedTotp,
  verifyEncryptedTotp,
} from "../../packages/totp/index.js";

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
});
