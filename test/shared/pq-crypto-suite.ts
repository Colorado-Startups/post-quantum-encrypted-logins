import { describe, expect, it } from "vitest";

import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SEED_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  ML_KEM_768_CIPHERTEXT_BYTES,
  ML_KEM_768_PUBLIC_KEY_BYTES,
  ML_KEM_768_SEED_BYTES,
  PQ_ALGORITHMS,
  assertPostQuantumWebCryptoSupported,
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqual,
  decryptEnvelope,
  decryptEnvelopeToString,
  deriveMlDsa65PublicKey,
  deriveMlKem768PublicKey,
  encryptEnvelope,
  enforcePostQuantumTls,
  exportMlDsa65Jwk,
  exportMlDsa65PrivateSeed,
  exportMlDsa65PublicKey,
  exportMlKem768Jwk,
  exportMlKem768PrivateSeed,
  exportMlKem768PublicKey,
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
  importMlDsa65PrivateKey,
  importMlDsa65PublicKey,
  importMlKem768PrivateKey,
  importMlKem768PublicKey,
  inspectEdgeTls,
  isPostQuantumWebCryptoSupported,
  parseEnvelopeHeader,
  rotateEnvelope,
  signTokenV1Hmac,
  signTokenV2,
  verifyTokenDual,
} from "../../packages/core/index.js";

function flipByteInBase64Url(segment: string, byteIndex = 0): string {
  const bytes = base64UrlToBytes(segment);
  if (!bytes || bytes.byteLength <= byteIndex) {
    throw new Error("Expected valid non-empty base64url segment");
  }
  bytes[byteIndex] = bytes[byteIndex]! ^ 0xff;
  return bytesToBase64Url(bytes);
}

function keyEntry(kid: string, privateKey: CryptoKey): { kid: string; privateKey: CryptoKey } {
  return { kid, privateKey };
}

export function definePqCryptoSuite(runtimeName: string): void {
  describe(`pq-crypto (${runtimeName})`, () => {
    it("detects native post-quantum WebCrypto support", () => {
      expect(isPostQuantumWebCryptoSupported()).toBe(true);
      expect(() => assertPostQuantumWebCryptoSupported()).not.toThrow();
    });

    it("enforces strict canonical base64url and constant-time equality", () => {
      const sample = new Uint8Array([0, 1, 2, 253, 254, 255]);
      const encoded = bytesToBase64Url(sample);
      expect(base64UrlToBytes(encoded)).toEqual(sample);
      expect(base64UrlToBytes("")).toEqual(new Uint8Array(0));
      // Non-canonical trailing bits must be rejected.
      expect(base64UrlToBytes("AB")).toBeNull();
      expect(base64UrlToBytes("A")).toBeNull();
      expect(base64UrlToBytes("bad+chars/=")).toBeNull();

      expect(constantTimeEqual(sample, new Uint8Array(sample))).toBe(true);
      expect(constantTimeEqual(sample, new Uint8Array([0, 1, 2, 253, 254, 0]))).toBe(false);
      expect(constantTimeEqual(sample, sample.subarray(0, 3))).toBe(false);
    });

    describe("ML-DSA-65 signing and v1/v2 dual-verify matrix", () => {
      it("round-trips raw-seed, raw-public, jwk, and derived public keys", async () => {
        const pair = await generateMlDsa65KeyPair(true);
        const seedB64 = await exportMlDsa65PrivateSeed(pair.privateKey);
        const pubB64 = await exportMlDsa65PublicKey(pair.publicKey);
        const privJwk = await exportMlDsa65Jwk(pair.privateKey);
        const pubJwk = await exportMlDsa65Jwk(pair.publicKey);

        expect(base64UrlToBytes(seedB64)?.byteLength).toBe(ML_DSA_65_SEED_BYTES);
        expect(base64UrlToBytes(pubB64)?.byteLength).toBe(ML_DSA_65_PUBLIC_KEY_BYTES);
        expect(privJwk.kty).toBe("AKP");
        expect(pubJwk.kty).toBe("AKP");

        const impPriv = await importMlDsa65PrivateKey(seedB64, { extractable: true });
        const impPub = await importMlDsa65PublicKey(pubB64);
        const derivedPub = await deriveMlDsa65PublicKey(impPriv);
        const impPrivJwk = await importMlDsa65PrivateKey(privJwk, { format: "jwk" });
        const impPubJwk = await importMlDsa65PublicKey(pubJwk, { format: "jwk" });

        const token = await signTokenV2(
          { sub: "member_1", emailVerified: true },
          { kid: "dsa-k1", privateKey: impPrivJwk },
          { nowSeconds: 1_700_000_000, ttlSeconds: 300 },
        );
        const parts = token.split(".");
        expect(parts).toHaveLength(4);
        expect(base64UrlToBytes(parts[3]!)?.byteLength).toBe(ML_DSA_65_SIGNATURE_BYTES);

        for (const publicKey of [impPub, derivedPub, impPubJwk]) {
          const result = await verifyTokenDual<{ sub: string; emailVerified: boolean }>(
            token,
            { mlDsa65Keys: [{ kid: "dsa-k1", publicKey }] },
            { nowSeconds: 1_700_000_010 },
          );
          expect(result.ok).toBe(true);
          if (result.ok) {
            expect(result.version).toBe("v2");
            expect(result.algorithm).toBe(PQ_ALGORITHMS.signing);
            expect(result.kid).toBe("dsa-k1");
            expect(result.payload.sub).toBe("member_1");
          }
        }
      });

      it("supports v1 HMAC-SHA256 + v2 ML-DSA-65 dual-verify and zero-downtime rotation", async () => {
        const dsa1 = await generateMlDsa65KeyPair(true);
        const dsa2 = await generateMlDsa65KeyPair(true);
        const hmacSecret = crypto.getRandomValues(new Uint8Array(32));
        const verifyOnlyHmacKey = await crypto.subtle.importKey(
          "raw",
          hmacSecret,
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["verify"],
        );
        const now = 1_700_000_000;

        const keyring = {
          mlDsa65Keys: [
            { kid: "dsa-1", publicKey: dsa1.publicKey },
            { kid: "dsa-2", publicKey: dsa2.publicKey },
          ],
          hmacV1Keys: [{ kid: "hmac-1", secret: verifyOnlyHmacKey }],
        };

        const v1Token = await signTokenV1Hmac(
          { sub: "m_1", iss: "https://auth.example", aud: "app-a" },
          { kid: "hmac-1", secret: hmacSecret },
          { nowSeconds: now, ttlSeconds: 600 },
        );
        const v2Token1 = await signTokenV2(
          { sub: "m_1", iss: "https://auth.example", aud: "app-a" },
          keyEntry("dsa-1", dsa1.privateKey),
          { nowSeconds: now, ttlSeconds: 600 },
        );
        const v2Token2 = await signTokenV2(
          { sub: "m_2", iss: "https://auth.example", aud: "app-a" },
          keyEntry("dsa-2", dsa2.privateKey),
          { nowSeconds: now, ttlSeconds: 600 },
        );

        const r1 = await verifyTokenDual(v1Token, keyring, {
          nowSeconds: now,
          expectedIss: "https://auth.example",
          expectedAud: "app-a",
        });
        expect(r1.ok).toBe(true);
        if (r1.ok) expect(r1.algorithm).toBe(PQ_ALGORITHMS.legacyMac);

        // Disabling v1 rejects legacy tokens while accepting both rotated v2 keys.
        const r1Disabled = await verifyTokenDual(v1Token, keyring, {
          nowSeconds: now,
          allowV1: false,
        });
        expect(r1Disabled).toMatchObject({ ok: false, code: "V1_DISABLED" });

        const r2a = await verifyTokenDual(v2Token1, keyring, {
          nowSeconds: now,
          expectedIss: "https://auth.example",
          expectedAud: "app-a",
        });
        const r2b = await verifyTokenDual(v2Token2, keyring, {
          nowSeconds: now,
          expectedIss: "https://auth.example",
          expectedAud: "app-a",
        });
        expect(r2a.ok).toBe(true);
        expect(r2b.ok).toBe(true);
      });

      it("rejects tampering, algorithm downgrade, wrong claims, and oversized tokens", async () => {
        const dsa = await generateMlDsa65KeyPair(true);
        const hmacSecret = crypto.getRandomValues(new Uint8Array(32));
        const now = 1_700_000_000;
        const keyring = {
          mlDsa65Keys: [{ kid: "dsa-1", publicKey: dsa.publicKey }],
          hmacV1Keys: [{ kid: "hmac-1", secret: hmacSecret }],
        };

        const token = await signTokenV2(
          { sub: "m_9", iss: "https://issuer.example", aud: "companion" },
          { kid: "dsa-1", privateKey: dsa.privateKey },
          { nowSeconds: now, ttlSeconds: 60 },
        );
        const [ver, kid, payload, sig] = token.split(".") as [string, string, string, string];

        expect(
          await verifyTokenDual(`${ver}.${kid}.${flipByteInBase64Url(payload, 2)}.${sig}`, keyring, {
            nowSeconds: now,
          }),
        ).toMatchObject({ ok: false, code: "INVALID_SIGNATURE" });

        expect(
          await verifyTokenDual(`${ver}.${kid}.${payload}.${flipByteInBase64Url(sig, 10)}`, keyring, {
            nowSeconds: now,
          }),
        ).toMatchObject({ ok: false, code: "INVALID_SIGNATURE" });

        // Version downgrade v2 -> v1 with known v1 kid must fail.
        expect(
          await verifyTokenDual(`v1.hmac-1.${payload}.${sig}`, keyring, { nowSeconds: now }),
        ).toMatchObject({ ok: false, code: "INVALID_SIGNATURE" });

        expect(
          await verifyTokenDual(`${ver}.unknown-kid.${payload}.${sig}`, keyring, {
            nowSeconds: now,
          }),
        ).toMatchObject({ ok: false, code: "UNKNOWN_KID" });

        expect(
          await verifyTokenDual(`v3.${kid}.${payload}.${sig}`, keyring, { nowSeconds: now }),
        ).toMatchObject({ ok: false, code: "UNSUPPORTED_VERSION" });

        expect(
          await verifyTokenDual(token, keyring, { nowSeconds: now + 100 }),
        ).toMatchObject({ ok: false, code: "TOKEN_EXPIRED" });

        expect(
          await verifyTokenDual(token, keyring, { nowSeconds: now - 100 }),
        ).toMatchObject({ ok: false, code: "TOKEN_FROM_FUTURE" });

        expect(
          await verifyTokenDual(token, keyring, { nowSeconds: now, expectedAud: "wrong-aud" }),
        ).toMatchObject({ ok: false, code: "AUDIENCE_MISMATCH" });

        expect(
          await verifyTokenDual(token, keyring, { nowSeconds: now, expectedIss: "https://evil" }),
        ).toMatchObject({ ok: false, code: "ISSUER_MISMATCH" });

        expect(
          await verifyTokenDual(token, keyring, { nowSeconds: now, maxTokenBytes: 64 }),
        ).toMatchObject({ ok: false, code: "TOKEN_TOO_LARGE" });

        // Prototype-polluting payload keys rejected at sign time and verify time.
        const protoPayload = JSON.parse('{"sub":"x","__proto__":{"admin":true}}') as Record<
          string,
          unknown
        >;
        await expect(
          signTokenV2(protoPayload, { kid: "dsa-1", privateKey: dsa.privateKey }),
        ).rejects.toThrow();

        // Sign raw JSON containing "__proto__" directly to prove verify-time rejection.
        const enc = new TextEncoder();
        const protoPayloadB64 = bytesToBase64Url(
          enc.encode(`{"sub":"x","iat":${now},"exp":${now + 60},"__proto__":{"admin":true}}`),
        );
        const protoSigningInput = `v2.dsa-1.${protoPayloadB64}`;
        const protoSig = await crypto.subtle.sign(
          PQ_ALGORITHMS.signing as AlgorithmIdentifier,
          dsa.privateKey,
          enc.encode(protoSigningInput),
        );
        const protoToken = `${protoSigningInput}.${bytesToBase64Url(new Uint8Array(protoSig))}`;
        expect(await verifyTokenDual(protoToken, keyring, { nowSeconds: now })).toMatchObject({
          ok: false,
          code: "INVALID_PAYLOAD",
        });

        // Signature must be verified before decoding/parsing non-JSON payload.
        const nonJsonB64 = bytesToBase64Url(enc.encode("not-json-at-all"));
        expect(
          await verifyTokenDual(`v2.dsa-1.${nonJsonB64}.${sig}`, keyring, { nowSeconds: now }),
        ).toMatchObject({ ok: false, code: "INVALID_SIGNATURE" });

        await expect(
          signTokenV2(
            { sub: "m_big", data: "x".repeat(12_000) },
            keyEntry("dsa-1", dsa.privateKey),
            { nowSeconds: now },
          ),
        ).rejects.toThrow();

        // Extra segment must be rejected as malformed.
        expect(await verifyTokenDual(`${token}.extra`, keyring, { nowSeconds: now })).toMatchObject({
          ok: false,
          code: "MALFORMED_TOKEN",
        });
      });
    });

    describe("ML-KEM-768 + AES-256-GCM envelope encryption", () => {
      it("round-trips raw-seed, raw-public, jwk, and derived keys with non-deterministic ciphertexts", async () => {
        const pair = await generateMlKem768KeyPair(true);
        const seedB64 = await exportMlKem768PrivateSeed(pair.privateKey);
        const pubB64 = await exportMlKem768PublicKey(pair.publicKey);
        const privJwk = await exportMlKem768Jwk(pair.privateKey);
        const pubJwk = await exportMlKem768Jwk(pair.publicKey);

        expect(base64UrlToBytes(seedB64)?.byteLength).toBe(ML_KEM_768_SEED_BYTES);
        expect(base64UrlToBytes(pubB64)?.byteLength).toBe(ML_KEM_768_PUBLIC_KEY_BYTES);
        expect(privJwk.kty).toBe("AKP");
        expect(pubJwk.kty).toBe("AKP");

        const impPriv = await importMlKem768PrivateKey(seedB64, { extractable: true });
        const impPub = await importMlKem768PublicKey(pubB64);
        const derivedPub = await deriveMlKem768PublicKey(impPriv);

        const secret = "otpauth-seed-JBSWY3DPEHPK3PXP-unicode-🏔️";
        const aad = "member:m_1:totp_seed";
        const env1 = await encryptEnvelope(secret, { kid: "kem-1", publicKey: impPub }, { aad });
        const env2 = await encryptEnvelope(secret, { kid: "kem-1", publicKey: derivedPub }, { aad });

        expect(env1).not.toBe(env2);
        expect(parseEnvelopeHeader(env1)).toEqual({ version: "pqe1", kid: "kem-1" });
        expect(base64UrlToBytes(env1.split(".")[2]!)?.byteLength).toBe(ML_KEM_768_CIPHERTEXT_BYTES);

        const decrypted = await decryptEnvelopeToString(
          env1,
          [{ kid: "kem-1", privateKey: impPriv }],
          { aad },
        );
        expect(decrypted).toBe(secret);

        // Empty plaintext and leading U+FEFF round-trip.
        const bomSecret = "\uFEFFleading-bom-value";
        const bomEnv = await encryptEnvelope(bomSecret, { kid: "kem-1", publicKey: impPub });
        expect(
          await decryptEnvelopeToString(bomEnv, [keyEntry("kem-1", impPriv)]),
        ).toBe(bomSecret);

        const emptyEnv = await encryptEnvelope("", { kid: "kem-1", publicKey: impPub });
        expect(await decryptEnvelope(emptyEnv, [keyEntry("kem-1", impPriv)])).toEqual(
          new Uint8Array(0),
        );

        // Enforce serialized envelope size limit during both encrypt and rotate.
        await expect(
          encryptEnvelope("a".repeat(256), { kid: "kem-1", publicKey: impPub }, { maxEnvelopeBytes: 1_800 }),
        ).rejects.toThrow();
        const shortKidEnv = await encryptEnvelope("hi", { kid: "a", publicKey: impPub });
        await expect(
          rotateEnvelope(
            shortKidEnv,
            [keyEntry("a", impPriv)],
            { kid: "longer-recipient-kid-2026", publicKey: impPub },
            { maxEnvelopeBytes: shortKidEnv.length + 4 },
          ),
        ).rejects.toThrow();
      });

      it("rotates envelopes cleanly and rejects tampering or cross-row AAD transplant", async () => {
        const k1 = await generateMlKem768KeyPair(true);
        const k2 = await generateMlKem768KeyPair(true);
        const aad = "member:m_42:totp_seed";

        const env1 = await encryptEnvelope("top-secret-seed", { kid: "kem-1", publicKey: k1.publicKey }, { aad });
        const env2 = await rotateEnvelope(
          env1,
          [keyEntry("kem-1", k1.privateKey)],
          { kid: "kem-2", publicKey: k2.publicKey },
          { aad },
        );

        expect(parseEnvelopeHeader(env2)).toEqual({ version: "pqe1", kid: "kem-2" });
        expect(
          await decryptEnvelopeToString(env2, [keyEntry("kem-2", k2.privateKey)], { aad }),
        ).toBe("top-secret-seed");

        // Wrong AAD (cross-member ciphertext transplant) must fail.
        await expect(
          decryptEnvelope(env2, [keyEntry("kem-2", k2.privateKey)], {
            aad: "member:m_99:totp_seed",
          }),
        ).rejects.toThrow();

        // Unknown kid must fail.
        await expect(
          decryptEnvelope(env2, [keyEntry("kem-1", k1.privateKey)], { aad }),
        ).rejects.toThrow();

        const [ver, kid, kemCt, iv, aesCt] = env2.split(".") as [
          string,
          string,
          string,
          string,
          string,
        ];
        // Tamper KEM ciphertext, IV, AES ciphertext, and kid.
        for (const tampered of [
          `${ver}.${kid}.${flipByteInBase64Url(kemCt, 0)}.${iv}.${aesCt}`,
          `${ver}.${kid}.${kemCt}.${flipByteInBase64Url(iv, 0)}.${aesCt}`,
          `${ver}.${kid}.${kemCt}.${iv}.${flipByteInBase64Url(aesCt, 0)}`,
          `${ver}.kem-1.${kemCt}.${iv}.${aesCt}`,
          `pqe0.${kid}.${kemCt}.${iv}.${aesCt}`,
        ]) {
          await expect(
            decryptEnvelope(
              tampered,
              [keyEntry("kem-1", k1.privateKey), keyEntry("kem-2", k2.privateKey)],
              { aad },
            ),
          ).rejects.toThrow();
        }
      });
    });

    describe("X25519MLKEM768 edge TLS inspection and enforcement", () => {
      it("classifies PQ, classical, unknown, and unavailable TLS groups", () => {
        expect(
          inspectEdgeTls({
            cf: {
              tlsClientKeyExchangeGroup: PQ_ALGORITHMS.tlsKeyExchangeGroup,
              tlsVersion: "TLSv1.3",
              tlsCipher: "AEAD-AES256-GCM-SHA384",
            },
          }),
        ).toEqual({
          classification: "pq",
          isPostQuantum: true,
          keyExchangeGroup: PQ_ALGORITHMS.tlsKeyExchangeGroup,
          tlsVersion: "TLSv1.3",
          tlsCipher: "AEAD-AES256-GCM-SHA384",
        });

        expect(inspectEdgeTls({ cf: { tlsClientKeyExchangeGroup: "X25519" } })).toMatchObject({
          classification: "classical",
          isPostQuantum: false,
        });
        expect(inspectEdgeTls({ cf: { tlsClientKeyExchangeGroup: "P-256" } })).toMatchObject({
          classification: "classical",
          isPostQuantum: false,
        });
        expect(inspectEdgeTls({ cf: { tlsClientKeyExchangeGroup: "NONE" } })).toMatchObject({
          classification: "classical",
          isPostQuantum: false,
        });
        expect(inspectEdgeTls({ cf: { tlsClientKeyExchangeGroup: "UNK" } })).toMatchObject({
          classification: "unknown",
          isPostQuantum: false,
        });
        expect(inspectEdgeTls({})).toMatchObject({
          classification: "unavailable",
          isPostQuantum: false,
          keyExchangeGroup: null,
        });
      });

      it("supports observe and enforce (426) modes with strict localhost bypass", async () => {
        const classicalReq = { cf: { tlsClientKeyExchangeGroup: "X25519" } };
        const observed = enforcePostQuantumTls(classicalReq, { mode: "observe" });
        expect(observed.allowed).toBe(true);
        expect(observed.headerValue).toBe("classical:X25519");

        const enforced = enforcePostQuantumTls(classicalReq, { mode: "enforce" });
        expect(enforced.allowed).toBe(false);
        expect(enforced.response?.status).toBe(426);
        expect(enforced.response?.headers.get("Cache-Control")).toBe("no-store");
        expect(await enforced.response?.json()).toMatchObject({
          error: "post_quantum_tls_required",
          required_group: PQ_ALGORITHMS.tlsKeyExchangeGroup,
          status: "classical",
        });

        const pqAllowed = enforcePostQuantumTls(
          { cf: { tlsClientKeyExchangeGroup: PQ_ALGORITHMS.tlsKeyExchangeGroup } },
          { mode: "enforce" },
        );
        expect(pqAllowed.allowed).toBe(true);
        expect(pqAllowed.headerValue).toBe(`pq:${PQ_ALGORITHMS.tlsKeyExchangeGroup}`);

        // Localhost bypass allowed ONLY when request.cf is absent.
        const localReq = new Request("http://127.0.0.1:8787/api/health");
        expect(
          enforcePostQuantumTls(localReq, { mode: "enforce", allowLocalhost: true }),
        ).toMatchObject({ allowed: true, headerValue: "localhost-bypass" });

        // Spoofed localhost hostname WITH request.cf present must be rejected.
        const spoofed = new Request("https://localhost/api/health");
        Object.defineProperty(spoofed, "cf", {
          value: { tlsClientKeyExchangeGroup: "X25519" },
          configurable: true,
        });
        expect(
          enforcePostQuantumTls(spoofed, { mode: "enforce", allowLocalhost: true }).allowed,
        ).toBe(false);
      });
    });
  });
}
