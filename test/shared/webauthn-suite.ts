import { describe, expect, it } from "vitest";

import { bytesToBase64Url } from "../../packages/core/pq-crypto.js";
import {
  COSE_ALG_EDDSA,
  COSE_ALG_ES256,
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  COSE_CRV_ED25519,
  COSE_CRV_P256,
  COSE_KTY_AKP,
  COSE_KTY_EC2,
  COSE_KTY_OKP,
  DEFAULT_PUB_KEY_CRED_PARAMS,
  ML_DSA_WEBCRYPTO_NAMES,
  createAuthenticationOptions,
  createRegistrationOptions,
  decodeCbor,
  derEcdsaSigToP1363,
  encodeCbor,
  encodeCosePublicKey,
  parseCosePublicKey,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type PostQuantumCoseAlg,
  type SupportedCoseAlg,
} from "../../packages/webauthn/index.js";

const ORIGIN = "https://auth.example.org";
const RP_ID = "auth.example.org";
const textEncoder = new TextEncoder();

function buildDerFromP1363(p1363: Uint8Array): Uint8Array<ArrayBuffer> {
  const encodeInt = (raw: Uint8Array): number[] => {
    let start = 0;
    while (start < raw.byteLength - 1 && raw[start] === 0) start++;
    const slice = raw.subarray(start);
    const body = (slice[0]! & 0x80) !== 0 ? [0, ...slice] : [...slice];
    return [0x02, body.length, ...body];
  };
  const r = encodeInt(p1363.subarray(0, 32));
  const s = encodeInt(p1363.subarray(32, 64));
  return new Uint8Array([0x30, r.length + s.length, ...r, ...s]);
}

async function generateFixtureAuthenticator(alg: SupportedCoseAlg) {
  let keyPair: CryptoKeyPair;
  let coseBytes: Uint8Array<ArrayBuffer>;
  let signFn: (data: Uint8Array<ArrayBuffer>) => Promise<Uint8Array<ArrayBuffer>>;

  if (alg === COSE_ALG_ML_DSA_44 || alg === COSE_ALG_ML_DSA_65 || alg === COSE_ALG_ML_DSA_87) {
    const webAlg = ML_DSA_WEBCRYPTO_NAMES[alg as PostQuantumCoseAlg];
    keyPair = (await crypto.subtle.generateKey(webAlg as AlgorithmIdentifier, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw-public" as "raw", keyPair.publicKey));
    coseBytes = encodeCosePublicKey({ kty: COSE_KTY_AKP, alg, pub });
    signFn = async (data) =>
      new Uint8Array(await crypto.subtle.sign(webAlg as AlgorithmIdentifier, keyPair.privateKey, data));
  } else if (alg === COSE_ALG_EDDSA) {
    keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const x = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
    coseBytes = encodeCosePublicKey({
      kty: COSE_KTY_OKP,
      alg: COSE_ALG_EDDSA,
      crv: COSE_CRV_ED25519,
      x,
    });
    signFn = async (data) =>
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keyPair.privateKey, data));
  } else {
    keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
    coseBytes = encodeCosePublicKey({
      kty: COSE_KTY_EC2,
      alg: COSE_ALG_ES256,
      crv: COSE_CRV_P256,
      x: raw.slice(1, 33),
      y: raw.slice(33, 65),
    });
    signFn = async (data) => {
      const p1363 = new Uint8Array(
        await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, data),
      );
      return buildDerFromP1363(p1363);
    };
  }

  const credentialIdBytes = new Uint8Array(24);
  crypto.getRandomValues(credentialIdBytes);
  const credentialId = bytesToBase64Url(credentialIdBytes);
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", textEncoder.encode(RP_ID)),
  );

  async function buildRegistrationResponse(
    challenge: string,
    opts?: { origin?: string; crossOrigin?: boolean; flags?: number; rpHash?: Uint8Array },
  ) {
    const clientDataBytes = textEncoder.encode(
      JSON.stringify({
        type: "webauthn.create",
        challenge,
        origin: opts?.origin ?? ORIGIN,
        ...(opts?.crossOrigin !== undefined ? { crossOrigin: opts.crossOrigin } : {}),
      }),
    );
    const flags = opts?.flags ?? 0x45; // UP + UV + AT
    const aaguid = new Uint8Array(16);
    const authData = new Uint8Array(32 + 1 + 4 + 16 + 2 + credentialIdBytes.byteLength + coseBytes.byteLength);
    authData.set(opts?.rpHash ?? rpIdHash, 0);
    authData[32] = flags;
    new DataView(authData.buffer).setUint32(33, 1, false);
    authData.set(aaguid, 37);
    new DataView(authData.buffer).setUint16(53, credentialIdBytes.byteLength, false);
    authData.set(credentialIdBytes, 55);
    authData.set(coseBytes, 55 + credentialIdBytes.byteLength);

    const attObj = new Map<string, unknown>([
      ["fmt", "none"],
      ["attStmt", new Map()],
      ["authData", authData],
    ]);
    const attestationObject = bytesToBase64Url(encodeCbor(attObj as Map<never, never>));
    return {
      id: credentialId,
      rawId: credentialId,
      type: "public-key" as const,
      response: {
        clientDataJSON: bytesToBase64Url(clientDataBytes),
        attestationObject,
        transports: ["internal"],
      },
    };
  }

  async function buildAssertionResponse(
    challenge: string,
    signCount: number,
    opts?: { origin?: string; flags?: number; rpHash?: Uint8Array },
  ) {
    const clientDataBytes = textEncoder.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge,
        origin: opts?.origin ?? ORIGIN,
        crossOrigin: false,
      }),
    );
    const authData = new Uint8Array(37);
    authData.set(opts?.rpHash ?? rpIdHash, 0);
    authData[32] = opts?.flags ?? 0x05; // UP + UV
    new DataView(authData.buffer).setUint32(33, signCount, false);
    const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
    const signedData = new Uint8Array(authData.byteLength + clientDataHash.byteLength);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.byteLength);
    const signature = await signFn(signedData);
    return {
      id: credentialId,
      rawId: credentialId,
      type: "public-key" as const,
      response: {
        clientDataJSON: bytesToBase64Url(clientDataBytes),
        authenticatorData: bytesToBase64Url(authData),
        signature: bytesToBase64Url(signature),
      },
    };
  }

  return { credentialId, coseBytes, buildRegistrationResponse, buildAssertionResponse };
}

export function defineWebAuthnSuite(runtimeLabel: string) {
  describe(`WebAuthn L3 COSE suite (${runtimeLabel})`, () => {
    it("advertises ML-DSA -49, -48, -50 ahead of EdDSA (-8) and ES256 (-7)", () => {
      expect(DEFAULT_PUB_KEY_CRED_PARAMS.map((p) => p.alg)).toEqual([
        COSE_ALG_ML_DSA_65,
        COSE_ALG_ML_DSA_44,
        COSE_ALG_ML_DSA_87,
        COSE_ALG_EDDSA,
        COSE_ALG_ES256,
      ]);
      const opts = createRegistrationOptions({
        rpId: RP_ID,
        rpName: "Test RP",
        userId: "usr-1",
        userName: "alice@example.org",
        userDisplayName: "Alice",
      });
      expect(opts.pubKeyCredParams.map((p) => p.alg)).toEqual([-49, -48, -50, -8, -7]);
    });

    for (const [label, alg, isPq] of [
      ["ML-DSA-65 (-49)", COSE_ALG_ML_DSA_65, true],
      ["ML-DSA-44 (-48)", COSE_ALG_ML_DSA_44, true],
      ["ML-DSA-87 (-50)", COSE_ALG_ML_DSA_87, true],
      ["EdDSA (-8)", COSE_ALG_EDDSA, false],
      ["ES256 (-7)", COSE_ALG_ES256, false],
    ] as const) {
      it(`completes registration and authentication round-trip for ${label}`, async () => {
        const auth = await generateFixtureAuthenticator(alg);
        const regOpts = createRegistrationOptions({
          rpId: RP_ID,
          rpName: "Test RP",
          userId: "usr-1",
          userName: "alice@example.org",
          userDisplayName: "Alice",
        });
        const regRes = await auth.buildRegistrationResponse(regOpts.challenge);
        const verifiedReg = await verifyRegistrationResponse({
          response: regRes,
          expectedChallenge: regOpts.challenge,
          expectedOrigin: ORIGIN,
          expectedRpId: RP_ID,
          requireUserVerification: true,
        });
        expect(verifiedReg.ok).toBe(true);
        if (!verifiedReg.ok) return;
        expect(verifiedReg.coseAlg).toBe(alg);
        expect(verifiedReg.isPostQuantum).toBe(isPq);

        const authOpts = createAuthenticationOptions({ rpId: RP_ID });
        const assertion = await auth.buildAssertionResponse(authOpts.challenge, 2);
        const verifiedAuth = await verifyAuthenticationResponse({
          response: assertion,
          expectedChallenge: authOpts.challenge,
          expectedOrigin: ORIGIN,
          expectedRpId: RP_ID,
          storedPublicKeyCose: verifiedReg.publicKeyCose,
          storedSignCount: verifiedReg.signCount,
          requireUserVerification: true,
        });
        expect(verifiedAuth).toMatchObject({ ok: true, credentialId: auth.credentialId, signCount: 2 });

        // Sign-count rollback (clone detection) rejected.
        const rollback = await verifyAuthenticationResponse({
          response: await auth.buildAssertionResponse(authOpts.challenge, 2),
          expectedChallenge: authOpts.challenge,
          expectedOrigin: ORIGIN,
          expectedRpId: RP_ID,
          storedPublicKeyCose: verifiedReg.publicKeyCose,
          storedSignCount: 2,
        });
        expect(rollback).toMatchObject({ ok: false, code: "SIGN_COUNT_REPLAY" });
      });
    }

    it("rejects classical keys when requirePostQuantum is true, plus tampered/cross-origin/malformed inputs", async () => {
      const es256Auth = await generateFixtureAuthenticator(COSE_ALG_ES256);
      const regOpts = createRegistrationOptions({
        rpId: RP_ID,
        rpName: "Test RP",
        userId: "usr-2",
        userName: "bob@example.org",
        userDisplayName: "Bob",
        requirePostQuantum: true,
      });
      expect(regOpts.pubKeyCredParams.map((p) => p.alg)).toEqual([-49, -48, -50]);
      const pqRejected = await verifyRegistrationResponse({
        response: await es256Auth.buildRegistrationResponse(regOpts.challenge),
        expectedChallenge: regOpts.challenge,
        expectedOrigin: ORIGIN,
        expectedRpId: RP_ID,
        requirePostQuantum: true,
      });
      expect(pqRejected).toMatchObject({ ok: false, code: "POST_QUANTUM_REQUIRED" });

      const crossOrigin = await verifyRegistrationResponse({
        response: await es256Auth.buildRegistrationResponse(regOpts.challenge, { crossOrigin: true }),
        expectedChallenge: regOpts.challenge,
        expectedOrigin: ORIGIN,
        expectedRpId: RP_ID,
      });
      expect(crossOrigin).toMatchObject({ ok: false, code: "CROSS_ORIGIN_REJECTED" });

      const badOrigin = await verifyRegistrationResponse({
        response: await es256Auth.buildRegistrationResponse(regOpts.challenge, {
          origin: "https://evil.example",
        }),
        expectedChallenge: regOpts.challenge,
        expectedOrigin: ORIGIN,
        expectedRpId: RP_ID,
      });
      expect(badOrigin).toMatchObject({ ok: false, code: "ORIGIN_MISMATCH" });

      const badRp = await verifyRegistrationResponse({
        response: await es256Auth.buildRegistrationResponse(regOpts.challenge, {
          rpHash: new Uint8Array(32),
        }),
        expectedChallenge: regOpts.challenge,
        expectedOrigin: ORIGIN,
        expectedRpId: RP_ID,
      });
      expect(badRp).toMatchObject({ ok: false, code: "RP_ID_MISMATCH" });

      // Reject AKP COSE key carrying private parameter (-2).
      const poisoned = new Map<number, unknown>([
        [1, COSE_KTY_AKP],
        [3, COSE_ALG_ML_DSA_65],
        [-1, new Uint8Array(1952)],
        [-2, new Uint8Array(32)],
      ]);
      expect(() => parseCosePublicKey(encodeCbor(poisoned as Map<never, never>))).toThrow(/private/i);

      // Reject indefinite-length CBOR and malformed DER ECDSA signatures.
      expect(() => decodeCbor(new Uint8Array([0xbf, 0xff]))).toThrow(/indefinite/i);
      expect(() => derEcdsaSigToP1363(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]))).toThrow();
    });
  });
}

export { generateFixtureAuthenticator };
