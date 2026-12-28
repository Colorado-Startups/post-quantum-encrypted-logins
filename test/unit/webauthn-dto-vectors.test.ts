import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  COSE_ALG_ES256,
  COSE_ALG_ML_DSA_65,
  createAuthenticationOptions,
  createRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJson,
  type PublicKeyCredentialCreationOptionsJson,
  type PublicKeyCredentialRequestOptionsJson,
  type RegistrationResponseJson,
} from "../../packages/webauthn/index.js";

interface WebAuthnCaseFixture {
  registration_response: RegistrationResponseJson;
  authentication_response: AuthenticationResponseJson;
  expected_cose_alg: number;
  expected_sign_count_after_auth: number;
}

interface WebAuthnDtoVectorsFixture {
  rp_id: string;
  origin: string;
  creation_options: PublicKeyCredentialCreationOptionsJson;
  creation_options_pq_only: PublicKeyCredentialCreationOptionsJson;
  request_options: PublicKeyCredentialRequestOptionsJson;
  ml_dsa_65: WebAuthnCaseFixture;
  es256: WebAuthnCaseFixture;
}

const fixturePath = path.join(import.meta.dirname, "../shared/webauthn-dto-vectors.json");
const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8")) as WebAuthnDtoVectorsFixture;

describe("cross-language WebAuthn DTO contract vectors (node)", () => {
  it("matches createRegistrationOptions and createAuthenticationOptions schemas with PQ-first ordering", () => {
    expect(fixture.creation_options.pubKeyCredParams.map((p) => p.alg)).toEqual([
      -49, -48, -50, -8, -7,
    ]);
    expect(fixture.creation_options_pq_only.pubKeyCredParams.map((p) => p.alg)).toEqual([
      -49, -48, -50,
    ]);

    const recreated = createRegistrationOptions({
      rpId: fixture.rp_id,
      rpName: fixture.creation_options.rp.name,
      userId: "usr-pq10-fixture",
      userName: fixture.creation_options.user.name,
      userDisplayName: fixture.creation_options.user.displayName,
      challenge: fixture.creation_options.challenge,
      timeoutMs: fixture.creation_options.timeout,
      residentKey: fixture.creation_options.authenticatorSelection.residentKey,
      userVerification: fixture.creation_options.authenticatorSelection.userVerification,
      excludeCredentialIds: fixture.creation_options.excludeCredentials?.map((c) => c.id),
    });
    expect(fixture.creation_options).toEqual(recreated);

    const recreatedReq = createAuthenticationOptions({
      rpId: fixture.rp_id,
      challenge: fixture.request_options.challenge,
      timeoutMs: fixture.request_options.timeout,
      userVerification: fixture.request_options.userVerification,
      allowCredentialIds: fixture.request_options.allowCredentials?.map((c) => c.id),
    });
    expect(fixture.request_options).toEqual(recreatedReq);
  });

  for (const [label, key, expectedAlg, expectedPq] of [
    ["ML-DSA-65 (-49)", "ml_dsa_65", COSE_ALG_ML_DSA_65, true],
    ["ES256 (-7)", "es256", COSE_ALG_ES256, false],
  ] as const) {
    it(`verifies ${label} registration, assertion, and sign-count rollback rejection`, async () => {
      const sample = fixture[key];
      const verifiedReg = await verifyRegistrationResponse({
        response: sample.registration_response,
        expectedChallenge: fixture.creation_options.challenge,
        expectedOrigin: fixture.origin,
        expectedRpId: fixture.rp_id,
        requireUserVerification: true,
        requirePostQuantum: expectedPq,
      });
      expect(verifiedReg.ok).toBe(true);
      if (!verifiedReg.ok) return;
      expect(verifiedReg.coseAlg).toBe(expectedAlg);
      expect(verifiedReg.isPostQuantum).toBe(expectedPq);

      const verifiedAuth = await verifyAuthenticationResponse({
        response: sample.authentication_response,
        expectedChallenge: fixture.request_options.challenge,
        expectedOrigin: fixture.origin,
        expectedRpId: fixture.rp_id,
        storedPublicKeyCose: verifiedReg.publicKeyCose,
        storedSignCount: verifiedReg.signCount,
        requireUserVerification: true,
      });
      expect(verifiedAuth).toMatchObject({
        ok: true,
        credentialId: sample.authentication_response.id,
        signCount: sample.expected_sign_count_after_auth,
      });

      const replay = await verifyAuthenticationResponse({
        response: sample.authentication_response,
        expectedChallenge: fixture.request_options.challenge,
        expectedOrigin: fixture.origin,
        expectedRpId: fixture.rp_id,
        storedPublicKeyCose: verifiedReg.publicKeyCose,
        storedSignCount: sample.expected_sign_count_after_auth,
        requireUserVerification: true,
      });
      expect(replay).toMatchObject({ ok: false, code: "SIGN_COUNT_REPLAY" });
    });
  }
});
