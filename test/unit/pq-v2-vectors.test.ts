import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  importKeyringFromJwks,
  verifyFederationIdToken,
  verifyVerifiedMemberAssertion,
} from "../../packages/federation/index.js";
import { verifyPkceS256 } from "../../packages/oauth/crypto.js";

interface PqV2VectorsFixture {
  kid: string;
  now_seconds: number;
  jwks: {
    keys: Array<{
      kty: string;
      alg: string;
      use: string;
      kid: string;
      pub: string;
    }>;
  };
  v2_assertion: {
    token: string;
    expected_iss: string;
    expected_aud: string;
    expected_sub: string;
    expected_email: string;
    expected_display_name: string;
    expected_scopes: string[];
    expected_jti: string;
    expected_iat: number;
    expected_exp: number;
  };
  oidc_id_token: {
    token: string;
    expected_iss: string;
    expected_aud: string;
    expected_sub: string;
    expected_nonce: string;
    expected_email: string;
    expected_name: string;
    expected_auth_time: number;
    expected_iat: number;
    expected_exp: number;
  };
  pkce_s256: Array<{
    name: string;
    code_verifier: string;
    code_challenge: string;
  }>;
}

const fixturePath = path.join(import.meta.dirname, "../shared/pq-v2-vectors.json");
const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8")) as PqV2VectorsFixture;

describe("cross-language PQ v2 test vectors (node)", () => {
  it("contains public-only AKP JWKS without private key fields", () => {
    expect(fixture.jwks.keys).toHaveLength(1);
    const key = fixture.jwks.keys[0]!;
    expect(key.kty).toBe("AKP");
    expect(key.alg).toBe("ML-DSA-65");
    expect(key.use).toBe("sig");
    expect(key.kid).toBe(fixture.kid);
    expect("priv" in key).toBe(false);
    expect("d" in key).toBe(false);
  });

  it("verifies v2 ML-DSA-65 assertion vector from JWKS", async () => {
    const keyring = await importKeyringFromJwks(fixture.jwks);
    const v = fixture.v2_assertion;
    const res = await verifyVerifiedMemberAssertion(
      v.token,
      { mlDsa65Keys: keyring.mlDsa65Keys },
      {
        expectedIss: v.expected_iss,
        expectedAud: v.expected_aud,
        expectedSub: v.expected_sub,
        expectedScopes: v.expected_scopes,
        allowV1: false,
        nowSeconds: fixture.now_seconds + 10,
      },
    );
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.version).toBe("v2");
      expect(res.algorithm).toBe("ML-DSA-65");
      expect(res.kid).toBe(fixture.kid);
      expect(res.claims.sub).toBe(v.expected_sub);
      expect(res.claims.email).toBe(v.expected_email);
      expect(res.claims.displayName).toBe(v.expected_display_name);
      expect(res.claims.jti).toBe(v.expected_jti);
      expect(res.claims.iat).toBe(v.expected_iat);
      expect(res.claims.exp).toBe(v.expected_exp);
    }
  });

  it("verifies ML-DSA-65 OIDC ID token vector from JWKS", async () => {
    const keyring = await importKeyringFromJwks(fixture.jwks);
    const id = fixture.oidc_id_token;
    const res = await verifyFederationIdToken(id.token, keyring, {
      expectedIss: id.expected_iss,
      expectedAud: id.expected_aud,
      expectedNonce: id.expected_nonce,
      allowedAlgs: ["ML-DSA-65"],
      nowSeconds: fixture.now_seconds + 10,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.alg).toBe("ML-DSA-65");
      expect(res.kid).toBe(fixture.kid);
      expect(res.claims.sub).toBe(id.expected_sub);
      expect(res.claims.nonce).toBe(id.expected_nonce);
      expect(res.claims.email).toBe(id.expected_email);
      expect(res.claims.email_verified).toBe(true);
      expect(res.claims.name).toBe(id.expected_name);
      expect(res.claims.auth_time).toBe(id.expected_auth_time);
      expect(res.claims.iat).toBe(id.expected_iat);
      expect(res.claims.exp).toBe(id.expected_exp);
    }
  });

  it("verifies all PKCE S256 vectors", async () => {
    expect(fixture.pkce_s256.length).toBeGreaterThanOrEqual(2);
    for (const vec of fixture.pkce_s256) {
      expect(await verifyPkceS256(vec.code_verifier, vec.code_challenge)).toBe(true);
    }
  });
});
