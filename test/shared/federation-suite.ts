import { describe, expect, it } from "vitest";

import { sha256Hex } from "../../packages/cloudflare-d1/index.js";
import {
  COMPATIBLE_D1_AUTH_TABLES,
  ISOLATED_TENANT_TABLES,
  base64UrlToBytes,
  bytesToBase64Url,
  exportMlDsa65PrivateSeed,
  generateMlDsa65KeyPair,
  signTokenV1Hmac,
  signTokenV2,
} from "../../packages/core/index.js";
import {
  FEDERATION_D1_TABLES,
  MAX_FEDERATION_JWKS_BYTES,
  VERIFIED_SESSION_HEADER,
  attachVerifiedSessionHeader,
  buildFederationJwks,
  buildOpenIdConfiguration,
  createFederationSigningKeyring,
  createMemoryFederationCodeStore,
  createMlDsa65KeyEntryFromSeed,
  createRemoteJwksVerifier,
  exportEs256PublicJwk,
  exportMlDsa65PublicJwk,
  extractVerifiedSessionToken,
  fetchFederationJwks,
  importKeyringFromJwks,
  isValidFederationRedirectUri,
  issueVerifiedMemberAssertionV1Legacy,
  issueVerifiedMemberAssertionV2,
  matchesFederationRedirectUri,
  parseOidcAuthorizeParams,
  requireVerifiedMember,
  signFederationIdToken,
  toDualVerifyKeyring,
  verifyFederationIdToken,
  verifyVerifiedMemberAssertion,
} from "../../packages/federation/index.js";

const ISSUER = "https://auth.example.org";
const AUD_COMPANION = "https://companion.example.org";
const AUD_OTHER = "https://other.example.org";
const NOW = 1_766_700_000;
const HMAC_SECRET = "migration-v1-hmac-secret-at-least-32-bytes";

function flipByteInBase64Url(segment: string, byteIndex = 0): string {
  const bytes = base64UrlToBytes(segment);
  if (!bytes || bytes.byteLength <= byteIndex) {
    throw new Error("Expected valid non-empty base64url segment");
  }
  bytes[byteIndex] = bytes[byteIndex]! ^ 0xff;
  return bytesToBase64Url(bytes);
}

async function generateEs256KeyPair(extractable = true): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    extractable,
    ["sign", "verify"],
  )) as CryptoKeyPair;
}

export function defineFederationSuite(runtimeName: string): void {
  describe(`federation (${runtimeName})`, () => {
    it("keeps FEDERATION_D1_TABLES strictly isolated from founders_waitlist", () => {
      expect(FEDERATION_D1_TABLES).toEqual(["federation_auth_codes"]);
      for (const isolated of ISOLATED_TENANT_TABLES) {
        expect(FEDERATION_D1_TABLES).not.toContain(isolated);
        expect(COMPATIBLE_D1_AUTH_TABLES).not.toContain(isolated);
      }
      expect(ISOLATED_TENANT_TABLES).toContain("founders_waitlist");
    });

    it("issues and verifies ML-DSA-65 v2 assertions and X-CS-Verified-Session middleware", async () => {
      const kp = await generateMlDsa65KeyPair(true);
      const seed = await exportMlDsa65PrivateSeed(kp.privateKey);
      const entry = await createMlDsa65KeyEntryFromSeed("fed-k1", seed);
      expect(entry.privateKey.extractable).toBe(false);

      const keyring = createFederationSigningKeyring({ active: entry });
      const dual = toDualVerifyKeyring(keyring);

      const token = await issueVerifiedMemberAssertionV2(
        {
          sub: "member_42",
          iss: ISSUER,
          aud: AUD_COMPANION,
          emailVerified: true,
          email: "member@example.org",
          displayName: "Ada Lovelace",
          scopes: ["openid", "profile", "email"],
        },
        { kid: entry.kid, privateKey: entry.privateKey },
        { nowSeconds: NOW, ttlSeconds: 300 },
      );

      const verified = await verifyVerifiedMemberAssertion(token, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        expectedSub: "member_42",
        expectedScopes: ["openid", "email"],
        nowSeconds: NOW + 10,
      });
      expect(verified.ok).toBe(true);
      if (verified.ok) {
        expect(verified.version).toBe("v2");
        expect(verified.algorithm).toBe("ML-DSA-65");
        expect(verified.kid).toBe("fed-k1");
        expect(verified.migratedFromV1).toBe(false);
        expect(verified.claims.sub).toBe("member_42");
        expect(verified.claims.emailVerified).toBe(true);
        expect(verified.claims.email).toBe("member@example.org");
        expect(verified.claims.displayName).toBe("Ada Lovelace");
        expect(verified.claims.jti).toBeTruthy();
        expect(verified.claims.exp - verified.claims.iat).toBe(300);
      }

      const headers = attachVerifiedSessionHeader(new Headers(), token);
      const req = new Request(`${AUD_COMPANION}/api/me`, { headers });
      expect(extractVerifiedSessionToken(req)).toBe(token);
      const mwOk = await requireVerifiedMember(req, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      expect(mwOk.ok).toBe(true);

      // Missing header -> 401
      const mwMissing = await requireVerifiedMember(new Request(`${AUD_COMPANION}/api/me`), dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      expect(mwMissing.ok).toBe(false);
      if (!mwMissing.ok) {
        expect(mwMissing.code).toBe("MISSING_HEADER");
        expect(mwMissing.response.status).toBe(401);
        expect(mwMissing.response.headers.get("WWW-Authenticate")).toContain("invalid_token");
      }

      // Bearer fallback when explicitly enabled
      const bearerReq = new Request(`${AUD_COMPANION}/api/me`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(extractVerifiedSessionToken(bearerReq)).toBeNull();
      expect(extractVerifiedSessionToken(bearerReq, { acceptAuthorizationBearer: true })).toBe(token);

      // Audience mismatch -> 403
      const mwBadAud = await requireVerifiedMember(req, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_OTHER,
        nowSeconds: NOW + 15,
      });
      expect(mwBadAud.ok).toBe(false);
      if (!mwBadAud.ok) {
        expect(mwBadAud.code).toBe("AUDIENCE_MISMATCH");
        expect(mwBadAud.response.status).toBe(403);
        const bodyText = await mwBadAud.response.text();
        expect(bodyText).not.toContain(token);
      }

      // Forged signature rejected
      const parts = token.split(".");
      const forged = `${parts[0]}.${parts[1]}.${parts[2]}.${flipByteInBase64Url(parts[3]!, 10)}`;
      const forgedRes = await verifyVerifiedMemberAssertion(forged, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 10,
      });
      expect(forgedRes.ok).toBe(false);
      if (!forgedRes.ok) expect(forgedRes.code).toBe("INVALID_SIGNATURE");

      // Header constant
      expect(VERIFIED_SESSION_HEADER).toBe("X-CS-Verified-Session");
    });

    it("supports v1 HMAC-SHA256 -> v2 ML-DSA-65 dual-verify transition and rejects downgrades", async () => {
      const kp = await generateMlDsa65KeyPair(true);
      const entry = { kid: "v2-k1", privateKey: kp.privateKey, publicKey: kp.publicKey };
      const keyring = createFederationSigningKeyring({
        active: entry,
        hmacV1Keys: [{ kid: "hmac-k1", secret: HMAC_SECRET }],
      });
      const dual = toDualVerifyKeyring(keyring);

      const v1Token = await issueVerifiedMemberAssertionV1Legacy(
        { sub: "member_v1", iss: ISSUER, aud: AUD_COMPANION, emailVerified: true },
        { kid: "hmac-k1", secret: HMAC_SECRET },
        { nowSeconds: NOW, ttlSeconds: 300 },
      );

      // Accepted during migration
      const okV1 = await verifyVerifiedMemberAssertion(v1Token, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        allowV1: true,
        nowSeconds: NOW + 5,
      });
      expect(okV1.ok).toBe(true);
      if (okV1.ok) {
        expect(okV1.version).toBe("v1");
        expect(okV1.algorithm).toBe("HMAC-SHA256");
        expect(okV1.migratedFromV1).toBe(true);
      }

      // Disabled after migration cutoff
      const disabledV1 = await verifyVerifiedMemberAssertion(v1Token, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        allowV1: false,
        nowSeconds: NOW + 5,
      });
      expect(disabledV1.ok).toBe(false);
      if (!disabledV1.ok) expect(disabledV1.code).toBe("V1_DISABLED");

      // Legacy v1 snake_case email_verified compatibility
      const snakeV1 = await signTokenV1Hmac(
        { sub: "member_snake", iss: ISSUER, aud: AUD_COMPANION, email_verified: true },
        { kid: "hmac-k1", secret: HMAC_SECRET },
        { nowSeconds: NOW, ttlSeconds: 300 },
      );
      const snakeOk = await verifyVerifiedMemberAssertion(snakeV1, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 5,
      });
      expect(snakeOk.ok).toBe(true);
      if (snakeOk.ok) expect(snakeOk.claims.emailVerified).toBe(true);

      // Conflicting emailVerified and email_verified rejected
      const conflictV1 = await signTokenV1Hmac(
        {
          sub: "member_conflict",
          iss: ISSUER,
          aud: AUD_COMPANION,
          emailVerified: true,
          email_verified: false,
        },
        { kid: "hmac-k1", secret: HMAC_SECRET },
        { nowSeconds: NOW, ttlSeconds: 300 },
      );
      const conflictRes = await verifyVerifiedMemberAssertion(conflictV1, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 5,
      });
      expect(conflictRes.ok).toBe(false);
      if (!conflictRes.ok) expect(conflictRes.code).toBe("INVALID_CLAIMS");

      // Cross-version downgrade (v2 payload signed with HMAC key ID) rejected
      const v1Parts = v1Token.split(".");
      const spoofedV2 = `v2.${v1Parts[1]}.${v1Parts[2]}.${v1Parts[3]}`;
      const spoofRes = await verifyVerifiedMemberAssertion(spoofedV2, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 5,
      });
      expect(spoofRes.ok).toBe(false);
      if (!spoofRes.ok) expect(spoofRes.code).toBe("UNKNOWN_KID");
    });

    it("enforces aud, iss, exp, iat, lifetime, sub, emailVerified, and scope claims strictly", async () => {
      const kp = await generateMlDsa65KeyPair(true);
      const dual = { mlDsa65Keys: [{ kid: "k1", publicKey: kp.publicKey }] };
      const signingKey = { kid: "k1", privateKey: kp.privateKey };

      // Empty expectedAud / expectedIss fail closed
      const valid = await issueVerifiedMemberAssertionV2(
        { sub: "m1", iss: ISSUER, aud: [AUD_COMPANION, AUD_OTHER], emailVerified: true, scopes: ["openid"] },
        signingKey,
        { nowSeconds: NOW, ttlSeconds: 300 },
      );
      expect(
        (await verifyVerifiedMemberAssertion(valid, dual, { expectedIss: "", expectedAud: AUD_COMPANION, nowSeconds: NOW })).ok,
      ).toBe(false);
      expect(
        (await verifyVerifiedMemberAssertion(valid, dual, { expectedIss: ISSUER, expectedAud: [], nowSeconds: NOW })).ok,
      ).toBe(false);

      // Issuer mismatch
      const badIss = await verifyVerifiedMemberAssertion(valid, dual, {
        expectedIss: "https://evil.example.org",
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW,
      });
      expect(badIss.ok).toBe(false);
      if (!badIss.ok) expect(badIss.code).toBe("ISSUER_MISMATCH");

      // Expired
      const expired = await verifyVerifiedMemberAssertion(valid, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 331,
      });
      expect(expired.ok).toBe(false);
      if (!expired.ok) expect(expired.code).toBe("TOKEN_EXPIRED");

      // Future iat
      const future = await verifyVerifiedMemberAssertion(valid, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW - 60,
      });
      expect(future.ok).toBe(false);
      if (!future.ok) expect(future.code).toBe("TOKEN_FROM_FUTURE");

      // Subject mismatch
      const badSub = await verifyVerifiedMemberAssertion(valid, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        expectedSub: "m2",
        nowSeconds: NOW,
      });
      expect(badSub.ok).toBe(false);
      if (!badSub.ok) expect(badSub.code).toBe("SUBJECT_MISMATCH");

      // Scope mismatch
      const badScope = await verifyVerifiedMemberAssertion(valid, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        expectedScopes: ["openid", "admin"],
        nowSeconds: NOW,
      });
      expect(badScope.ok).toBe(false);
      if (!badScope.ok) expect(badScope.code).toBe("INSUFFICIENT_SCOPE");

      // Lifetime exceeded
      const overLife = await verifyVerifiedMemberAssertion(valid, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        maxLifetimeSeconds: 120,
        nowSeconds: NOW,
      });
      expect(overLife.ok).toBe(false);
      if (!overLife.ok) expect(overLife.code).toBe("LIFETIME_EXCEEDED");

      // Unverified email rejected by default on issue and verify
      await expect(
        issueVerifiedMemberAssertionV2(
          { sub: "m1", iss: ISSUER, aud: AUD_COMPANION, emailVerified: false },
          signingKey,
          { nowSeconds: NOW },
        ),
      ).rejects.toThrow();
      const unverified = await issueVerifiedMemberAssertionV2(
        { sub: "m1", iss: ISSUER, aud: AUD_COMPANION, emailVerified: false },
        signingKey,
        { nowSeconds: NOW, requireEmailVerified: false },
      );
      const blockedUnv = await verifyVerifiedMemberAssertion(unverified, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW,
      });
      expect(blockedUnv.ok).toBe(false);
      if (!blockedUnv.ok) expect(blockedUnv.code).toBe("EMAIL_NOT_VERIFIED");

      const allowedUnv = await verifyVerifiedMemberAssertion(unverified, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        requireEmailVerified: false,
        nowSeconds: NOW,
      });
      expect(allowedUnv.ok).toBe(true);

      // Non-boolean emailVerified on v2 rejected
      const badBool = await signTokenV2(
        { sub: "m1", iss: ISSUER, aud: AUD_COMPANION, emailVerified: "true" },
        signingKey,
        { nowSeconds: NOW, ttlSeconds: 300 },
      );
      const badBoolRes = await verifyVerifiedMemberAssertion(badBool, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW,
      });
      expect(badBoolRes.ok).toBe(false);
      if (!badBoolRes.ok) expect(badBoolRes.code).toBe("INVALID_CLAIMS");

      // Mixed/malformed aud array rejected
      const badAudArr = await signTokenV2(
        { sub: "m1", iss: ISSUER, aud: [AUD_COMPANION, 123], emailVerified: true },
        signingKey,
        { nowSeconds: NOW, ttlSeconds: 300 },
      );
      const badAudArrRes = await verifyVerifiedMemberAssertion(badAudArr, dual, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW,
      });
      expect(badAudArrRes.ok).toBe(false);
      if (!badAudArrRes.ok) expect(badAudArrRes.code).toBe("INVALID_CLAIMS");
    });

    it("rotates keys via kid and auto-refreshes remote JWKS on UNKNOWN_KID", async () => {
      const kp1 = await generateMlDsa65KeyPair(true);
      const kp2 = await generateMlDsa65KeyPair(true);
      const ec = await generateEs256KeyPair(true);

      // Duplicate kid with different keys must throw
      expect(() =>
        createFederationSigningKeyring({
          active: { kid: "dup", privateKey: kp1.privateKey, publicKey: kp1.publicKey },
          previousKeys: [{ kid: "dup", publicKey: kp2.publicKey }],
        }),
      ).toThrow();

      // Public-only JWK export contains zero private material
      const pqJwk = await exportMlDsa65PublicJwk("k1", kp1.publicKey);
      expect(Object.keys(pqJwk).sort()).toEqual(["alg", "kid", "kty", "pub", "use"]);
      const ecJwk = await exportEs256PublicJwk("ec-1", ec.publicKey);
      expect(Object.keys(ecJwk).sort()).toEqual(["alg", "crv", "kid", "kty", "use", "x", "y"]);

      // Simulate JWKS endpoint rotating from [k1] -> [k2, k1] -> [k2]
      let currentJwks = await buildFederationJwks({
        mlDsa65Keys: [{ kid: "k1", publicKey: kp1.publicKey }],
        es256Keys: [{ kid: "ec-1", publicKey: ec.publicKey }],
      });
      let fetchCount = 0;
      let clockMs = NOW * 1000;

      const remote = createRemoteJwksVerifier({
        jwksUrl: `${ISSUER}/.well-known/jwks.json`,
        cacheTtlMs: 300_000,
        minRefreshIntervalMs: 10_000,
        nowMs: () => clockMs,
        fetchImpl: async () => {
          fetchCount += 1;
          return new Response(JSON.stringify(currentJwks), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      });

      const { privateKey: k1Priv } = kp1;
      const tok1 = await issueVerifiedMemberAssertionV2(
        { sub: "m1", iss: ISSUER, aud: AUD_COMPANION, emailVerified: true },
        { kid: "k1", privateKey: k1Priv },
        { nowSeconds: NOW },
      );
      const r1 = await remote.verifyAssertion(tok1, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW,
      });
      expect(r1.ok).toBe(true);
      expect(fetchCount).toBe(1);

      // Rotate IdP to k2 before cache expires
      currentJwks = await buildFederationJwks({
        mlDsa65Keys: [
          { kid: "k2", publicKey: kp2.publicKey },
          { kid: "k1", publicKey: kp1.publicKey },
        ],
        es256Keys: [{ kid: "ec-1", publicKey: ec.publicKey }],
      });
      const { privateKey: k2Priv } = kp2;
      const tok2 = await issueVerifiedMemberAssertionV2(
        { sub: "m1", iss: ISSUER, aud: AUD_COMPANION, emailVerified: true },
        { kid: "k2", privateKey: k2Priv },
        { nowSeconds: NOW + 15 },
      );

      // Within minRefreshIntervalMs -> throttled
      clockMs = (NOW + 5) * 1000;
      const throttled = await remote.verifyAssertion(tok2, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      expect(throttled.ok).toBe(false);
      expect(fetchCount).toBe(1);

      // Past minRefreshIntervalMs -> auto-refresh succeeds
      clockMs = (NOW + 15) * 1000;
      const r2 = await remote.verifyAssertion(tok2, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      expect(r2.ok).toBe(true);
      if (r2.ok) expect(r2.kid).toBe("k2");
      expect(fetchCount).toBe(2);

      // Old key still verifies during overlap
      const r1Overlap = await remote.verifyAssertion(tok1, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      expect(r1Overlap.ok).toBe(true);

      // Retire k1 completely -> UNKNOWN_KID after refresh
      currentJwks = await buildFederationJwks({
        mlDsa65Keys: [{ kid: "k2", publicKey: kp2.publicKey }],
      });
      clockMs = (NOW + 30) * 1000;
      await remote.getKeyring(true);
      const retired = await remote.verifyAssertion(tok1, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 30,
      });
      expect(retired.ok).toBe(false);
      if (!retired.ok) expect(retired.code).toBe("UNKNOWN_KID");

      // JWKS security checks: HTTPS required, redirect blocked, byte cap enforced, non-sig skipped, duplicate kid rejected
      let seenRedirect: RequestRedirect | undefined;
      await fetchFederationJwks(`${ISSUER}/.well-known/jwks.json`, {
        fetchImpl: async (_url, init) => {
          seenRedirect = init?.redirect;
          return new Response(JSON.stringify(currentJwks), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      });
      expect(seenRedirect).toBe("error");

      // Concurrent refresh coalescing & failure cooldown
      let failCalls = 0;
      let failNowMs = NOW * 1000;
      const flaky = createRemoteJwksVerifier({
        jwksUrl: `${ISSUER}/.well-known/jwks.json`,
        minRefreshIntervalMs: 10_000,
        nowMs: () => failNowMs,
        fetchImpl: async () => {
          failCalls += 1;
          await Promise.resolve();
          return new Response(JSON.stringify(failCalls <= 1 ? { keys: [pqJwk] } : {}), {
            status: failCalls <= 1 ? 200 : 503,
            headers: { "Content-Type": "application/json" },
          });
        },
      });
      await Promise.all([flaky.getKeyring(false), flaky.getKeyring(false)]);
      expect(failCalls).toBe(1);
      failNowMs += 15_000;
      await expect(
        flaky.verifyAssertion(tok2, {
          expectedIss: ISSUER,
          expectedAud: AUD_COMPANION,
          nowSeconds: NOW + 15,
        }),
      ).rejects.toThrow(/503/);
      expect(failCalls).toBe(2);
      // Within cooldown after failed refresh, do not hammer upstream JWKS again
      failNowMs += 2_000;
      const cooled = await flaky.verifyAssertion(tok2, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 17,
      });
      expect(cooled.ok).toBe(false);
      expect(failCalls).toBe(2);

      // Concurrent UNKNOWN_KID during an in-flight refresh MUST join the refresh and both verify
      let rotCalls = 0;
      let rotClockMs = NOW * 1000;
      let releaseRefresh!: () => void;
      const refreshGate = new Promise<void>((resolve) => {
        releaseRefresh = resolve;
      });
      const pqJwk2 = await exportMlDsa65PublicJwk("k2", kp2.publicKey);
      const concurrentVerifier = createRemoteJwksVerifier({
        jwksUrl: `${ISSUER}/.well-known/jwks.json`,
        minRefreshIntervalMs: 10_000,
        nowMs: () => rotClockMs,
        fetchImpl: async () => {
          rotCalls += 1;
          if (rotCalls === 1) {
            return new Response(JSON.stringify({ keys: [pqJwk] }), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          await refreshGate;
          return new Response(JSON.stringify({ keys: [pqJwk2, pqJwk] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      });
      await concurrentVerifier.getKeyring(false);
      rotClockMs += 15_000;
      const pA = concurrentVerifier.verifyAssertion(tok2, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      const pB = concurrentVerifier.verifyAssertion(tok2, {
        expectedIss: ISSUER,
        expectedAud: AUD_COMPANION,
        nowSeconds: NOW + 15,
      });
      await Promise.resolve();
      releaseRefresh();
      const [resA, resB] = await Promise.all([pA, pB]);
      expect(resA.ok).toBe(true);
      expect(resB.ok).toBe(true);
      expect(rotCalls).toBe(2);

      // 17+ entries in caller's expectedAud policy list must succeed
      const manyAuds = Array.from({ length: 18 }, (_, i) => `https://app-${i}.example.org`);
      manyAuds.push(AUD_COMPANION);
      const manyAudOk = await verifyVerifiedMemberAssertion(
        tok1,
        { mlDsa65Keys: [{ kid: "k1", publicKey: kp1.publicKey }] },
        { expectedIss: ISSUER, expectedAud: manyAuds, nowSeconds: NOW },
      );
      expect(manyAudOk.ok).toBe(true);

      await expect(
        fetchFederationJwks("http://evil.example.org/.well-known/jwks.json", {
          fetchImpl: async () => new Response('{"keys":[]}'),
        }),
      ).rejects.toThrow(/HTTPS/);
      await expect(
        fetchFederationJwks(`${ISSUER}/.well-known/jwks.json`, {
          maxBytes: 100,
          fetchImpl: async () => new Response("x".repeat(200)),
        }),
      ).rejects.toThrow(/maximum allowed size/);
      expect(MAX_FEDERATION_JWKS_BYTES).toBe(131_072);

      const encFiltered = await importKeyringFromJwks({
        keys: [
          pqJwk,
          { kty: "EC", crv: "P-256", use: "enc", kid: "enc-1", x: ecJwk.x, y: ecJwk.y },
        ],
      });
      expect(encFiltered.mlDsa65Keys).toHaveLength(1);
      expect(encFiltered.es256Keys).toHaveLength(0);

      await expect(importKeyringFromJwks({ keys: [pqJwk, pqJwk] })).rejects.toThrow(/Duplicate/);
    });

    it("signs and verifies ML-DSA-65 and ES256 OIDC ID tokens with strict alg/nonce/azp checks", async () => {
      const pq = await generateMlDsa65KeyPair(true);
      const ec = await generateEs256KeyPair(true);
      const keyring = {
        mlDsa65Keys: [{ kid: "pq-1", publicKey: pq.publicKey }],
        es256Keys: [{ kid: "ec-1", publicKey: ec.publicKey }],
      };

      const pqIdToken = await signFederationIdToken(
        {
          iss: ISSUER,
          sub: "member_oidc",
          aud: "companion-app",
          nonce: "n-12345",
          email: "oidc@example.org",
          email_verified: true,
        },
        { alg: "ML-DSA-65", kid: "pq-1", privateKey: pq.privateKey },
        { nowSeconds: NOW, ttlSeconds: 300 },
      );

      const okPq = await verifyFederationIdToken(pqIdToken, keyring, {
        expectedIss: ISSUER,
        expectedAud: "companion-app",
        expectedNonce: "n-12345",
        allowedAlgs: ["ML-DSA-65"],
        nowSeconds: NOW + 10,
      });
      expect(okPq.ok).toBe(true);
      if (okPq.ok) expect(okPq.alg).toBe("ML-DSA-65");

      // ES256 accepted when allowed, rejected under ML-DSA-65-only policy
      const ecIdToken = await signFederationIdToken(
        {
          iss: ISSUER,
          sub: "member_oidc",
          aud: ["companion-app", "secondary-app"],
          azp: "companion-app",
          nonce: "n-ec",
          email_verified: true,
        },
        { alg: "ES256", kid: "ec-1", privateKey: ec.privateKey },
        { nowSeconds: NOW, ttlSeconds: 300 },
      );

      const okEc = await verifyFederationIdToken(ecIdToken, keyring, {
        expectedIss: ISSUER,
        expectedAud: "companion-app",
        expectedNonce: "n-ec",
        nowSeconds: NOW + 10,
      });
      expect(okEc.ok).toBe(true);
      if (okEc.ok) expect(okEc.alg).toBe("ES256");

      const blockedEc = await verifyFederationIdToken(ecIdToken, keyring, {
        expectedIss: ISSUER,
        expectedAud: "companion-app",
        allowedAlgs: ["ML-DSA-65"],
        nowSeconds: NOW + 10,
      });
      expect(blockedEc.ok).toBe(false);
      if (!blockedEc.ok) expect(blockedEc.code).toBe("UNSUPPORTED_ALG");

      // Wrong nonce, wrong azp, forged sig, alg:none
      const badNonce = await verifyFederationIdToken(pqIdToken, keyring, {
        expectedIss: ISSUER,
        expectedAud: "companion-app",
        expectedNonce: "wrong-nonce",
        nowSeconds: NOW + 10,
      });
      expect(badNonce.ok).toBe(false);
      if (!badNonce.ok) expect(badNonce.code).toBe("NONCE_MISMATCH");

      const badAzp = await verifyFederationIdToken(ecIdToken, keyring, {
        expectedIss: ISSUER,
        expectedAud: "secondary-app",
        nowSeconds: NOW + 10,
      });
      expect(badAzp.ok).toBe(false);
      if (!badAzp.ok) expect(badAzp.code).toBe("AZP_MISMATCH");

      const parts = pqIdToken.split(".");
      const forged = `${parts[0]}.${parts[1]}.${flipByteInBase64Url(parts[2]!, 5)}`;
      const badSig = await verifyFederationIdToken(forged, keyring, {
        expectedIss: ISSUER,
        expectedAud: "companion-app",
        nowSeconds: NOW + 10,
      });
      expect(badSig.ok).toBe(false);
      if (!badSig.ok) expect(badSig.code).toBe("INVALID_SIGNATURE");

      const algNone = `${bytesToBase64Url(new TextEncoder().encode('{"alg":"none","typ":"JWT","kid":"pq-1"}'))}.${parts[1]}.${parts[2]}`;
      const noneRes = await verifyFederationIdToken(algNone, keyring, {
        expectedIss: ISSUER,
        expectedAud: "companion-app",
        nowSeconds: NOW + 10,
      });
      expect(noneRes.ok).toBe(false);
      if (!noneRes.ok) expect(noneRes.code).toBe("UNSUPPORTED_ALG");
    });

    it("builds OIDC discovery, validates redirect URIs, parses params, and enforces single-use codes", async () => {
      const discovery = buildOpenIdConfiguration({
        issuer: ISSUER,
        authorizationEndpoint: `${ISSUER}/api/federation/authorize`,
        tokenEndpoint: `${ISSUER}/api/federation/token`,
        jwksUri: `${ISSUER}/.well-known/jwks.json`,
        userinfoEndpoint: `${ISSUER}/api/federation/userinfo`,
        signingAlgs: ["ML-DSA-65", "ES256"],
      });
      expect(discovery.code_challenge_methods_supported).toEqual(["S256"]);
      expect(discovery.id_token_signing_alg_values_supported).toEqual(["ML-DSA-65", "ES256"]);

      expect(isValidFederationRedirectUri("https://companion.example.org/cb")).toBe(true);
      expect(isValidFederationRedirectUri("http://127.0.0.1:49210/cb")).toBe(true);
      expect(isValidFederationRedirectUri("http://[::1]:49210/cb")).toBe(true);
      expect(isValidFederationRedirectUri("http://evil.example.org/cb")).toBe(false);
      expect(isValidFederationRedirectUri("javascript:alert(1)")).toBe(false);
      expect(isValidFederationRedirectUri("https://companion.example.org/cb#frag")).toBe(false);
      expect(isValidFederationRedirectUri("https://companion.example.org/*")).toBe(false);
      expect(isValidFederationRedirectUri("https://user:pass@companion.example.org/cb")).toBe(false);

      expect(
        matchesFederationRedirectUri("http://127.0.0.1:51234/cb", ["http://127.0.0.1/cb"]),
      ).toBe(true);
      expect(
        matchesFederationRedirectUri("http://127.0.0.1:51234/other", ["http://127.0.0.1/cb"]),
      ).toBe(false);

      const parsed = parseOidcAuthorizeParams(
        new Request(
          `${ISSUER}/authorize?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fcompanion.example.org%2Fcb&scope=openid+email&state=st1&nonce=n1&code_challenge=ch1&code_challenge_method=S256`,
        ),
      );
      expect(parsed.clientId).toBe("app");
      expect(parsed.codeChallengeMethod).toBe("S256");
      expect(parsed.nonce).toBe("n1");

      const store = createMemoryFederationCodeStore();
      const rawCode = "single-use-test-code-12345";
      const now = new Date(NOW * 1000);
      await store.saveCode({
        codeHash: await sha256Hex(rawCode),
        memberId: "m1",
        clientId: "app",
        redirectUri: "https://companion.example.org/cb",
        codeChallenge: "x".repeat(43),
        scopes: ["openid", "email"],
        nonce: "n1",
        authTime: NOW,
        expiresAt: new Date((NOW + 300) * 1000).toISOString(),
        createdAt: now.toISOString(),
      });

      const first = await store.consumeCode(rawCode, "app", now);
      expect(first?.memberId).toBe("m1");
      const replay = await store.consumeCode(rawCode, "app", now);
      expect(replay).toBeNull();
    });
  });
}
