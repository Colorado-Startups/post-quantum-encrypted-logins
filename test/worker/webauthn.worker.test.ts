import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  createD1AuthHandlers,
  STEP_UP_HEADER,
  type AuthEmailDispatch,
  type D1AuthEnv,
} from "../../packages/cloudflare-d1/index.js";
import { generateMlDsa65KeyPair } from "../../packages/core/pq-crypto.js";
import { COSE_ALG_ES256, COSE_ALG_ML_DSA_65, createWebAuthnHandlers } from "../../packages/webauthn/index.js";
import { defineWebAuthnSuite, generateFixtureAuthenticator } from "../shared/webauthn-suite.js";

defineWebAuthnSuite("workerd");

const ORIGIN = "https://auth.example.org";
const RP_ID = "auth.example.org";
const TEST_PEPPER = "worker-passkey-test-pepper";

function post(path: string, body: unknown, cookie?: string): Request {
  return new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: JSON.stringify(body),
  });
}

function getCookie(res: Response, name: string): string {
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0] ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  throw new Error(`Missing cookie ${name}`);
}

describe("WebAuthn L3 D1 handlers (workerd)", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM member_recovery_codes"),
      env.DB.prepare("DELETE FROM member_totp_factors"),
      env.DB.prepare("DELETE FROM member_oauth_identities"),
      env.DB.prepare("DELETE FROM member_passkeys"),
      env.DB.prepare("DELETE FROM member_webauthn_challenges"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM community_members"),
    ]);
  });

  it("registers and authenticates an ML-DSA-65 passkey with atomic challenge consumption", async () => {
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({ onSendAuthEmail: (d) => { sent.push(d); } });
    const passkeyHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    await authHandlers.handleJoin(post("/api/auth/join", { email: "pq@example.org" }), authEnv);
    const verifyRes = await authHandlers.handleVerify(
      post("/api/auth/verify", { token: sent[0]!.token }),
      authEnv,
    );
    const sessionCookie = getCookie(verifyRes, "cs_session");

    const regOptsRes = await passkeyHandlers.handleRegisterOptions(
      post("/api/auth/passkey/register/options", {}, sessionCookie),
      authEnv,
    );
    expect(regOptsRes.status).toBe(200);
    const { options: regOpts } = (await regOptsRes.json()) as {
      options: {
        challenge: string;
        pubKeyCredParams: Array<{ alg: number }>;
        authenticatorSelection: {
          residentKey: string;
          requireResidentKey: boolean;
          userVerification: string;
        };
      };
    };
    expect(regOpts.pubKeyCredParams.map((p) => p.alg)).toEqual([-49, -48, -50, -8, -7]);
    expect(regOpts.authenticatorSelection.residentKey).toBe("required");
    expect(regOpts.authenticatorSelection.requireResidentKey).toBe(true);

    const authenticator = await generateFixtureAuthenticator(COSE_ALG_ML_DSA_65);
    const regPayload = await authenticator.buildRegistrationResponse(regOpts.challenge);
    const regVerifyRes = await passkeyHandlers.handleRegisterVerify(
      post(
        "/api/auth/passkey/register/verify",
        { challenge: regOpts.challenge, response: regPayload, nickname: "Laptop PQ" },
        sessionCookie,
      ),
      authEnv,
    );
    expect(regVerifyRes.status).toBe(201);
    expect(await regVerifyRes.json()).toMatchObject({
      ok: true,
      cose_alg: COSE_ALG_ML_DSA_65,
      post_quantum: true,
    });

    // Replaying the same registration challenge must fail.
    const replayReg = await passkeyHandlers.handleRegisterVerify(
      post(
        "/api/auth/passkey/register/verify",
        { challenge: regOpts.challenge, response: regPayload },
        sessionCookie,
      ),
      authEnv,
    );
    expect(replayReg.status).toBe(400);

    // Authenticate with passkey (no existing session cookie).
    const authOptsRes = await passkeyHandlers.handleAuthenticateOptions(
      post("/api/auth/passkey/authenticate/options", {}),
      authEnv,
    );
    expect(authOptsRes.status).toBe(200);
    const { options: authOpts } = (await authOptsRes.json()) as {
      options: { challenge: string; allowCredentials?: unknown };
    };
    expect(authOpts.allowCredentials).toBeUndefined();
    const assertion = await authenticator.buildAssertionResponse(authOpts.challenge, 2);
    const authVerifyRes = await passkeyHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", {
        challenge: authOpts.challenge,
        response: assertion,
      }),
      authEnv,
    );
    expect(authVerifyRes.status).toBe(200);
    expect(await authVerifyRes.json()).toMatchObject({ ok: true, cose_alg: COSE_ALG_ML_DSA_65 });
    for (const cookie of authVerifyRes.headers.getSetCookie()) {
      expect(cookie).not.toMatch(/\bDomain=/i);
    }
  });

  it("prevents cross-member registration challenge burn and enforces requirePostQuantum on authentication", async () => {
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({ onSendAuthEmail: (d) => { sent.push(d); } });
    const hybridHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      requirePostQuantum: false,
    });
    const pqOnlyHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      requirePostQuantum: true,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Create two members
    await authHandlers.handleJoin(post("/api/auth/join", { email: "owner@example.org" }), authEnv);
    const ownerCookie = getCookie(
      await authHandlers.handleVerify(post("/api/auth/verify", { token: sent[0]!.token }), authEnv),
      "cs_session",
    );
    await authHandlers.handleJoin(post("/api/auth/join", { email: "other@example.org" }), authEnv);
    const otherCookie = getCookie(
      await authHandlers.handleVerify(post("/api/auth/verify", { token: sent[1]!.token }), authEnv),
      "cs_session",
    );

    // Owner requests registration challenge; other member attempts to burn it.
    const ownerRegOptsRes = await hybridHandlers.handleRegisterOptions(
      post("/api/auth/passkey/register/options", {}, ownerCookie),
      authEnv,
    );
    const { options: ownerRegOpts } = (await ownerRegOptsRes.json()) as { options: { challenge: string } };
    const es256Auth = await generateFixtureAuthenticator(COSE_ALG_ES256);
    const es256Reg = await es256Auth.buildRegistrationResponse(ownerRegOpts.challenge);

    const otherBurn = await hybridHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", { challenge: ownerRegOpts.challenge, response: es256Reg }, otherCookie),
      authEnv,
    );
    expect(otherBurn.status).toBe(400);

    // Owner's challenge MUST remain unconsumed and succeed.
    const ownerOk = await hybridHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", { challenge: ownerRegOpts.challenge, response: es256Reg }, ownerCookie),
      authEnv,
    );
    expect(ownerOk.status).toBe(201);

    // PQ-only authentication challenge rejects classical ES256 passkey with 401 POST_QUANTUM_REQUIRED.
    const pqAuthOptsRes = await pqOnlyHandlers.handleAuthenticateOptions(
      post("/api/auth/passkey/authenticate/options", {}),
      authEnv,
    );
    const { options: pqAuthOpts } = (await pqAuthOptsRes.json()) as { options: { challenge: string } };
    const es256Assertion = await es256Auth.buildAssertionResponse(pqAuthOpts.challenge, 2);
    const rejected = await pqOnlyHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", { challenge: pqAuthOpts.challenge, response: es256Assertion }),
      authEnv,
    );
    expect(rejected.status).toBe(401);
    expect(await rejected.json()).toEqual({ error: "POST_QUANTUM_REQUIRED" });
  });

  it("enforces handler requirePostQuantum on challenges minted by a hybrid handler and cross-checks rpId/origin without burning", async () => {
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({ onSendAuthEmail: (d) => { sent.push(d); } });
    const hybridHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      requirePostQuantum: false,
    });
    const pqOnlyHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      requirePostQuantum: true,
    });
    const otherRpHandlers = createWebAuthnHandlers({
      rpId: "other.example.org",
      rpName: "Other RP",
      expectedOrigin: ORIGIN,
      requirePostQuantum: false,
    });
    const otherOriginHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: "https://other.example.org",
      requirePostQuantum: false,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    await authHandlers.handleJoin(post("/api/auth/join", { email: "hybrid@example.org" }), authEnv);
    const sessionCookie = getCookie(
      await authHandlers.handleVerify(post("/api/auth/verify", { token: sent[0]!.token }), authEnv),
      "cs_session",
    );

    // Hybrid handler mints registration challenge; PQ-only handler rejects classical ES256 registration.
    const hybridRegOpts1 = (
      (await (
        await hybridHandlers.handleRegisterOptions(
          post("/api/auth/passkey/register/options", {}, sessionCookie),
          authEnv,
        )
      ).json()) as { options: { challenge: string } }
    ).options;
    const es256Auth = await generateFixtureAuthenticator(COSE_ALG_ES256);
    const es256Reg1 = await es256Auth.buildRegistrationResponse(hybridRegOpts1.challenge);
    const pqRegRejected = await pqOnlyHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", { challenge: hybridRegOpts1.challenge, response: es256Reg1 }, sessionCookie),
      authEnv,
    );
    expect(pqRegRejected.status).toBe(400);
    expect(await pqRegRejected.json()).toEqual({ error: "POST_QUANTUM_REQUIRED" });

    // Mismatched rpId and expectedOrigin reject registration challenge WITHOUT burning it.
    const hybridRegOpts2 = (
      (await (
        await hybridHandlers.handleRegisterOptions(
          post("/api/auth/passkey/register/options", {}, sessionCookie),
          authEnv,
        )
      ).json()) as { options: { challenge: string } }
    ).options;
    const es256Reg2 = await es256Auth.buildRegistrationResponse(hybridRegOpts2.challenge);

    const wrongRpReg = await otherRpHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", { challenge: hybridRegOpts2.challenge, response: es256Reg2 }, sessionCookie),
      authEnv,
    );
    expect(wrongRpReg.status).toBe(400);
    expect(await wrongRpReg.json()).toEqual({ error: "invalid_challenge" });

    const wrongOriginReg = await otherOriginHandlers.handleRegisterVerify(
      new Request("https://other.example.org/api/auth/passkey/register/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://other.example.org",
          "Sec-Fetch-Site": "same-origin",
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ challenge: hybridRegOpts2.challenge, response: es256Reg2 }),
      }),
      authEnv,
    );
    expect(wrongOriginReg.status).toBe(400);
    expect(await wrongOriginReg.json()).toEqual({ error: "invalid_challenge" });

    // Intended hybrid handler still succeeds with the unburned challenge.
    const okReg = await hybridHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", { challenge: hybridRegOpts2.challenge, response: es256Reg2 }, sessionCookie),
      authEnv,
    );
    expect(okReg.status).toBe(201);

    // Hybrid handler mints authentication challenge; PQ-only handler rejects classical ES256 assertion.
    const hybridAuthOpts1 = (
      (await (
        await hybridHandlers.handleAuthenticateOptions(
          post("/api/auth/passkey/authenticate/options", {}),
          authEnv,
        )
      ).json()) as { options: { challenge: string } }
    ).options;
    const es256Assertion1 = await es256Auth.buildAssertionResponse(hybridAuthOpts1.challenge, 2);
    const pqAuthRejected = await pqOnlyHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", { challenge: hybridAuthOpts1.challenge, response: es256Assertion1 }),
      authEnv,
    );
    expect(pqAuthRejected.status).toBe(401);
    expect(await pqAuthRejected.json()).toEqual({ error: "POST_QUANTUM_REQUIRED" });

    // Mismatched rpId and expectedOrigin reject authentication challenge WITHOUT burning it.
    const hybridAuthOpts2 = (
      (await (
        await hybridHandlers.handleAuthenticateOptions(
          post("/api/auth/passkey/authenticate/options", {}),
          authEnv,
        )
      ).json()) as { options: { challenge: string } }
    ).options;
    const es256Assertion2 = await es256Auth.buildAssertionResponse(hybridAuthOpts2.challenge, 2);

    const wrongRpAuth = await otherRpHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", { challenge: hybridAuthOpts2.challenge, response: es256Assertion2 }),
      authEnv,
    );
    expect(wrongRpAuth.status).toBe(400);
    expect(await wrongRpAuth.json()).toEqual({ error: "invalid_challenge" });

    const wrongOriginAuth = await otherOriginHandlers.handleAuthenticateVerify(
      new Request("https://other.example.org/api/auth/passkey/authenticate/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://other.example.org",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ challenge: hybridAuthOpts2.challenge, response: es256Assertion2 }),
      }),
      authEnv,
    );
    expect(wrongOriginAuth.status).toBe(400);
    expect(await wrongOriginAuth.json()).toEqual({ error: "invalid_challenge" });

    // Intended hybrid handler still succeeds with the unburned challenge.
    const okAuth = await hybridHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", { challenge: hybridAuthOpts2.challenge, response: es256Assertion2 }),
      authEnv,
    );
    expect(okAuth.status).toBe(200);
  });

  it("lists safe passkey metadata without COSE keys and enforces step-up and atomic last-factor lockout on DELETE", async () => {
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
    const baseOpts = {
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      stepUpSigningKey: { kid: "su-v2", privateKey: dsa.privateKey },
      stepUpVerifyKeyring: { mlDsa65Keys: [{ kid: "su-v2", publicKey: dsa.publicKey }] },
      now,
    };
    const strictHandlers = createWebAuthnHandlers({
      ...baseOpts,
      allowEmailMagicLinkFallback: false,
      allowOAuthAsFallback: false,
      allowTotpAsFallback: false,
    });
    const defaultHandlers = createWebAuthnHandlers(baseOpts);
    const oauthAllowedHandlers = createWebAuthnHandlers({
      ...baseOpts,
      allowEmailMagicLinkFallback: false,
      allowOAuthAsFallback: true,
      allowTotpAsFallback: false,
    });
    const totpAllowedHandlers = createWebAuthnHandlers({
      ...baseOpts,
      allowEmailMagicLinkFallback: false,
      allowOAuthAsFallback: false,
      allowTotpAsFallback: true,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Create owner + other member
    await authHandlers.handleJoin(post("/api/auth/join", { email: "list@example.org" }), authEnv);
    const ownerVerify = await authHandlers.handleVerify(
      post("/api/auth/verify", { token: sent[0]!.token }),
      authEnv,
    );
    const ownerCookie = getCookie(ownerVerify, "cs_session");
    const ownerId = ((await ownerVerify.json()) as { member: { id: string } }).member.id;

    await authHandlers.handleJoin(post("/api/auth/join", { email: "stranger@example.org" }), authEnv);
    const strangerCookie = getCookie(
      await authHandlers.handleVerify(post("/api/auth/verify", { token: sent[1]!.token }), authEnv),
      "cs_session",
    );

    // Helper to register a passkey
    async function registerKey(cookie: string, nickname: string) {
      const regOpts = (
        (await (
          await strictHandlers.handleRegisterOptions(
            post("/api/auth/passkey/register/options", {}, cookie),
            authEnv,
          )
        ).json()) as { options: { challenge: string } }
      ).options;
      const auth = await generateFixtureAuthenticator(COSE_ALG_ML_DSA_65);
      const regPayload = await auth.buildRegistrationResponse(regOpts.challenge);
      const res = await strictHandlers.handleRegisterVerify(
        post("/api/auth/passkey/register/verify", { challenge: regOpts.challenge, response: regPayload, nickname }, cookie),
        authEnv,
      );
      expect(res.status).toBe(201);
      const body = (await res.json()) as { credential_id: string };
      return { auth, credentialId: body.credential_id };
    }

    const key1 = await registerKey(ownerCookie, "Key One");
    const key2 = await registerKey(ownerCookie, "Key Two");

    // GET /list: 401 unauth, 200 safe metadata without public_key_cose
    expect(
      (await strictHandlers.handleListPasskeys(new Request(`${ORIGIN}/api/auth/passkey/list`), authEnv))
        .status,
    ).toBe(401);
    const listRes = await strictHandlers.handleListPasskeys(
      new Request(`${ORIGIN}/api/auth/passkey/list`, { headers: { Cookie: ownerCookie } }),
      authEnv,
    );
    expect(listRes.status).toBe(200);
    const rawList = await listRes.text();
    expect(rawList).not.toContain("public_key_cose");
    const listBody = JSON.parse(rawList) as { passkeys: Array<{ credential_id: string; post_quantum: boolean }> };
    expect(listBody.passkeys).toHaveLength(2);
    expect(listBody.passkeys.every((k) => k.post_quantum)).toBe(true);

    // Authenticate with key1 to obtain passkey-based step_up_token
    const authOpts = (
      (await (
        await strictHandlers.handleAuthenticateOptions(post("/api/auth/passkey/authenticate/options", {}), authEnv)
      ).json()) as { options: { challenge: string } }
    ).options;
    const assertion = await key1.auth.buildAssertionResponse(authOpts.challenge, 2);
    const authRes = await strictHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", { challenge: authOpts.challenge, response: assertion }),
      authEnv,
    );
    expect(authRes.status).toBe(200);
    const passkeySession = getCookie(authRes, "cs_session");
    const stepUpToken = ((await authRes.json()) as { step_up_token: string }).step_up_token;
    expect(stepUpToken.startsWith("v2.su-v2.")).toBe(true);

    const delReq = (credId: string, cookie?: string, token?: string, crossSite = false) =>
      new Request(`${ORIGIN}/api/auth/passkey/${encodeURIComponent(credId)}`, {
        method: "DELETE",
        headers: {
          Origin: crossSite ? "https://evil.example.org" : ORIGIN,
          "Sec-Fetch-Site": crossSite ? "cross-site" : "same-origin",
          ...(cookie ? { Cookie: cookie } : {}),
          ...(token ? { [STEP_UP_HEADER]: token } : {}),
        },
      });

    // CSRF 403, unauth 401, missing step-up 403, cross-member 404
    expect((await strictHandlers.handleDeletePasskey(delReq(key1.credentialId, passkeySession, stepUpToken, true), authEnv)).status).toBe(403);
    expect((await strictHandlers.handleDeletePasskey(delReq(key1.credentialId), authEnv)).status).toBe(401);
    expect((await strictHandlers.handleDeletePasskey(delReq(key1.credentialId, passkeySession), authEnv)).status).toBe(403);
    expect((await strictHandlers.handleDeletePasskey(delReq("nonexistent", passkeySession, stepUpToken), authEnv)).status).toBe(404);
    expect((await strictHandlers.handleDeletePasskey(delReq(key1.credentialId, strangerCookie, stepUpToken), authEnv)).status).toBe(403);

    // Concurrent deletes of two remaining passkeys: exactly one 200 and one 409
    const [r1, r2] = await Promise.all([
      strictHandlers.handleDeletePasskey(delReq(key1.credentialId, passkeySession, stepUpToken), authEnv),
      strictHandlers.handleDeletePasskey(delReq(key2.credentialId, passkeySession, stepUpToken), authEnv),
    ]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);

    const afterRace = (
      (await (
        await strictHandlers.handleListPasskeys(
          new Request(`${ORIGIN}/api/auth/passkey/list`, { headers: { Cookie: passkeySession } }),
          authEnv,
        )
      ).json()) as { passkeys: Array<{ credential_id: string }> }
    ).passkeys;
    expect(afterRace).toHaveLength(1);
    const survivorId = afterRace[0]!.credential_id;

    // Last passkey with allowEmailMagicLinkFallback: false -> 409
    expect(
      (await strictHandlers.handleDeletePasskey(delReq(survivorId, passkeySession, stepUpToken), authEnv)).status,
    ).toBe(409);

    // Verified TOTP: blocked when allowTotpAsFallback: false, allowed when true
    await env.DB.prepare(
      `INSERT INTO member_totp_factors (member_id, encrypted_secret, verified_at, created_at, updated_at)
       VALUES (?, 'pqe1.dummy', ?, ?, ?)`,
    )
      .bind(ownerId, now().toISOString(), now().toISOString(), now().toISOString())
      .run();
    expect(
      (await strictHandlers.handleDeletePasskey(delReq(survivorId, passkeySession, stepUpToken), authEnv)).status,
    ).toBe(409);
    const totpOk = await totpAllowedHandlers.handleDeletePasskey(
      delReq(survivorId, passkeySession, stepUpToken),
      authEnv,
    );
    expect(totpOk.status).toBe(200);

    // Re-register passkey and test OAuth, password, and email-magic-link fallback matrices
    await env.DB.prepare("DELETE FROM member_totp_factors WHERE member_id = ?").bind(ownerId).run();
    const key3 = await registerKey(passkeySession, "Key Three");
    await env.DB.prepare(
      `INSERT INTO member_oauth_identities (id, member_id, provider, provider_subject, email_verified, created_at, updated_at)
       VALUES ('oa-1', ?, 'github', 'gh-1', 1, ?, ?)`,
    )
      .bind(ownerId, now().toISOString(), now().toISOString())
      .run();
    expect(
      (await strictHandlers.handleDeletePasskey(delReq(key3.credentialId, passkeySession, stepUpToken), authEnv)).status,
    ).toBe(409);
    expect(
      (await oauthAllowedHandlers.handleDeletePasskey(delReq(key3.credentialId, passkeySession, stepUpToken), authEnv))
        .status,
    ).toBe(200);

    // Password fallback allows deletion even when allowEmailMagicLinkFallback: false
    await env.DB.prepare("DELETE FROM member_oauth_identities WHERE member_id = ?").bind(ownerId).run();
    const key4 = await registerKey(passkeySession, "Key Four");
    await env.DB.prepare("UPDATE community_members SET password_hash = ? WHERE id = ?")
      .bind("pw-hash", ownerId)
      .run();
    expect(
      (await strictHandlers.handleDeletePasskey(delReq(key4.credentialId, passkeySession, stepUpToken), authEnv)).status,
    ).toBe(200);

    // Default allowEmailMagicLinkFallback: true allows deletion for verified-email member with no other factor
    await env.DB.prepare("UPDATE community_members SET password_hash = NULL WHERE id = ?")
      .bind(ownerId)
      .run();
    const key5 = await registerKey(passkeySession, "Key Five");
    expect(
      (await strictHandlers.handleDeletePasskey(delReq(key5.credentialId, passkeySession, stepUpToken), authEnv)).status,
    ).toBe(409);
    expect(
      (await defaultHandlers.handleDeletePasskey(delReq(key5.credentialId, passkeySession, stepUpToken), authEnv))
        .status,
    ).toBe(200);

    // When requirePostQuantum is true, classical ES256 passkeys do not satisfy lockout backup checks.
    const pqStrictHandlers = createWebAuthnHandlers({
      ...baseOpts,
      requirePostQuantum: true,
      allowEmailMagicLinkFallback: false,
      allowOAuthAsFallback: false,
      allowTotpAsFallback: false,
    });
    const pqKey = await registerKey(passkeySession, "PQ Survivor");
    await env.DB.prepare(
      `INSERT INTO member_passkeys (credential_id, member_id, cose_alg, public_key_cose, sign_count, backup_eligible, backup_state, created_at, updated_at)
       VALUES ('es256-legacy', ?, ?, 'cose-es256', 0, 0, 0, ?, ?)`,
    )
      .bind(ownerId, COSE_ALG_ES256, now().toISOString(), now().toISOString())
      .run();
    // Hybrid handler counts the ES256 passkey as a backup -> 200; PQ-only handler blocks -> 409.
    expect(
      (await pqStrictHandlers.handleDeletePasskey(delReq(pqKey.credentialId, passkeySession, stepUpToken), authEnv))
        .status,
    ).toBe(409);
    expect(
      (await strictHandlers.handleDeletePasskey(delReq(pqKey.credentialId, passkeySession, stepUpToken), authEnv))
        .status,
    ).toBe(200);
  });

  it("enforces rateLimitFailClosed and maxJsonBytes options (#13)", async () => {
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const baseEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    await authHandlers.handleJoin(post("/api/auth/join", { email: "limits@example.org" }), baseEnv);
    const sessionCookie = getCookie(
      await authHandlers.handleVerify(post("/api/auth/verify", { token: sent[0]!.token }), baseEnv),
      "cs_session",
    );

    const throwingLimiter = {
      async limit() {
        throw new Error("limiter unavailable");
      },
    };
    const failClosedHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      rateLimitFailClosed: true,
    });
    const failOpenHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
    });

    const closedRegOpts = await failClosedHandlers.handleRegisterOptions(
      post("/api/auth/passkey/register/options", {}, sessionCookie),
      { ...baseEnv, AUTH_RATE_LIMIT: throwingLimiter },
    );
    expect(closedRegOpts.status).toBe(429);
    expect(closedRegOpts.headers.get("Retry-After")).toBe("60");

    const closedAuthOpts = await failClosedHandlers.handleAuthenticateOptions(
      post("/api/auth/passkey/authenticate/options", {}),
      { ...baseEnv, AUTH_RATE_LIMIT: throwingLimiter },
    );
    expect(closedAuthOpts.status).toBe(429);
    expect(closedAuthOpts.headers.get("Retry-After")).toBe("60");

    const openAuthOpts = await failOpenHandlers.handleAuthenticateOptions(
      post("/api/auth/passkey/authenticate/options", {}),
      { ...baseEnv, AUTH_RATE_LIMIT: throwingLimiter },
    );
    expect(openAuthOpts.status).toBe(200);

    const cappedHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
      maxJsonBytes: 64,
    });
    const oversized = { challenge: "c".repeat(80), response: {} };
    const cappedReg = await cappedHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", oversized, sessionCookie),
      baseEnv,
    );
    expect(cappedReg.status).toBe(400);
    expect(await cappedReg.json()).toEqual({ error: "invalid" });

    const cappedAuth = await cappedHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", oversized),
      baseEnv,
    );
    expect(cappedAuth.status).toBe(400);
    expect(await cappedAuth.json()).toEqual({ error: "invalid" });
  });

  it("validates nested WebAuthn credential responses before consuming challenges (#21)", async () => {
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const passkeyHandlers = createWebAuthnHandlers({
      rpId: RP_ID,
      rpName: "Test RP",
      expectedOrigin: ORIGIN,
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    await authHandlers.handleJoin(post("/api/auth/join", { email: "payload@example.org" }), authEnv);
    const sessionCookie = getCookie(
      await authHandlers.handleVerify(post("/api/auth/verify", { token: sent[0]!.token }), authEnv),
      "cs_session",
    );

    const regOpts = (
      (await (
        await passkeyHandlers.handleRegisterOptions(
          post("/api/auth/passkey/register/options", {}, sessionCookie),
          authEnv,
        )
      ).json()) as { options: { challenge: string } }
    ).options;
    const authenticator = await generateFixtureAuthenticator(COSE_ALG_ML_DSA_65);
    const validReg = await authenticator.buildRegistrationResponse(regOpts.challenge);

    const badRegPayloads: unknown[] = [
      { type: "public-key", id: validReg.id },
      { type: "public-key", id: validReg.id, response: { attestationObject: validReg.response.attestationObject } },
      { type: "public-key", id: validReg.id, response: { clientDataJSON: validReg.response.clientDataJSON } },
      { type: "wrong-type", id: validReg.id, response: validReg.response },
      {
        type: "public-key",
        id: validReg.id,
        response: { ...validReg.response, transports: ["usb", 123] },
      },
    ];
    for (const badResponse of badRegPayloads) {
      const res = await passkeyHandlers.handleRegisterVerify(
        post("/api/auth/passkey/register/verify", { challenge: regOpts.challenge, response: badResponse }, sessionCookie),
        authEnv,
      );
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid" });
    }

    // Valid registration using the original challenge must still succeed (challenge was not burned).
    const okReg = await passkeyHandlers.handleRegisterVerify(
      post("/api/auth/passkey/register/verify", { challenge: regOpts.challenge, response: validReg }, sessionCookie),
      authEnv,
    );
    expect(okReg.status).toBe(201);

    const authOpts = (
      (await (
        await passkeyHandlers.handleAuthenticateOptions(
          post("/api/auth/passkey/authenticate/options", {}),
          authEnv,
        )
      ).json()) as { options: { challenge: string } }
    ).options;
    const validAssertion = await authenticator.buildAssertionResponse(authOpts.challenge, 2);

    const badAuthPayloads: unknown[] = [
      { type: "public-key", response: validAssertion.response },
      { type: "public-key", id: validAssertion.id },
      {
        type: "public-key",
        id: validAssertion.id,
        response: {
          authenticatorData: validAssertion.response.authenticatorData,
          signature: validAssertion.response.signature,
        },
      },
      {
        type: "public-key",
        id: validAssertion.id,
        response: {
          clientDataJSON: validAssertion.response.clientDataJSON,
          signature: validAssertion.response.signature,
        },
      },
      {
        type: "public-key",
        id: validAssertion.id,
        response: {
          clientDataJSON: validAssertion.response.clientDataJSON,
          authenticatorData: validAssertion.response.authenticatorData,
        },
      },
    ];
    for (const badResponse of badAuthPayloads) {
      const res = await passkeyHandlers.handleAuthenticateVerify(
        post("/api/auth/passkey/authenticate/verify", { challenge: authOpts.challenge, response: badResponse }),
        authEnv,
      );
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid" });
    }

    // Valid assertion using the original challenge must still succeed (challenge was not burned).
    const okAuth = await passkeyHandlers.handleAuthenticateVerify(
      post("/api/auth/passkey/authenticate/verify", { challenge: authOpts.challenge, response: validAssertion }),
      authEnv,
    );
    expect(okAuth.status).toBe(200);
  });
});
