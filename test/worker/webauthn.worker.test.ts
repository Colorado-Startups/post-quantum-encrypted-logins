import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import { createD1AuthHandlers, type AuthEmailDispatch, type D1AuthEnv } from "../../packages/cloudflare-d1/index.js";
import { COSE_ALG_ML_DSA_65, createWebAuthnHandlers } from "../../packages/webauthn/index.js";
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
      options: { challenge: string; pubKeyCredParams: Array<{ alg: number }> };
    };
    expect(regOpts.pubKeyCredParams.map((p) => p.alg)).toEqual([-49, -48, -50, -8, -7]);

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
    const { options: authOpts } = (await authOptsRes.json()) as { options: { challenge: string } };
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
});
