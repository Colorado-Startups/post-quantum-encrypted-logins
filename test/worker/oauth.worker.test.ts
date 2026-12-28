import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  confirmPasswordReset,
  createD1AuthHandlers,
  createMemberSession,
  recordEmailSuppression,
  type AuthEmailDispatch,
} from "../../packages/cloudflare-d1/index.js";
import { bytesToBase64Url } from "../../packages/core/pq-crypto.js";
import {
  createOAuthHandlers,
  OAUTH_PENDING_COOKIE,
  OAUTH_STATE_COOKIE,
  PROVIDER_CONFIGS,
  resolveOAuthCallbackIdentity,
  type FetchLike,
  type OAuthEnv,
} from "../../packages/oauth/index.js";

const ORIGIN = "https://auth.example.org";
const TEST_STATE_SECRET = "worker-test-oauth-state-secret-key";
const TEST_PEPPER = "worker-test-password-pepper";

function getSetCookiePair(res: Response, name: string): string {
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0] ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  throw new Error(`Missing Set-Cookie ${name}`);
}

function assertHostOnlyCookies(res: Response): void {
  for (const c of res.headers.getSetCookie()) {
    expect(c).not.toMatch(/\bDomain=/i);
  }
}

async function makeEs256Jwt(
  keyPair: CryptoKeyPair,
  kid: string,
  claims: Record<string, unknown>,
): Promise<string> {
  const enc = new TextEncoder();
  const header = bytesToBase64Url(enc.encode(JSON.stringify({ alg: "ES256", kid, typ: "JWT" })));
  const payload = bytesToBase64Url(enc.encode(JSON.stringify(claims)));
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keyPair.privateKey,
      enc.encode(`${header}.${payload}`),
    ),
  );
  return `${header}.${payload}.${bytesToBase64Url(sig)}`;
}

describe("OAuth 2.0 / OIDC D1 handlers (workerd)", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM member_oauth_identities"),
      env.DB.prepare("DELETE FROM member_passkeys"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM member_preferences"),
      env.DB.prepare("DELETE FROM member_sources"),
      env.DB.prepare("DELETE FROM email_suppressions"),
      env.DB.prepare("DELETE FROM community_members"),
    ]);
  });

  it("reports configured providers and executes PKCE S256 login with zero stored provider tokens", async () => {
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      GITHUB_OAUTH_CLIENT_ID: "gh-client",
      GITHUB_OAUTH_CLIENT_SECRET: "gh-secret",
    };
    const fetchImpl: FetchLike = async (url) => {
      if (url === PROVIDER_CONFIGS.github.tokenUrl) {
        return new Response(
          JSON.stringify({ access_token: "ephemeral-access-token", refresh_token: "ephemeral-refresh" }),
        );
      }
      if (url === PROVIDER_CONFIGS.github.userinfoUrl) {
        return new Response(JSON.stringify({ id: 42, login: "builder", name: "Builder" }));
      }
      if (url === "https://api.github.com/user/emails") {
        return new Response(
          JSON.stringify([{ email: "builder@example.org", primary: true, verified: true }]),
        );
      }
      return new Response("nf", { status: 404 });
    };

    const handlers = createOAuthHandlers({ fetchImpl });
    const providersRes = handlers.handleProviders(new Request(`${ORIGIN}/api/auth/oauth/providers`), oauthEnv);
    const providersBody = (await providersRes.json()) as { providers: Record<string, boolean> };
    expect(providersBody.providers["github"]).toBe(true);
    expect(providersBody.providers["google"]).toBe(false);

    const startRes = await handlers.handleStart(
      "github",
      new Request(`${ORIGIN}/api/auth/oauth/github/start?client=claude-code`),
      oauthEnv,
    );
    expect(startRes.status).toBe(302);
    assertHostOnlyCookies(startRes);
    const location = new URL(startRes.headers.get("Location")!);
    const state = location.searchParams.get("state")!;
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
    const stateCookie = getSetCookiePair(startRes, OAUTH_STATE_COOKIE);

    const cbRes = await handlers.handleCallback(
      "github",
      new Request(`${ORIGIN}/api/auth/oauth/github/callback?code=code1&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: stateCookie },
      }),
      oauthEnv,
    );
    expect(cbRes.status).toBe(303);
    expect(cbRes.headers.get("Location")).toContain("welcome=oauth");
    expect(cbRes.headers.get("Location")).toContain("ai_client=claude");
    assertHostOnlyCookies(cbRes);
    const sessionCookie = getSetCookiePair(cbRes, "cs_session");

    // Verify member_oauth_identities has zero third-party token columns or values.
    const listRes = await handlers.handleListIdentities(
      new Request(`${ORIGIN}/api/account/oauth`, { headers: { Cookie: sessionCookie } }),
      oauthEnv,
    );
    expect(listRes.status).toBe(200);
    const rawJson = await listRes.text();
    expect(rawJson).not.toContain("ephemeral-access-token");
    expect(rawJson).not.toContain("ephemeral-refresh");

    // Verify founders_waitlist table is absent and untouched.
    const tableCheck = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name='founders_waitlist'",
    ).first();
    expect(tableCheck).toBeNull();
  });

  it("blocks pre-hijacking on unverified accounts and safely auto-links once verified", async () => {
    const sent: AuthEmailDispatch[] = [];
    const authHandlers = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      GOOGLE_OAUTH_CLIENT_ID: "g-id",
      GOOGLE_OAUTH_CLIENT_SECRET: "g-sec",
    };
    const fetchImpl: FetchLike = async (url) => {
      if (url === PROVIDER_CONFIGS.google.tokenUrl) {
        return new Response(JSON.stringify({ access_token: "ephemeral-g" }));
      }
      return new Response(
        JSON.stringify({
          sub: "google-sub-1",
          email: "victim@example.org",
          email_verified: true,
          name: "Victim",
        }),
      );
    };
    const oauthHandlers = createOAuthHandlers({ fetchImpl });

    // Create unverified account
    await authHandlers.handleJoin(
      new Request(`${ORIGIN}/api/auth/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "victim@example.org" }),
      }),
      oauthEnv,
    );

    const start1 = await oauthHandlers.handleStart(
      "google",
      new Request(`${ORIGIN}/api/auth/oauth/google/start`),
      oauthEnv,
    );
    const state1 = new URL(start1.headers.get("Location")!).searchParams.get("state")!;
    const cb1 = await oauthHandlers.handleCallback(
      "google",
      new Request(`${ORIGIN}/api/auth/oauth/google/callback?code=c1&state=${encodeURIComponent(state1)}`, {
        headers: { Cookie: getSetCookiePair(start1, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cb1.status).toBe(303);
    expect(cb1.headers.get("Location")).toContain("oauth_error=verify_existing_account");

    // Verify existing account email
    await authHandlers.handleVerify(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ token: sent[0]!.token }),
      }),
      oauthEnv,
    );

    // Retry OAuth login -> now safely auto-links
    const start2 = await oauthHandlers.handleStart(
      "google",
      new Request(`${ORIGIN}/api/auth/oauth/google/start`),
      oauthEnv,
    );
    const state2 = new URL(start2.headers.get("Location")!).searchParams.get("state")!;
    const cb2 = await oauthHandlers.handleCallback(
      "google",
      new Request(`${ORIGIN}/api/auth/oauth/google/callback?code=c2&state=${encodeURIComponent(state2)}`, {
        headers: { Cookie: getSetCookiePair(start2, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cb2.status).toBe(303);
    expect(cb2.headers.get("Location")).toBe("/account/");
  });

  it("supports Apple POST form_post with SameSite=None and Origin guard", async () => {
    const appleKey = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const applePkcs8 = await crypto.subtle.exportKey("pkcs8", appleKey.privateKey);
    const applePem = btoa(String.fromCharCode(...new Uint8Array(applePkcs8)));
    const appleJwk = {
      ...(await crypto.subtle.exportKey("jwk", appleKey.publicKey)),
      kid: "ap-kid",
      use: "sig",
    };

    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      APPLE_CLIENT_ID: "org.example.app",
      APPLE_TEAM_ID: "TEAM123456",
      APPLE_KEY_ID: "ap-kid",
      APPLE_PRIVATE_KEY: applePem,
    };

    const now = new Date("2026-12-25T12:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);
    let capturedNonce = "";

    const handlers = createOAuthHandlers({
      now: () => now,
      fetchImpl: async (url) => {
        if (url === PROVIDER_CONFIGS.apple.tokenUrl) {
          const idToken = await makeEs256Jwt(appleKey, "ap-kid", {
            iss: "https://appleid.apple.com",
            aud: "org.example.app",
            sub: "apple-user-1",
            email: "apple@example.org",
            email_verified: true,
            nonce: capturedNonce,
            exp: nowSec + 300,
          });
          return new Response(JSON.stringify({ id_token: idToken }));
        }
        return new Response(JSON.stringify({ keys: [appleJwk] }));
      },
    });

    const startRes = await handlers.handleStart(
      "apple",
      new Request(`${ORIGIN}/api/auth/oauth/apple/start`),
      oauthEnv,
    );
    const stateCookieHeader = startRes.headers.getSetCookie()[0]!;
    expect(stateCookieHeader).toContain("SameSite=None");
    expect(stateCookieHeader).toContain("Secure");
    assertHostOnlyCookies(startRes);
    const authUrl = new URL(startRes.headers.get("Location")!);
    const state = authUrl.searchParams.get("state")!;
    capturedNonce = authUrl.searchParams.get("nonce")!;
    const stateCookie = getSetCookiePair(startRes, OAUTH_STATE_COOKIE);

    // Reject spoofed Origin on Apple form_post callback
    const badOrigin = await handlers.handleCallback(
      "apple",
      new Request(`${ORIGIN}/api/auth/oauth/apple/callback`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://evil.example.org",
          Cookie: stateCookie,
        },
        body: new URLSearchParams({ code: "c1", state }).toString(),
      }),
      oauthEnv,
    );
    expect(badOrigin.status).toBe(303);
    expect(badOrigin.headers.get("Location")).toContain("oauth_error=state_invalid");

    // Accept valid Apple form_post callback
    const okRes = await handlers.handleCallback(
      "apple",
      new Request(`${ORIGIN}/api/auth/oauth/apple/callback`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://appleid.apple.com",
          Cookie: stateCookie,
        },
        body: new URLSearchParams({
          code: "c1",
          state,
          user: JSON.stringify({ name: { firstName: "Grace", lastName: "Hopper" } }),
        }).toString(),
      }),
      oauthEnv,
    );
    expect(okRes.status).toBe(303);
    expect(okRes.headers.get("Location")).toContain("welcome=oauth");
    assertHostOnlyCookies(okRes);
  });

  it("defers unverified/missing emails to complete flow, respects suppressions, and guards last-factor unlink", async () => {
    const sent: AuthEmailDispatch[] = [];
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      X_OAUTH_CLIENT_ID: "x-id",
      X_OAUTH_CLIENT_SECRET: "x-sec",
      GITHUB_OAUTH_CLIENT_ID: "gh-id",
      GITHUB_OAUTH_CLIENT_SECRET: "gh-sec",
    };

    const handlers = createOAuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
      fetchImpl: async (url) => {
        if (url === PROVIDER_CONFIGS.x.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
        }
        if (url === PROVIDER_CONFIGS.x.userinfoUrl) {
          return new Response(JSON.stringify({ data: { id: "x-42", name: "Ada", username: "ada" } }));
        }
        if (url === PROVIDER_CONFIGS.github.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-gh" }));
        }
        if (url === PROVIDER_CONFIGS.github.userinfoUrl) {
          return new Response(JSON.stringify({ id: 55, login: "ada-gh", name: "Ada" }));
        }
        return new Response(JSON.stringify([]));
      },
    });

    await recordEmailSuppression(env.DB, "suppressed@example.org", "unsubscribed");

    const startX = await handlers.handleStart(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/start?client=grok-build`),
      oauthEnv,
    );
    const stateX = new URL(startX.headers.get("Location")!).searchParams.get("state")!;
    const cbX = await handlers.handleCallback(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1&state=${encodeURIComponent(stateX)}`, {
        headers: { Cookie: getSetCookiePair(startX, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cbX.status).toBe(303);
    expect(cbX.headers.get("Location")).toContain("mode=oauth-complete");
    const pendingCookie = getSetCookiePair(cbX, OAUTH_PENDING_COOKIE);

    // Complete signup with suppressed email -> consent required, newsletter forced false, verify_email dispatched
    const completeRes = await handlers.handleComplete(
      new Request(`${ORIGIN}/api/auth/oauth/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: pendingCookie,
        },
        body: JSON.stringify({
          email: "suppressed@example.org",
          newsletter_opt_in: true,
          consent_terms: true,
          consent_privacy: true,
        }),
      }),
      oauthEnv,
    );
    expect(completeRes.status).toBe(201);
    const completeCookies = completeRes.headers.getSetCookie();
    expect(completeCookies.every((c) => !c.startsWith("cs_session="))).toBe(true);
    expect(completeCookies.every((c) => !c.startsWith("cs_logged_in="))).toBe(true);
    const completeBody = (await completeRes.json()) as {
      ok: boolean;
      verification_required: boolean;
      member: { id: string };
      suppressed: boolean;
      newsletter_opt_in: boolean;
      ai_client: string;
    };
    expect(completeBody).toMatchObject({
      ok: true,
      verification_required: true,
      suppressed: true,
      newsletter_opt_in: false,
      ai_client: "grok",
    });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.purpose).toBe("verify_email");

    // Re-running X OAuth callback before email verification must be rejected with verify_existing_account.
    const startXUnverified = await handlers.handleStart(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/start`),
      oauthEnv,
    );
    const stateXUnverified = new URL(startXUnverified.headers.get("Location")!).searchParams.get("state")!;
    const cbXUnverified = await handlers.handleCallback(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1b&state=${encodeURIComponent(stateXUnverified)}`, {
        headers: { Cookie: getSetCookiePair(startXUnverified, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cbXUnverified.status).toBe(303);
    expect(cbXUnverified.headers.get("Location")).toContain("oauth_error=verify_existing_account");
    expect(cbXUnverified.headers.getSetCookie().every((c) => !c.startsWith("cs_session="))).toBe(true);

    // Seed a pre-verification session to verify both last-factor unlink guard and revocation on verify_email.
    const seededPreSession = await createMemberSession(env.DB, completeBody.member.id);
    const preSessionCookie = `cs_session=${seededPreSession.token}`;

    const list1 = (await (
      await handlers.handleListIdentities(
        new Request(`${ORIGIN}/api/account/oauth`, { headers: { Cookie: preSessionCookie } }),
        oauthEnv,
      )
    ).json()) as { identities: Array<{ id: string }> };
    const xIdentityId = list1.identities[0]!.id;

    // Last-login-method lockout guard MUST return 409
    const blockedUnlink = await handlers.handleUnlink(
      new Request(`${ORIGIN}/api/account/oauth/unlink`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: preSessionCookie,
        },
        body: JSON.stringify({ identity_id: xIdentityId }),
      }),
      oauthEnv,
    );
    expect(blockedUnlink.status).toBe(409);
    expect(await blockedUnlink.json()).toEqual({ error: "last_login_method" });

    // Redeeming verify_email revokes pre-verification session and issues a valid post-verification session.
    const d1Auth = createD1AuthHandlers();
    const verifiedRes = await d1Auth.handleVerify(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ token: sent[0]!.token, purpose: "verify_email" }),
      }),
      oauthEnv,
    );
    expect(verifiedRes.status).toBe(200);
    expect(
      (
        await handlers.handleListIdentities(
          new Request(`${ORIGIN}/api/account/oauth`, { headers: { Cookie: preSessionCookie } }),
          oauthEnv,
        )
      ).status,
    ).toBe(401);
    const sessionCookie = getSetCookiePair(verifiedRes, "cs_session");

    // Subsequent X OAuth login now succeeds once email is verified.
    const startXVerified = await handlers.handleStart(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/start`),
      oauthEnv,
    );
    const stateXVerified = new URL(startXVerified.headers.get("Location")!).searchParams.get("state")!;
    const cbXVerified = await handlers.handleCallback(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1c&state=${encodeURIComponent(stateXVerified)}`, {
        headers: { Cookie: getSetCookiePair(startXVerified, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cbXVerified.status).toBe(303);
    expect(cbXVerified.headers.get("Location")).toBe("/account/");
    getSetCookiePair(cbXVerified, "cs_session");

    // Link GitHub as a second OAuth identity -> unlink X now succeeds
    const startGh = await handlers.handleStart(
      "github",
      new Request(`${ORIGIN}/api/auth/oauth/github/start?intent=link`, {
        headers: { Cookie: sessionCookie },
      }),
      oauthEnv,
    );
    const stateGh = new URL(startGh.headers.get("Location")!).searchParams.get("state")!;
    const cbGh = await handlers.handleCallback(
      "github",
      new Request(`${ORIGIN}/api/auth/oauth/github/callback?code=c2&state=${encodeURIComponent(stateGh)}`, {
        headers: { Cookie: `${getSetCookiePair(startGh, OAUTH_STATE_COOKIE)}; ${sessionCookie}` },
      }),
      oauthEnv,
    );
    expect(cbGh.status).toBe(303);
    expect(cbGh.headers.get("Location")).toBe("/account/?linked=github");

    const okUnlink = await handlers.handleUnlink(
      new Request(`${ORIGIN}/api/account/oauth/unlink`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ identity_id: xIdentityId }),
      }),
      oauthEnv,
    );
    expect(okUnlink.status).toBe(200);
    expect(await okUnlink.json()).toEqual({ ok: true, unlinked: xIdentityId });
  });

  it("purges attacker-planted unverified OAuth links on magic_login and password reset while preserving verified-member links", async () => {
    const sent: AuthEmailDispatch[] = [];
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      X_OAUTH_CLIENT_ID: "x-id",
      X_OAUTH_CLIENT_SECRET: "x-sec",
    };
    const d1Auth = createD1AuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });
    let currentXId = "x-attacker-1";
    const oauthHandlers = createOAuthHandlers({
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
      fetchImpl: async (url) => {
        if (url === PROVIDER_CONFIGS.x.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
        }
        return new Response(
          JSON.stringify({ data: { id: currentXId, name: "X User", username: currentXId } }),
        );
      },
    });

    async function runPendingXSignup(email: string) {
      const start = await oauthHandlers.handleStart(
        "x",
        new Request(`${ORIGIN}/api/auth/oauth/x/start`),
        oauthEnv,
      );
      const state = new URL(start.headers.get("Location")!).searchParams.get("state")!;
      const cb = await oauthHandlers.handleCallback(
        "x",
        new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1&state=${encodeURIComponent(state)}`, {
          headers: { Cookie: getSetCookiePair(start, OAUTH_STATE_COOKIE) },
        }),
        oauthEnv,
      );
      const pendingCookie = getSetCookiePair(cb, OAUTH_PENDING_COOKIE);
      const complete = await oauthHandlers.handleComplete(
        new Request(`${ORIGIN}/api/auth/oauth/complete`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: ORIGIN,
            "Sec-Fetch-Site": "same-origin",
            Cookie: pendingCookie,
          },
          body: JSON.stringify({
            email,
            consent_terms: true,
            consent_privacy: true,
          }),
        }),
        oauthEnv,
      );
      expect(complete.status).toBe(201);
      expect(complete.headers.getSetCookie().every((c) => !c.startsWith("cs_session="))).toBe(true);
    }

    // 1. Victim claims unverified X signup via magic_login -> attacker link & verify_email token purged.
    currentXId = "x-attacker-1";
    await runPendingXSignup("victim-magic@example.org");
    const attackerVerifyToken = sent[sent.length - 1]!.token;

    await d1Auth.handleLogin(
      new Request(`${ORIGIN}/api/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "victim-magic@example.org", mode: "magic" }),
      }),
      oauthEnv,
    );
    const magicToken = sent[sent.length - 1]!.token;
    const magicRes = await d1Auth.handleVerify(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ token: magicToken, purpose: "magic_login" }),
      }),
      oauthEnv,
    );
    expect(magicRes.status).toBe(200);
    expect(
      (
        await d1Auth.handleVerify(
          new Request(`${ORIGIN}/api/auth/verify`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: ORIGIN,
              "Sec-Fetch-Site": "same-origin",
            },
            body: JSON.stringify({ token: attackerVerifyToken, purpose: "verify_email" }),
          }),
          oauthEnv,
        )
      ).status,
    ).toBe(400);

    // Subsequent X login with attacker's subject must NOT authenticate as victim.
    const startAfterMagic = await oauthHandlers.handleStart(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/start`),
      oauthEnv,
    );
    const stateAfterMagic = new URL(startAfterMagic.headers.get("Location")!).searchParams.get("state")!;
    const cbAfterMagic = await oauthHandlers.handleCallback(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c2&state=${encodeURIComponent(stateAfterMagic)}`, {
        headers: { Cookie: getSetCookiePair(startAfterMagic, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cbAfterMagic.status).toBe(303);
    expect(cbAfterMagic.headers.get("Location")).toContain("mode=oauth-complete");
    expect(cbAfterMagic.headers.getSetCookie().every((c) => !c.startsWith("cs_session="))).toBe(true);

    // 2. Victim claims unverified X signup via confirmPasswordReset -> attacker link purged.
    currentXId = "x-attacker-2";
    await runPendingXSignup("victim-reset@example.org");
    await d1Auth.handlePasswordReset(
      new Request(`${ORIGIN}/api/auth/reset`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "victim-reset@example.org" }),
      }),
      oauthEnv,
    );
    const resetConfirm = await confirmPasswordReset(
      env.DB,
      sent[sent.length - 1]!.token,
      "victim-strong-passphrase-1",
      TEST_PEPPER,
    );
    expect(resetConfirm.ok).toBe(true);
    const purgedCount = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM member_oauth_identities WHERE provider_subject = ?",
    )
      .bind("x-attacker-2")
      .first<{ cnt: number }>();
    expect(purgedCount?.cnt).toBe(0);

    // 3. Already-verified member who explicitly links X keeps it after magic_login and password reset.
    const verifiedSession = getSetCookiePair(magicRes, "cs_session");
    currentXId = "x-legit-link";
    const startLink = await oauthHandlers.handleStart(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/start?intent=link`, {
        headers: { Cookie: verifiedSession },
      }),
      oauthEnv,
    );
    const stateLink = new URL(startLink.headers.get("Location")!).searchParams.get("state")!;
    const cbLink = await oauthHandlers.handleCallback(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c3&state=${encodeURIComponent(stateLink)}`, {
        headers: { Cookie: `${getSetCookiePair(startLink, OAUTH_STATE_COOKIE)}; ${verifiedSession}` },
      }),
      oauthEnv,
    );
    expect(cbLink.headers.get("Location")).toBe("/account/?linked=x");

    await d1Auth.handleLogin(
      new Request(`${ORIGIN}/api/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "victim-magic@example.org", mode: "magic" }),
      }),
      oauthEnv,
    );
    await d1Auth.handleVerify(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ token: sent[sent.length - 1]!.token, purpose: "magic_login" }),
      }),
      oauthEnv,
    );
    await d1Auth.handlePasswordReset(
      new Request(`${ORIGIN}/api/auth/reset`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "victim-magic@example.org" }),
      }),
      oauthEnv,
    );
    await confirmPasswordReset(
      env.DB,
      sent[sent.length - 1]!.token,
      "new-verified-passphrase-2",
      TEST_PEPPER,
    );
    const legitCount = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM member_oauth_identities WHERE provider_subject = ?",
    )
      .bind("x-legit-link")
      .first<{ cnt: number }>();
    expect(legitCount?.cnt).toBe(1);
  });

  it("refuses handleComplete with 503 and creates no account when onSendAuthEmail is missing", async () => {
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      X_OAUTH_CLIENT_ID: "x-id",
      X_OAUTH_CLIENT_SECRET: "x-sec",
    };
    const handlersNoEmail = createOAuthHandlers({
      fetchImpl: async (url) => {
        if (url === PROVIDER_CONFIGS.x.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
        }
        return new Response(
          JSON.stringify({ data: { id: "x-no-sender", name: "No Sender", username: "nosender" } }),
        );
      },
    });
    const start = await handlersNoEmail.handleStart(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/start`),
      oauthEnv,
    );
    const state = new URL(start.headers.get("Location")!).searchParams.get("state")!;
    const cb = await handlersNoEmail.handleCallback(
      "x",
      new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: getSetCookiePair(start, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    const pendingCookie = getSetCookiePair(cb, OAUTH_PENDING_COOKIE);
    const res = await handlersNoEmail.handleComplete(
      new Request(`${ORIGIN}/api/auth/oauth/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: pendingCookie,
        },
        body: JSON.stringify({
          email: "nosender@example.org",
          consent_terms: true,
          consent_privacy: true,
        }),
      }),
      oauthEnv,
    );
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "unavailable" });
    expect(res.headers.getSetCookie()).toHaveLength(0);
    const row = await env.DB.prepare("SELECT id FROM community_members WHERE email = ?")
      .bind("nosender@example.org")
      .first();
    expect(row).toBeNull();
  });

  it("leaves consent columns NULL on first-time verified-email OAuth callback unless explicitly accepted", async () => {
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      GITHUB_OAUTH_CLIENT_ID: "gh-client",
      GITHUB_OAUTH_CLIENT_SECRET: "gh-secret",
    };
    const fetchImpl: FetchLike = async (url) => {
      if (url === PROVIDER_CONFIGS.github.tokenUrl) {
        return new Response(JSON.stringify({ access_token: "ephemeral-access-token" }));
      }
      if (url === PROVIDER_CONFIGS.github.userinfoUrl) {
        return new Response(JSON.stringify({ id: 901, login: "noconsent", name: "No Consent" }));
      }
      if (url === "https://api.github.com/user/emails") {
        return new Response(
          JSON.stringify([{ email: "noconsent@example.org", primary: true, verified: true }]),
        );
      }
      return new Response("nf", { status: 404 });
    };

    const handlers = createOAuthHandlers({ fetchImpl });
    const startRes = await handlers.handleStart(
      "github",
      new Request(`${ORIGIN}/api/auth/oauth/github/start`),
      oauthEnv,
    );
    const state = new URL(startRes.headers.get("Location")!).searchParams.get("state")!;
    const cbRes = await handlers.handleCallback(
      "github",
      new Request(`${ORIGIN}/api/auth/oauth/github/callback?code=code901&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: getSetCookiePair(startRes, OAUTH_STATE_COOKIE) },
      }),
      oauthEnv,
    );
    expect(cbRes.status).toBe(303);

    const callbackRow = await env.DB.prepare(
      "SELECT consent_terms_at, consent_privacy_at, consent_version FROM community_members WHERE email = ?",
    )
      .bind("noconsent@example.org")
      .first<{
        consent_terms_at: string | null;
        consent_privacy_at: string | null;
        consent_version: string | null;
      }>();
    expect(callbackRow).toEqual({
      consent_terms_at: null,
      consent_privacy_at: null,
      consent_version: null,
    });

    // Explicit both flags record both timestamps and version.
    const fixedNow = new Date("2026-12-25T15:00:00Z");
    const bothRes = await resolveOAuthCallbackIdentity(env.DB, {
      profile: {
        provider: "github",
        subject: "902",
        username: "bothconsent",
        displayName: "Both Consent",
        email: "bothconsent@example.org",
        emailVerified: true,
      },
      intent: "login",
      consentTerms: true,
      consentPrivacy: true,
      consentVersion: "2026-12-25",
      now: fixedNow,
    });
    expect(bothRes.outcome).toBe("authenticated");
    const bothRow = await env.DB.prepare(
      "SELECT consent_terms_at, consent_privacy_at, consent_version FROM community_members WHERE email = ?",
    )
      .bind("bothconsent@example.org")
      .first<{
        consent_terms_at: string | null;
        consent_privacy_at: string | null;
        consent_version: string | null;
      }>();
    expect(bothRow).toEqual({
      consent_terms_at: fixedNow.toISOString(),
      consent_privacy_at: fixedNow.toISOString(),
      consent_version: "2026-12-25",
    });

    // Partial consent records only the accepted flag and version, leaving the other NULL.
    const partialRes = await resolveOAuthCallbackIdentity(env.DB, {
      profile: {
        provider: "github",
        subject: "903",
        username: "partialconsent",
        displayName: "Partial Consent",
        email: "partialconsent@example.org",
        emailVerified: true,
      },
      intent: "login",
      consentTerms: true,
      consentVersion: "2026-12-25",
      now: fixedNow,
    });
    expect(partialRes.outcome).toBe("authenticated");
    const partialRow = await env.DB.prepare(
      "SELECT consent_terms_at, consent_privacy_at, consent_version FROM community_members WHERE email = ?",
    )
      .bind("partialconsent@example.org")
      .first<{
        consent_terms_at: string | null;
        consent_privacy_at: string | null;
        consent_version: string | null;
      }>();
    expect(partialRow).toEqual({
      consent_terms_at: fixedNow.toISOString(),
      consent_privacy_at: null,
      consent_version: "2026-12-25",
    });
  });

  it("awaits async onSendAuthEmail in handleComplete when ctx is omitted and uses waitUntil when supplied", async () => {
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      X_OAUTH_CLIENT_ID: "x-id",
      X_OAUTH_CLIENT_SECRET: "x-sec",
    };

    const completed: string[] = [];
    const fetchImpl: FetchLike = async (url) => {
      if (url === PROVIDER_CONFIGS.x.tokenUrl) {
        return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
      }
      return new Response(
        JSON.stringify({ data: { id: "x-await-1", name: "Await User", username: "awaituser" } }),
      );
    };

    async function getPendingCookie(handlers: ReturnType<typeof createOAuthHandlers>): Promise<string> {
      const start = await handlers.handleStart(
        "x",
        new Request(`${ORIGIN}/api/auth/oauth/x/start`),
        oauthEnv,
      );
      const state = new URL(start.headers.get("Location")!).searchParams.get("state")!;
      const cb = await handlers.handleCallback(
        "x",
        new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1&state=${encodeURIComponent(state)}`, {
          headers: { Cookie: getSetCookiePair(start, OAUTH_STATE_COOKIE) },
        }),
        oauthEnv,
      );
      return getSetCookiePair(cb, OAUTH_PENDING_COOKIE);
    }

    const awaitHandlers = createOAuthHandlers({
      fetchImpl,
      onSendAuthEmail: async (dispatch) => {
        await new Promise((resolve) => setTimeout(resolve, 15));
        completed.push(dispatch.email);
      },
    });
    const pending1 = await getPendingCookie(awaitHandlers);
    const res1 = await awaitHandlers.handleComplete(
      new Request(`${ORIGIN}/api/auth/oauth/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: pending1,
        },
        body: JSON.stringify({
          email: "oauth-await@example.org",
          consent_terms: true,
          consent_privacy: true,
        }),
      }),
      oauthEnv,
    );
    expect(res1.status).toBe(201);
    expect(completed).toEqual(["oauth-await@example.org"]);

    // Rejecting async callback without ctx is awaited and caught cleanly.
    let rejectionFinished = false;
    const rejectingHandlers = createOAuthHandlers({
      fetchImpl: async (url) => {
        if (url === PROVIDER_CONFIGS.x.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
        }
        return new Response(
          JSON.stringify({ data: { id: "x-await-2", name: "Reject User", username: "rejectuser" } }),
        );
      },
      onSendAuthEmail: async () => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        rejectionFinished = true;
        throw new Error("smtp down");
      },
    });
    const pending2 = await getPendingCookie(rejectingHandlers);
    const res2 = await rejectingHandlers.handleComplete(
      new Request(`${ORIGIN}/api/auth/oauth/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: pending2,
        },
        body: JSON.stringify({
          email: "oauth-reject@example.org",
          consent_terms: true,
          consent_privacy: true,
        }),
      }),
      oauthEnv,
    );
    expect(res2.status).toBe(201);
    expect(rejectionFinished).toBe(true);

    // With ctx, handleComplete schedules via waitUntil and returns before deferred resolution.
    let releaseDeferred!: () => void;
    let deferredResolved = false;
    const waited: Promise<unknown>[] = [];
    const deferredHandlers = createOAuthHandlers({
      fetchImpl: async (url) => {
        if (url === PROVIDER_CONFIGS.x.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
        }
        return new Response(
          JSON.stringify({ data: { id: "x-await-3", name: "Deferred User", username: "defuser" } }),
        );
      },
      onSendAuthEmail: async () => {
        await new Promise<void>((resolve) => {
          releaseDeferred = resolve;
        });
        deferredResolved = true;
      },
    });
    const pending3 = await getPendingCookie(deferredHandlers);
    const res3 = await deferredHandlers.handleComplete(
      new Request(`${ORIGIN}/api/auth/oauth/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: pending3,
        },
        body: JSON.stringify({
          email: "oauth-ctx@example.org",
          consent_terms: true,
          consent_privacy: true,
        }),
      }),
      oauthEnv,
      { waitUntil: (p) => { waited.push(p); } },
    );
    expect(res3.status).toBe(201);
    expect(waited).toHaveLength(1);
    expect(deferredResolved).toBe(false);
    releaseDeferred();
    await Promise.all(waited);
    expect(deferredResolved).toBe(true);
  });

  it("gates email_verified_at fallback in unlinkOAuthIdentity behind allowEmailMagicLinkFallback (#18)", async () => {
    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      GITHUB_OAUTH_CLIENT_ID: "gh-id",
      GITHUB_OAUTH_CLIENT_SECRET: "gh-sec",
    };
    const memberId = "m-oauth-18";
    const nowIso = "2026-12-28T00:00:00.000Z";
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO community_members (id, email, password_hash, email_verified_at, created_at, updated_at)
         VALUES (?, 'oauth18@example.org', NULL, ?, ?, ?)`,
      ).bind(memberId, nowIso, nowIso, nowIso),
      env.DB.prepare(
        `INSERT INTO member_oauth_identities (id, member_id, provider, provider_subject, email_verified, created_at, updated_at)
         VALUES ('id-18-a', ?, 'github', 'sub-18-a', 1, ?, ?)`,
      ).bind(memberId, nowIso, nowIso),
    ]);
    const session = await createMemberSession(env.DB, memberId);
    const cookie = `cs_session=${session.token}`;
    const unlinkReq = (id: string) =>
      new Request(`${ORIGIN}/api/account/oauth/unlink`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: cookie,
        },
        body: JSON.stringify({ identity_id: id }),
      });

    const strictHandlers = createOAuthHandlers({
      allowEmailMagicLinkFallback: false,
      allowPasskeyAsFallback: false,
    });
    const strictWithPasskey = createOAuthHandlers({
      allowEmailMagicLinkFallback: false,
      allowPasskeyAsFallback: true,
    });
    const defaultHandlers = createOAuthHandlers();

    // 1. allowEmailMagicLinkFallback: false blocks unlinking sole OAuth identity even with verified email
    const blocked = await strictHandlers.handleUnlink(unlinkReq("id-18-a"), oauthEnv);
    expect(blocked.status).toBe(409);
    expect(await blocked.json()).toEqual({ error: "last_login_method" });

    // 2. Passkey allows unlink only when allowPasskeyAsFallback: true
    await env.DB.prepare(
      `INSERT INTO member_passkeys (credential_id, member_id, cose_alg, public_key_cose, sign_count, backup_eligible, backup_state, created_at, updated_at)
       VALUES ('pk-18', ?, -49, 'cose', 0, 0, 0, ?, ?)`,
    )
      .bind(memberId, nowIso, nowIso)
      .run();
    expect((await strictHandlers.handleUnlink(unlinkReq("id-18-a"), oauthEnv)).status).toBe(409);
    expect((await strictWithPasskey.handleUnlink(unlinkReq("id-18-a"), oauthEnv)).status).toBe(200);

    // 3. Re-add identity without passkey: password allows unlink even when allowEmailMagicLinkFallback: false
    await env.DB.batch([
      env.DB.prepare("DELETE FROM member_passkeys WHERE member_id = ?").bind(memberId),
      env.DB.prepare(
        `INSERT INTO member_oauth_identities (id, member_id, provider, provider_subject, email_verified, created_at, updated_at)
         VALUES ('id-18-b', ?, 'github', 'sub-18-b', 1, ?, ?)`,
      ).bind(memberId, nowIso, nowIso),
      env.DB.prepare("UPDATE community_members SET password_hash = 'pw' WHERE id = ?").bind(memberId),
    ]);
    expect((await strictHandlers.handleUnlink(unlinkReq("id-18-b"), oauthEnv)).status).toBe(200);

    // 4. Two OAuth identities without password/passkey: first unlink 200, second 409
    await env.DB.batch([
      env.DB.prepare("UPDATE community_members SET password_hash = NULL WHERE id = ?").bind(memberId),
      env.DB.prepare(
        `INSERT INTO member_oauth_identities (id, member_id, provider, provider_subject, email_verified, created_at, updated_at)
         VALUES ('id-18-c', ?, 'github', 'sub-18-c', 1, ?, ?)`,
      ).bind(memberId, nowIso, nowIso),
      env.DB.prepare(
        `INSERT INTO member_oauth_identities (id, member_id, provider, provider_subject, email_verified, created_at, updated_at)
         VALUES ('id-18-d', ?, 'google', 'sub-18-d', 1, ?, ?)`,
      ).bind(memberId, nowIso, nowIso),
    ]);
    expect((await strictHandlers.handleUnlink(unlinkReq("id-18-c"), oauthEnv)).status).toBe(200);
    expect((await strictHandlers.handleUnlink(unlinkReq("id-18-d"), oauthEnv)).status).toBe(409);

    // 5. Default allowEmailMagicLinkFallback: true preserves backward compatibility
    expect((await defaultHandlers.handleUnlink(unlinkReq("id-18-d"), oauthEnv)).status).toBe(200);
  });

  it("rate-limits verify_email resend on repeated pending OAuth callback (#34)", async () => {
    let nowMs = Date.parse("2026-12-28T12:00:00Z");
    const now = () => new Date(nowMs);
    const sent: AuthEmailDispatch[] = [];
    let profileEmail: string | undefined;
    let currentSub = "x-resend-1";

    const oauthEnv: OAuthEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      OAUTH_STATE_SECRET: TEST_STATE_SECRET,
      X_OAUTH_CLIENT_ID: "x-id",
      X_OAUTH_CLIENT_SECRET: "x-sec",
    };
    const fetchImpl: FetchLike = async (url) => {
      if (url === PROVIDER_CONFIGS.x.tokenUrl) {
        return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
      }
      return new Response(
        JSON.stringify({
          data: {
            id: currentSub,
            name: "Pending User",
            username: "pendinguser",
            ...(profileEmail ? { email: profileEmail } : {}),
          },
        }),
      );
    };

    const handlers = createOAuthHandlers({
      now,
      fetchImpl,
      verifyResendCooldownSeconds: 300,
      onSendAuthEmail: async (d) => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        sent.push(d);
      },
    });
    const d1Auth = createD1AuthHandlers({
      now,
      onSendAuthEmail: (d) => {
        sent.push(d);
      },
    });

    async function runCallback(
      h: ReturnType<typeof createOAuthHandlers>,
      callbackEnv: OAuthEnv,
      ctx?: { waitUntil: (p: Promise<unknown>) => void },
    ) {
      const start = await h.handleStart("x", new Request(`${ORIGIN}/api/auth/oauth/x/start`), oauthEnv);
      const state = new URL(start.headers.get("Location")!).searchParams.get("state")!;
      return await h.handleCallback(
        "x",
        new Request(`${ORIGIN}/api/auth/oauth/x/callback?code=c1&state=${encodeURIComponent(state)}`, {
          headers: { Cookie: getSetCookiePair(start, OAUTH_STATE_COOKIE) },
        }),
        callbackEnv,
        ctx,
      );
    }

    // Complete pending X OAuth signup
    const cbInit = await runCallback(handlers, oauthEnv);
    const pendingCookie = getSetCookiePair(cbInit, OAUTH_PENDING_COOKIE);
    const complete = await handlers.handleComplete(
      new Request(`${ORIGIN}/api/auth/oauth/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: pendingCookie,
        },
        body: JSON.stringify({
          email: "stored-pending@example.org",
          consent_terms: true,
          consent_privacy: true,
        }),
      }),
      oauthEnv,
    );
    expect(complete.status).toBe(201);
    expect(sent).toHaveLength(1);
    const originalToken = sent[0]!.token;

    // 1. Repeat callback within cooldown (t + 60s): NO resend, original token intact
    nowMs += 60_000;
    const withinCooldown = await runCallback(handlers, oauthEnv);
    expect(withinCooldown.status).toBe(303);
    expect(withinCooldown.headers.get("Location")).toContain("oauth_error=verify_existing_account");
    expect(withinCooldown.headers.get("Location")).not.toContain("verification_resent=1");
    expect(withinCooldown.headers.getSetCookie().every((c) => !c.startsWith("cs_session="))).toBe(true);
    expect(sent).toHaveLength(1);

    // 2. Per-member AUTH_RATE_LIMIT blocks resend even after cooldown
    nowMs += 3_601_000;
    const resendBlockedLimiter = {
      async limit({ key }: { key: string }) {
        return { success: !key.includes("/verify-resend:") };
      },
    };
    const rlBlocked = await runCallback(handlers, { ...oauthEnv, AUTH_RATE_LIMIT: resendBlockedLimiter });
    expect(rlBlocked.status).toBe(303);
    expect(rlBlocked.headers.get("Location")).toContain("oauth_error=verify_existing_account");
    expect(rlBlocked.headers.get("Location")).not.toContain("verification_resent=1");
    expect(sent).toHaveLength(1);

    // 3. Omitting onSendAuthEmail does not insert a token or claim verification_resent=1
    const noEmailHandlers = createOAuthHandlers({ now, fetchImpl, verifyResendCooldownSeconds: 300 });
    const noEmailRes = await runCallback(noEmailHandlers, oauthEnv);
    expect(noEmailRes.headers.get("Location")).not.toContain("verification_resent=1");
    expect(sent).toHaveLength(1);

    // 4. Repeat callback after cooldown/expiry WITH provider returning a different email:
    //    resends ONLY to stored pending email, awaits async sender when ctx omitted, invalidates old token.
    profileEmail = "attacker-other@example.org";
    const resentRes = await runCallback(handlers, oauthEnv);
    expect(resentRes.status).toBe(303);
    expect(resentRes.headers.get("Location")).toContain("oauth_error=verify_existing_account");
    expect(resentRes.headers.get("Location")).toContain("verification_resent=1");
    expect(resentRes.headers.getSetCookie().every((c) => !c.startsWith("cs_session="))).toBe(true);
    expect(sent).toHaveLength(2);
    expect(sent[1]!.purpose).toBe("verify_email");
    expect(sent[1]!.email).toBe("stored-pending@example.org");
    const resentToken = sent[1]!.token;
    expect(resentToken).not.toBe(originalToken);

    // Old token invalidated; new token verifies account and issues session
    expect(
      (
        await d1Auth.handleVerify(
          new Request(`${ORIGIN}/api/auth/verify`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: ORIGIN,
              "Sec-Fetch-Site": "same-origin",
            },
            body: JSON.stringify({ token: originalToken, purpose: "verify_email" }),
          }),
          oauthEnv,
        )
      ).status,
    ).toBe(400);

    // Test ctx.waitUntil path on another resend after cooldown
    nowMs += 301_000;
    const waited: Promise<unknown>[] = [];
    const ctxRes = await runCallback(handlers, oauthEnv, {
      waitUntil: (p) => {
        waited.push(p);
      },
    });
    expect(ctxRes.headers.get("Location")).toContain("verification_resent=1");
    expect(waited).toHaveLength(1);
    await Promise.all(waited);
    expect(sent).toHaveLength(3);
    const latestToken = sent[2]!.token;

    // Claiming unverified account via magic_login AFTER resend still purges resent verify_email token & OAuth link
    await d1Auth.handleLogin(
      new Request(`${ORIGIN}/api/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "stored-pending@example.org", mode: "magic" }),
      }),
      oauthEnv,
    );
    const magicToken = sent[3]!.token;
    const claimRes = await d1Auth.handleVerify(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ token: magicToken, purpose: "magic_login" }),
      }),
      oauthEnv,
    );
    expect(claimRes.status).toBe(200);
    expect(
      (
        await d1Auth.handleVerify(
          new Request(`${ORIGIN}/api/auth/verify`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: ORIGIN,
              "Sec-Fetch-Site": "same-origin",
            },
            body: JSON.stringify({ token: latestToken, purpose: "verify_email" }),
          }),
          oauthEnv,
        )
      ).status,
    ).toBe(400);
    const purgedLink = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM member_oauth_identities WHERE provider_subject = ?",
    )
      .bind("x-resend-1")
      .first<{ cnt: number }>();
    expect(purgedLink?.cnt).toBe(0);

    // Unverified email-join account (Step 3, no existing OAuth link) triggers zero resend
    await d1Auth.handleJoin(
      new Request(`${ORIGIN}/api/auth/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ email: "email-join-unverified@example.org" }),
      }),
      oauthEnv,
    );
    const sentBeforeJoinCheck = sent.length;
    const step3Res = await resolveOAuthCallbackIdentity(env.DB, {
      profile: {
        provider: "x",
        subject: "x-no-link",
        username: "nolink",
        displayName: "No Link",
        email: "email-join-unverified@example.org",
        emailVerified: true,
      },
      intent: "login",
      now: now(),
    });
    expect(step3Res).toEqual({ outcome: "error", code: "verify_existing_account" });
    expect(sent.length).toBe(sentBeforeJoinCheck);
  });
});
