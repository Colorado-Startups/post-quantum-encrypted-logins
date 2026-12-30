import {
  getOAuthProvider,
  OAUTH_PROVIDERS as CANONICAL_OAUTH_PROVIDERS,
  OAUTH_PROVIDER_IDS as CANONICAL_OAUTH_PROVIDER_IDS,
} from "@colorado-startups/ai-application-connectors/registry";
import { describe, expect, it } from "vitest";

import { base64UrlToBytes, bytesToBase64Url } from "../../packages/core/pq-crypto.js";
import {
  AI_APP_PROVIDER_IDS,
  AI_COMMUNITY_PROVIDER_IDS,
  APPLE_AUDIENCE,
  buildAuthorizeUrl,
  createPkce,
  exchangeCodeAndFetchProfile,
  FEATURED_PROVIDER_IDS,
  isOAuthProviderId,
  MAX_STATE_TOKEN_BYTES,
  MICROSOFT_MSA_TENANT_ID,
  OAUTH_PROVIDER_IDS,
  OAUTH_PROVIDERS,
  PROVIDER_CONFIGS,
  sanitizeReturnPath,
  signAppleClientSecretJwt,
  signHmacStateToken,
  verifyHmacStateToken,
  verifyOidcIdToken,
  verifyPkceS256,
  type FetchLike,
} from "../../packages/oauth/index.js";

const TEST_SECRET = "unit-test-oauth-state-signing-key";

async function makeEs256Jwt(
  keyPair: CryptoKeyPair,
  kid: string,
  claims: Record<string, unknown>,
  headerOverride?: Record<string, unknown>,
): Promise<string> {
  const enc = new TextEncoder();
  const header = bytesToBase64Url(
    enc.encode(JSON.stringify(headerOverride ?? { alg: "ES256", kid, typ: "JWT" })),
  );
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

async function makeRs256Jwt(
  keyPair: CryptoKeyPair,
  kid: string,
  claims: Record<string, unknown>,
): Promise<string> {
  const enc = new TextEncoder();
  const header = bytesToBase64Url(enc.encode(JSON.stringify({ alg: "RS256", kid, typ: "JWT" })));
  const payload = bytesToBase64Url(enc.encode(JSON.stringify(claims)));
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "RSASSA-PKCS1-v1_5" },
      keyPair.privateKey,
      enc.encode(`${header}.${payload}`),
    ),
  );
  return `${header}.${payload}.${bytesToBase64Url(sig)}`;
}

function jwksFetch(jwks: { keys: JsonWebKey[] }, expectedUrl: string): FetchLike {
  return async (url) => {
    if (url !== expectedUrl) {
      return new Response("not found", { status: 404 });
    }
    return new Response(JSON.stringify(jwks), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
}

describe("oauth catalog & security primitives", () => {
  it("defines exactly 15 providers across featured (3), ai-app (5), and community (7)", () => {
    expect(OAUTH_PROVIDER_IDS).toHaveLength(15);
    expect(new Set(OAUTH_PROVIDER_IDS).size).toBe(15);
    expect(FEATURED_PROVIDER_IDS).toHaveLength(3);
    expect(AI_APP_PROVIDER_IDS).toHaveLength(5);
    expect(AI_COMMUNITY_PROVIDER_IDS).toHaveLength(7);

    const combined = [...FEATURED_PROVIDER_IDS, ...AI_APP_PROVIDER_IDS, ...AI_COMMUNITY_PROVIDER_IDS];
    expect(new Set(combined)).toEqual(new Set(OAUTH_PROVIDER_IDS));

    for (const id of OAUTH_PROVIDER_IDS) {
      expect(OAUTH_PROVIDERS[id].id).toBe(id);
      expect(PROVIDER_CONFIGS[id].id).toBe(id);
      expect(PROVIDER_CONFIGS[id].authorizeUrl.startsWith("https://")).toBe(true);
      expect(PROVIDER_CONFIGS[id].tokenUrl.startsWith("https://")).toBe(true);
    }
    expect(PROVIDER_CONFIGS.apple.responseMode).toBe("form_post");
    expect(PROVIDER_CONFIGS.apple.clientAuth).toBe("apple_client_secret_jwt");
    expect(PROVIDER_CONFIGS.apple.issuer).toBe(APPLE_AUDIENCE);
    expect(PROVIDER_CONFIGS.linkedin.pkce).toBe(false);
    expect(PROVIDER_CONFIGS.slack.pkce).toBe(false);
    expect(PROVIDER_CONFIGS.orcid.pkce).toBe(false);
    expect(isOAuthProviderId(" GITHUB ")).toBe(false);
    expect(isOAuthProviderId("GITHUB")).toBe(false);

    // Exact parity with canonical @colorado-startups/ai-application-connectors/registry
    expect(OAUTH_PROVIDER_IDS).toEqual(CANONICAL_OAUTH_PROVIDER_IDS);
    for (const entry of CANONICAL_OAUTH_PROVIDERS) {
      const id = entry.id as (typeof OAUTH_PROVIDER_IDS)[number];
      expect(OAUTH_PROVIDERS[id]).toEqual({
        id: entry.id,
        label: entry.label,
        tier: entry.tier,
        shortNote: entry.shortNote,
      });
      const cfg = PROVIDER_CONFIGS[id];
      expect(cfg.authorizeUrl).toBe(entry.authorizeUrl);
      expect(cfg.tokenUrl).toBe(entry.tokenUrl);
      expect(cfg.userinfoUrl).toBe(entry.userinfoUrl ?? undefined);
      expect(cfg.jwksUrl).toBe(entry.jwksUrl ?? undefined);
      expect(cfg.issuer).toBe(
        entry.id === "apple" ? APPLE_AUDIENCE : (entry.issuer ?? undefined),
      );
      expect(cfg.scope).toBe(entry.scope);
      expect(cfg.pkce).toBe(entry.pkce);
      expect(cfg.oidc).toBe(entry.oidc);
      expect(cfg.responseMode).toBe(entry.responseMode ?? undefined);
      expect(cfg.clientAuth).toBe(entry.clientAuth);
      expect(Object.hasOwn(cfg, "userinfoUrl")).toBe(entry.userinfoUrl !== null);
      expect(Object.hasOwn(cfg, "jwksUrl")).toBe(entry.jwksUrl !== null);
      expect(Object.hasOwn(cfg, "issuer")).toBe(entry.issuer !== null || entry.id === "apple");
      expect(Object.hasOwn(cfg, "responseMode")).toBe(entry.responseMode !== null);
    }

    // PR #47 docUrl fixes and 6 OIDC issuer/jwksUrl additions
    expect(getOAuthProvider("civitai")?.docUrl).toBe("https://developer.civitai.com/site/oauth/");
    expect(getOAuthProvider("orcid")?.docUrl).toBe("https://info.orcid.org/documentation/api-tutorials/");
    expect(PROVIDER_CONFIGS.microsoft.issuer).toBeUndefined();
    for (const [id, issuer, jwksUrl] of [
      ["huggingface", "https://huggingface.co", "https://huggingface.co/oauth/jwks"],
      ["google", "https://accounts.google.com", "https://www.googleapis.com/oauth2/v3/certs"],
      ["gitlab", "https://gitlab.com", "https://gitlab.com/oauth/discovery/keys"],
      ["linkedin", "https://www.linkedin.com/oauth", "https://www.linkedin.com/oauth/openid/jwks"],
      ["slack", "https://slack.com", "https://slack.com/openid/connect/keys"],
      ["orcid", "https://orcid.org", "https://orcid.org/oauth/jwks"],
    ] as const) {
      expect(PROVIDER_CONFIGS[id].issuer).toBe(issuer);
      expect(PROVIDER_CONFIGS[id].jwksUrl).toBe(jwksUrl);
    }
  });

  it("generates and verifies RFC 7636 PKCE S256 challenges", async () => {
    const pkce = await createPkce();
    expect(pkce.codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(await verifyPkceS256(pkce.codeVerifier, pkce.codeChallenge)).toBe(true);
    expect(await verifyPkceS256("x".repeat(43), pkce.codeChallenge)).toBe(false);
    expect(await verifyPkceS256("short", pkce.codeChallenge)).toBe(false);
  });

  it("signs and verifies compact HMAC-SHA256 state tokens with tamper and size guards", async () => {
    const token = await signHmacStateToken(TEST_SECRET, {
      v: 1,
      provider: "github",
      state: "abc",
      exp: 9999999999,
    });
    expect(token.length).toBeLessThan(MAX_STATE_TOKEN_BYTES);
    const verified = await verifyHmacStateToken<{ provider: string }>(TEST_SECRET, token);
    expect(verified?.provider).toBe("github");

    // Wrong secret
    expect(await verifyHmacStateToken("another-signing-secret-value", token)).toBeNull();

    // Tampered payload
    const [body, sig] = token.split(".");
    const tampered = `${bytesToBase64Url(new TextEncoder().encode('{"provider":"apple"}'))}.${sig}`;
    expect(await verifyHmacStateToken(TEST_SECRET, tampered)).toBeNull();

    // Prototype pollution key rejected even when validly signed
    const polluted = await signHmacStateToken(
      TEST_SECRET,
      JSON.parse('{"__proto__":{"admin":true}}'),
    );
    expect(await verifyHmacStateToken(TEST_SECRET, polluted)).toBeNull();

    // Oversized payload rejected before signing
    await expect(
      signHmacStateToken(TEST_SECRET, { pad: "a".repeat(MAX_STATE_TOKEN_BYTES + 100) }),
    ).rejects.toThrow(/byte limit/);

    expect(body).toBeTruthy();
  });

  it("signs a valid ES256 Apple client secret JWT from dynamically generated PKCS#8 P-256 key", async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const now = new Date("2026-12-25T12:00:00Z");
    const jwt = await signAppleClientSecretJwt(
      {
        clientId: "org.example.login",
        teamId: "TEAM123456",
        keyId: "KEY1234567",
        privateKey: pkcs8,
      },
      now,
    );

    const parts = jwt.split(".");
    expect(parts).toHaveLength(3);
    const [hdr, pay, sig] = parts as [string, string, string];
    const header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(hdr)!)) as Record<string, unknown>;
    const claims = JSON.parse(new TextDecoder().decode(base64UrlToBytes(pay)!)) as Record<string, unknown>;
    expect(header).toEqual({ alg: "ES256", kid: "KEY1234567", typ: "JWT" });
    expect(claims["iss"]).toBe("TEAM123456");
    expect(claims["sub"]).toBe("org.example.login");
    expect(claims["aud"]).toBe(APPLE_AUDIENCE);
    expect(claims["exp"]).toBe((claims["iat"] as number) + 300);

    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      kp.publicKey,
      base64UrlToBytes(sig)!,
      new TextEncoder().encode(`${hdr}.${pay}`),
    );
    expect(ok).toBe(true);
  });

  it("verifies RS256 and ES256 OIDC ID tokens and rejects invalid alg, iss, aud, exp, nbf, nonce, and sig", async () => {
    const now = new Date("2026-12-25T12:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);
    const jwksUrl = "https://idp.example.org/.well-known/jwks.json";

    const ecKp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const ecJwk = { ...(await crypto.subtle.exportKey("jwk", ecKp.publicKey)), kid: "ec-1", use: "sig" };

    const rsaKp = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const rsaJwk = { ...(await crypto.subtle.exportKey("jwk", rsaKp.publicKey)), kid: "rsa-1", use: "sig" };

    const fetchImpl = jwksFetch({ keys: [ecJwk, rsaJwk] }, jwksUrl);
    const baseClaims = {
      iss: "https://idp.example.org",
      aud: "client-123",
      sub: "user-42",
      nonce: "nonce-xyz",
      exp: nowSec + 300,
      nbf: nowSec - 10,
    };

    const validEs = await makeEs256Jwt(ecKp, "ec-1", baseClaims);
    const esClaims = await verifyOidcIdToken(validEs, {
      jwksUrl,
      issuer: "https://idp.example.org",
      audience: "client-123",
      nonce: "nonce-xyz",
      now,
      fetchImpl,
    });
    expect(esClaims.sub).toBe("user-42");

    const validRs = await makeRs256Jwt(rsaKp, "rsa-1", baseClaims);
    const rsClaims = await verifyOidcIdToken(validRs, {
      jwksUrl,
      issuer: "https://idp.example.org",
      audience: "client-123",
      nonce: "nonce-xyz",
      now,
      fetchImpl,
    });
    expect(rsClaims.sub).toBe("user-42");

    // alg: none & HS256 rejected
    const noneTok = `${bytesToBase64Url(new TextEncoder().encode('{"alg":"none"}'))}.${bytesToBase64Url(new TextEncoder().encode(JSON.stringify(baseClaims)))}.sig`;
    await expect(
      verifyOidcIdToken(noneTok, {
        jwksUrl,
        issuer: "https://idp.example.org",
        audience: "client-123",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/Unsupported id_token alg/);

    const hsTok = await makeEs256Jwt(ecKp, "ec-1", baseClaims, { alg: "HS256", kid: "ec-1" });
    await expect(
      verifyOidcIdToken(hsTok, {
        jwksUrl,
        issuer: "https://idp.example.org",
        audience: "client-123",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/Unsupported id_token alg/);

    // Wrong issuer, audience, nonce, expired, future nbf
    await expect(
      verifyOidcIdToken(validEs, {
        jwksUrl,
        issuer: "https://evil.example.org",
        audience: "client-123",
        nonce: "nonce-xyz",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/issuer/);

    await expect(
      verifyOidcIdToken(validEs, {
        jwksUrl,
        issuer: "https://idp.example.org",
        audience: "other-client",
        nonce: "nonce-xyz",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/audience/);

    await expect(
      verifyOidcIdToken(validEs, {
        jwksUrl,
        issuer: "https://idp.example.org",
        audience: "client-123",
        nonce: "wrong-nonce",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/nonce/);

    const expired = await makeEs256Jwt(ecKp, "ec-1", { ...baseClaims, exp: nowSec - 120 });
    await expect(
      verifyOidcIdToken(expired, {
        jwksUrl,
        issuer: "https://idp.example.org",
        audience: "client-123",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/Expired/);

    const futureNbf = await makeEs256Jwt(ecKp, "ec-1", { ...baseClaims, nbf: nowSec + 600 });
    await expect(
      verifyOidcIdToken(futureNbf, {
        jwksUrl,
        issuer: "https://idp.example.org",
        audience: "client-123",
        now,
        fetchImpl,
      }),
    ).rejects.toThrow(/not yet valid/);
  });

  it("enforces Microsoft nOAuth (tid / xms_edov) and never trusts Graph mail/UPN", async () => {
    const now = new Date("2026-12-25T12:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const jwk = { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), kid: "ms-1", use: "sig" };

    async function runMicrosoft(tid: string, extraClaims: Record<string, unknown>) {
      const idToken = await makeEs256Jwt(kp, "ms-1", {
        iss: `https://login.microsoftonline.com/${tid}/v2.0`,
        aud: "ms-client",
        sub: "ms-sub-1",
        nonce: "n1",
        exp: nowSec + 300,
        tid,
        email: "alice@example.org",
        ...extraClaims,
      });
      const fetchImpl: FetchLike = async (url) => {
        if (url === PROVIDER_CONFIGS.microsoft.tokenUrl) {
          return new Response(JSON.stringify({ access_token: "ephemeral-ms", id_token: idToken }));
        }
        if (url === PROVIDER_CONFIGS.microsoft.userinfoUrl) {
          return new Response(
            JSON.stringify({
              id: "ms-oid-1",
              displayName: "Alice",
              mail: "spoofed@victim.org",
              userPrincipalName: "spoofed@victim.org",
            }),
          );
        }
        if (url === PROVIDER_CONFIGS.microsoft.jwksUrl) {
          return new Response(JSON.stringify({ keys: [jwk] }));
        }
        return new Response("nf", { status: 404 });
      };
      return exchangeCodeAndFetchProfile(
        "microsoft",
        { clientId: "ms-client", clientSecret: "ms-sec" },
        {
          code: "c1",
          redirectUri: "https://auth.example.org/api/auth/oauth/microsoft/callback",
          codeVerifier: "v".repeat(43),
          nonce: "n1",
          now,
          fetchImpl,
        },
      );
    }

    // Enterprise tenant without xms_edov MUST remain unverified (nOAuth defense).
    const untrusted = await runMicrosoft("11111111-2222-3333-4444-555555555555", {});
    expect(untrusted.email).toBe("alice@example.org");
    expect(untrusted.emailVerified).toBe(false);

    // Enterprise tenant WITH xms_edov=true is trusted.
    const verifiedDomain = await runMicrosoft("11111111-2222-3333-4444-555555555555", {
      xms_edov: true,
    });
    expect(verifiedDomain.email).toBe("alice@example.org");
    expect(verifiedDomain.emailVerified).toBe(true);

    // Personal MSA tenant is trusted.
    const msa = await runMicrosoft(MICROSOFT_MSA_TENANT_ID, {});
    expect(msa.email).toBe("alice@example.org");
    expect(msa.emailVerified).toBe(true);
  });

  it("handles provider-specific quirks across GitHub, X, Kaggle, Discord, Slack, and Apple", async () => {
    const now = new Date("2026-12-25T12:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);

    // Build authorize URL checks
    const appleUrl = new URL(
      buildAuthorizeUrl(
        "apple",
        { clientId: "org.example.web" },
        {
          redirectUri: "https://auth.example.org/api/auth/oauth/apple/callback",
          state: "st1",
          codeChallenge: "ch1",
          nonce: "nn1",
        },
      ),
    );
    expect(appleUrl.searchParams.get("response_mode")).toBe("form_post");
    expect(appleUrl.searchParams.get("code_challenge_method")).toBe("S256");

    const linkedinUrl = new URL(
      buildAuthorizeUrl(
        "linkedin",
        { clientId: "li-id", clientSecret: "li-sec" },
        {
          redirectUri: "https://auth.example.org/api/auth/oauth/linkedin/callback",
          state: "st1",
          codeChallenge: "ch1",
          nonce: "nn1",
        },
      ),
    );
    expect(linkedinUrl.searchParams.get("code_challenge")).toBeNull();

    // GitHub prefers primary verified email from /user/emails
    const gh = await exchangeCodeAndFetchProfile(
      "github",
      { clientId: "gh-id", clientSecret: "gh-sec" },
      {
        code: "c1",
        redirectUri: "https://auth.example.org/api/auth/oauth/github/callback",
        codeVerifier: "v".repeat(43),
        nonce: "n1",
        fetchImpl: async (url) => {
          if (url === PROVIDER_CONFIGS.github.tokenUrl) {
            return new Response(JSON.stringify({ access_token: "ephemeral-gh" }));
          }
          if (url === PROVIDER_CONFIGS.github.userinfoUrl) {
            return new Response(JSON.stringify({ id: 99, login: "octo", name: "Octo Cat" }));
          }
          if (url === "https://api.github.com/user/emails") {
            return new Response(
              JSON.stringify([
                { email: "unverified@example.org", primary: false, verified: false },
                { email: "primary@example.org", primary: true, verified: true },
              ]),
            );
          }
          return new Response("nf", { status: 404 });
        },
      },
    );
    expect(gh).toMatchObject({
      provider: "github",
      subject: "99",
      email: "primary@example.org",
      emailVerified: true,
      username: "octo",
    });

    // X omits email
    const xProfile = await exchangeCodeAndFetchProfile(
      "x",
      { clientId: "x-id", clientSecret: "x-sec" },
      {
        code: "c1",
        redirectUri: "https://auth.example.org/api/auth/oauth/x/callback",
        codeVerifier: "v".repeat(43),
        nonce: "n1",
        fetchImpl: async (url) => {
          if (url === PROVIDER_CONFIGS.x.tokenUrl) {
            return new Response(JSON.stringify({ access_token: "ephemeral-x" }));
          }
          return new Response(JSON.stringify({ data: { id: "x-1", name: "Ada", username: "ada" } }));
        },
      },
    );
    expect(xProfile).toMatchObject({
      provider: "x",
      subject: "x-1",
      email: null,
      emailVerified: false,
    });

    // Kaggle returns user directly in token response
    const kaggle = await exchangeCodeAndFetchProfile(
      "kaggle",
      { clientId: "kg-id" },
      {
        code: "c1",
        redirectUri: "https://auth.example.org/api/auth/oauth/kaggle/callback",
        codeVerifier: "v".repeat(43),
        nonce: "n1",
        fetchImpl: async () =>
          new Response(JSON.stringify({ user_id: 777, username: "kaggler" })),
      },
    );
    expect(kaggle).toMatchObject({
      provider: "kaggle",
      subject: "777",
      username: "kaggler",
      email: null,
      emailVerified: false,
    });

    // Slack ok=false throws
    await expect(
      exchangeCodeAndFetchProfile(
        "slack",
        { clientId: "sl-id", clientSecret: "sl-sec" },
        {
          code: "c1",
          redirectUri: "https://auth.example.org/api/auth/oauth/slack/callback",
          codeVerifier: "v".repeat(43),
          nonce: "n1",
          fetchImpl: async () => new Response(JSON.stringify({ ok: false })),
        },
      ),
    ).rejects.toThrow(/ok=false/);

    // Apple form_post user JSON name extraction + ES256 ID token
    const appleKey = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const applePkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", appleKey.privateKey));
    const appleJwk = {
      ...(await crypto.subtle.exportKey("jwk", appleKey.publicKey)),
      kid: "ap-1",
      use: "sig",
    };
    const appleIdToken = await makeEs256Jwt(appleKey, "ap-1", {
      iss: APPLE_AUDIENCE,
      aud: "org.example.web",
      sub: "apple-sub-1",
      email: "builder@icloud.com",
      email_verified: "true",
      nonce: "ap-nonce",
      exp: nowSec + 300,
    });
    const apple = await exchangeCodeAndFetchProfile(
      "apple",
      {
        clientId: "org.example.web",
        appleTeamId: "TEAM123456",
        appleKeyId: "KEY1234567",
        applePrivateKey: applePkcs8,
      },
      {
        code: "c1",
        redirectUri: "https://auth.example.org/api/auth/oauth/apple/callback",
        codeVerifier: "v".repeat(43),
        nonce: "ap-nonce",
        appleUserJson: JSON.stringify({ name: { firstName: "Grace", lastName: "Hopper" } }),
        now,
        fetchImpl: async (url) => {
          if (url === PROVIDER_CONFIGS.apple.tokenUrl) {
            return new Response(JSON.stringify({ id_token: appleIdToken }));
          }
          return new Response(JSON.stringify({ keys: [appleJwk] }));
        },
      },
    );
    expect(apple).toMatchObject({
      provider: "apple",
      subject: "apple-sub-1",
      email: "builder@icloud.com",
      emailVerified: true,
      displayName: "Grace Hopper",
    });

    // Discord verified boolean
    const discord = await exchangeCodeAndFetchProfile(
      "discord",
      { clientId: "dc-id", clientSecret: "dc-sec" },
      {
        code: "c1",
        redirectUri: "https://auth.example.org/api/auth/oauth/discord/callback",
        codeVerifier: "v".repeat(43),
        nonce: "n1",
        fetchImpl: async (url) => {
          if (url === PROVIDER_CONFIGS.discord.tokenUrl) {
            return new Response(JSON.stringify({ access_token: "ephemeral-dc" }));
          }
          return new Response(
            JSON.stringify({
              id: "dc-1",
              username: "dev",
              global_name: "Dev Builder",
              email: "dev@example.org",
              verified: false,
            }),
          );
        },
      },
    );
    expect(discord.emailVerified).toBe(false);
  });

  it("blocks open redirects in sanitizeReturnPath", () => {
    expect(sanitizeReturnPath("/account/?tab=security")).toBe("/account/?tab=security");
    expect(sanitizeReturnPath("https://evil.example/")).toBeNull();
    expect(sanitizeReturnPath("//evil.example/path")).toBeNull();
    expect(sanitizeReturnPath("/..//evil.com")).toBeNull();
    expect(sanitizeReturnPath("/.//evil.com")).toBeNull();
    expect(sanitizeReturnPath("/./..//evil.com")).toBeNull();
    expect(sanitizeReturnPath("/a/..//evil.com")).toBeNull();
    expect(sanitizeReturnPath("/\\evil.example")).toBeNull();
    expect(sanitizeReturnPath("javascript:alert(1)")).toBeNull();
    expect(sanitizeReturnPath("/ok\r\nSet-Cookie: bad=1")).toBeNull();
    expect(sanitizeReturnPath(`/${"a".repeat(1025)}`)).toBeNull();
  });
});
