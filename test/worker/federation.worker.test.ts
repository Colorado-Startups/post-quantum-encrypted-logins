import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import {
  createD1AuthHandlers,
  createMemoryRateLimiter,
  createMemberSession,
  type AuthEmailDispatch,
  type D1AuthEnv,
} from "../../packages/cloudflare-d1/index.js";
import { generateMlDsa65KeyPair } from "../../packages/core/index.js";
import {
  VERIFIED_SESSION_HEADER,
  createFederationIdpHandlers,
  createFederationSigningKeyring,
  createRemoteJwksVerifier,
  requireVerifiedMember,
  toDualVerifyKeyring,
  type FederationJwksDocument,
} from "../../packages/federation/index.js";
import { createPkce } from "../../packages/oauth/index.js";
import { defineFederationSuite } from "../shared/federation-suite.js";

const ISSUER = "https://auth.example.org";
const COMPANION_ORIGIN = "https://companion.example.org";
const TEST_PEPPER = "worker-federation-pepper";

defineFederationSuite("workerd");

function postJson(path: string, body: unknown, cookie?: string): Request {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: ISSUER,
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

async function createVerifiedMember(
  email: string,
  d1Env: D1AuthEnv,
  displayName?: string,
): Promise<{ cookie: string; memberId: string }> {
  const sent: AuthEmailDispatch[] = [];
  const auth = createD1AuthHandlers({
    onSendAuthEmail: (d) => {
      sent.push(d);
    },
  });
  await auth.handleJoin(
    postJson("/api/auth/join", { email, ...(displayName ? { display_name: displayName } : {}) }),
    d1Env,
  );
  const res = await auth.handleVerify(postJson("/api/auth/verify", { token: sent[0]!.token }), d1Env);
  const data = (await res.json()) as { member: { id: string } };
  return { cookie: getCookie(res, "cs_session"), memberId: data.member.id };
}

describe("federation IdP & companion end-to-end (workerd + D1)", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM federation_auth_codes"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM community_members"),
    ]);
  });

  it("issues X-CS-Verified-Session v2 assertions and verifies on companion via JWKS with rotation", async () => {
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const { cookie, memberId } = await createVerifiedMember("fed-user@example.org", d1Env, "Grace Hopper");

    const kp1 = await generateMlDsa65KeyPair(true);
    const kp2 = await generateMlDsa65KeyPair(true);

    let idp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring: createFederationSigningKeyring({
        active: { kid: "idp-k1", privateKey: kp1.privateKey, publicKey: kp1.publicKey },
      }),
      allowedAudiences: [COMPANION_ORIGIN],
    });

    // Reject disallowed audience
    const badAudRes = await idp.handleIssueAssertion(
      postJson("/api/federation/assertion", { audience: "https://untrusted.example.org" }, cookie),
      d1Env,
    );
    expect(badAudRes.status).toBe(403);

    // Reject cross-site CSRF
    const csrfRes = await idp.handleIssueAssertion(
      new Request(`${ISSUER}/api/federation/assertion`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://evil.example.org",
          "Sec-Fetch-Site": "cross-site",
          Cookie: cookie,
        },
        body: JSON.stringify({ audience: COMPANION_ORIGIN }),
      }),
      d1Env,
    );
    expect(csrfRes.status).toBe(403);

    // Issue valid assertion
    const issueRes = await idp.handleIssueAssertion(
      postJson(
        "/api/federation/assertion",
        {
          audience: COMPANION_ORIGIN,
          include_email: true,
          include_profile: true,
          scopes: ["openid", "email", "profile"],
        },
        cookie,
      ),
      d1Env,
    );
    expect(issueRes.status).toBe(200);
    const issuedHeader = issueRes.headers.get(VERIFIED_SESSION_HEADER);
    const issuedBody = (await issueRes.json()) as {
      token: string;
      version: string;
      algorithm: string;
      kid: string;
      sub: string;
    };
    expect(issuedHeader).toBe(issuedBody.token);
    expect(issuedBody.version).toBe("v2");
    expect(issuedBody.algorithm).toBe("ML-DSA-65");
    expect(issuedBody.kid).toBe("idp-k1");
    expect(issuedBody.sub).toBe(memberId);

    // Companion verifies exclusively via JWKS (zero D1 access)
    let clockMs = Date.now();
    const companionVerifier = createRemoteJwksVerifier({
      jwksUrl: `${ISSUER}/.well-known/jwks.json`,
      minRefreshIntervalMs: 10_000,
      nowMs: () => clockMs,
      fetchImpl: async () => await idp.handleJwks(),
    });

    const v1 = await companionVerifier.verifyRequest(
      new Request(`${COMPANION_ORIGIN}/dashboard`, {
        headers: { [VERIFIED_SESSION_HEADER]: issuedBody.token },
      }),
      { expectedIss: ISSUER, expectedAud: COMPANION_ORIGIN },
    );
    expect(v1.ok).toBe(true);
    if (v1.ok) {
      expect(v1.claims.sub).toBe(memberId);
      expect(v1.claims.email).toBe("fed-user@example.org");
      expect(v1.claims.displayName).toBe("Grace Hopper");
      expect(v1.claims.emailVerified).toBe(true);
    }

    // Rotate IdP to idp-k2 (overlapping idp-k1) and verify auto-refresh on UNKNOWN_KID
    idp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring: createFederationSigningKeyring({
        active: { kid: "idp-k2", privateKey: kp2.privateKey, publicKey: kp2.publicKey },
        previousKeys: [{ kid: "idp-k1", publicKey: kp1.publicKey }],
      }),
      allowedAudiences: [COMPANION_ORIGIN],
    });

    const issueRes2 = await idp.handleIssueAssertion(
      postJson("/api/federation/assertion", { audience: COMPANION_ORIGIN }, cookie),
      d1Env,
    );
    const issued2 = (await issueRes2.json()) as { token: string; kid: string };
    expect(issued2.kid).toBe("idp-k2");

    clockMs += 15_000;
    const v2 = await companionVerifier.verifyAssertion(issued2.token, {
      expectedIss: ISSUER,
      expectedAud: COMPANION_ORIGIN,
    });
    expect(v2.ok).toBe(true);
    if (v2.ok) expect(v2.kid).toBe("idp-k2");

    // Verify published JWKS has zero private fields
    const jwksDoc = (await (await idp.handleJwks()).json()) as FederationJwksDocument;
    expect(jwksDoc.keys.map((k) => k.kid)).toEqual(["idp-k2", "idp-k1"]);
    for (const k of jwksDoc.keys) {
      expect("priv" in k).toBe(false);
      expect("d" in k).toBe(false);
    }
  });

  it("completes full minimal OIDC federation flow (ML-DSA-65 + ES256) with atomic single-use codes and /userinfo", async () => {
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const { cookie, memberId } = await createVerifiedMember("oidc-member@example.org", d1Env, "Alan Turing");

    const pq = await generateMlDsa65KeyPair(true);
    const ec = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const keyring = createFederationSigningKeyring({
      active: { kid: "oidc-pq-1", privateKey: pq.privateKey, publicKey: pq.publicKey },
    });

    // Reject ES256 client whose signing kid is absent from es256VerifyKeys
    expect(() =>
      createFederationIdpHandlers({
        issuer: ISSUER,
        keyring,
        es256SigningKey: { kid: "oidc-ec-1", privateKey: ec.privateKey },
        es256VerifyKeys: [],
        allowedAudiences: [COMPANION_ORIGIN],
        clients: [
          {
            clientId: "companion-ec",
            redirectUris: [`${COMPANION_ORIGIN}/ec/callback`],
            idTokenAlg: "ES256",
          },
        ],
      }),
    ).toThrow(/es256VerifyKeys/);

    const idp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring,
      es256SigningKey: { kid: "oidc-ec-1", privateKey: ec.privateKey },
      es256VerifyKeys: [{ kid: "oidc-ec-1", publicKey: ec.publicKey }],
      allowedAudiences: [COMPANION_ORIGIN],
      clients: [
        {
          clientId: "companion-pq",
          redirectUris: [`${COMPANION_ORIGIN}/oidc/callback`, "http://127.0.0.1/callback"],
          idTokenAlg: "ML-DSA-65",
        },
        {
          clientId: "companion-ec",
          redirectUris: [`${COMPANION_ORIGIN}/ec/callback`],
          idTokenAlg: "ES256",
        },
      ],
    });

    // Discovery
    const disc = (await idp.handleOpenIdConfiguration().json()) as {
      issuer: string;
      jwks_uri: string;
      id_token_signing_alg_values_supported: string[];
      code_challenge_methods_supported: string[];
    };
    expect(disc.issuer).toBe(ISSUER);
    expect(disc.jwks_uri).toBe(`${ISSUER}/.well-known/jwks.json`);
    expect(disc.id_token_signing_alg_values_supported).toEqual(["ML-DSA-65", "ES256"]);
    expect(disc.code_challenge_methods_supported).toEqual(["S256"]);

    const companionVerifier = createRemoteJwksVerifier({
      jwksUrl: `${ISSUER}/.well-known/jwks.json`,
      fetchImpl: async () => await idp.handleJwks(),
    });

    // 1) ML-DSA-65 flow with RFC 8252 ephemeral loopback port
    const pkce1 = await createPkce();
    const authRes1 = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          response_type: "code",
          client_id: "companion-pq",
          redirect_uri: "http://127.0.0.1:54321/callback",
          code_challenge: pkce1.codeChallenge,
          code_challenge_method: "S256",
          scope: "openid email profile",
          state: "st-pq",
          nonce: "nonce-pq",
        },
        cookie,
      ),
      d1Env,
    );
    expect(authRes1.status).toBe(200);
    const authBody1 = (await authRes1.json()) as { code: string; state: string };
    expect(authBody1.state).toBe("st-pq");

    // Token exchange via application/x-www-form-urlencoded
    const tokenRes1 = await idp.handleToken(
      new Request(`${ISSUER}/api/federation/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: "companion-pq",
          code: authBody1.code,
          redirect_uri: "http://127.0.0.1:54321/callback",
          code_verifier: pkce1.codeVerifier,
        }).toString(),
      }),
      d1Env,
    );
    expect(tokenRes1.status).toBe(200);
    const tok1 = (await tokenRes1.json()) as {
      access_token: string;
      id_token: string;
      token_type: string;
      scope: string;
    };
    expect(tok1.token_type).toBe("Bearer");

    const idv1 = await companionVerifier.verifyIdToken(tok1.id_token, {
      expectedIss: ISSUER,
      expectedAud: "companion-pq",
      expectedNonce: "nonce-pq",
      allowedAlgs: ["ML-DSA-65"],
    });
    expect(idv1.ok).toBe(true);
    if (idv1.ok) {
      expect(idv1.alg).toBe("ML-DSA-65");
      expect(idv1.claims.sub).toBe(memberId);
      expect(idv1.claims.email).toBe("oidc-member@example.org");
      expect(idv1.claims.name).toBe("Alan Turing");
    }

    // Replaying the consumed authorization code MUST fail
    const replayRes = await idp.handleToken(
      postJson("/api/federation/token", {
        grant_type: "authorization_code",
        client_id: "companion-pq",
        code: authBody1.code,
        redirect_uri: "http://127.0.0.1:54321/callback",
        code_verifier: pkce1.codeVerifier,
      }),
      d1Env,
    );
    expect(replayRes.status).toBe(400);

    // Wrong code_verifier burns the code atomically
    const pkceBad = await createPkce();
    const authResBad = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          client_id: "companion-pq",
          redirect_uri: `${COMPANION_ORIGIN}/oidc/callback`,
          code_challenge: pkceBad.codeChallenge,
          code_challenge_method: "S256",
          scope: "openid",
        },
        cookie,
      ),
      d1Env,
    );
    const badCode = ((await authResBad.json()) as { code: string }).code;
    const wrongVerifierRes = await idp.handleToken(
      postJson("/api/federation/token", {
        grant_type: "authorization_code",
        client_id: "companion-pq",
        code: badCode,
        redirect_uri: `${COMPANION_ORIGIN}/oidc/callback`,
        code_verifier: "wrong-verifier-".padEnd(43, "a"),
      }),
      d1Env,
    );
    expect(wrongVerifierRes.status).toBe(400);
    // Retrying with the RIGHT verifier after burn must still fail
    const afterBurnRes = await idp.handleToken(
      postJson("/api/federation/token", {
        grant_type: "authorization_code",
        client_id: "companion-pq",
        code: badCode,
        redirect_uri: `${COMPANION_ORIGIN}/oidc/callback`,
        code_verifier: pkceBad.codeVerifier,
      }),
      d1Env,
    );
    expect(afterBurnRes.status).toBe(400);

    // 2) ES256 client flow with minimal scope (`openid` only -> /userinfo omits email & name)
    const pkce2 = await createPkce();
    const authRes2 = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          client_id: "companion-ec",
          redirect_uri: `${COMPANION_ORIGIN}/ec/callback`,
          code_challenge: pkce2.codeChallenge,
          code_challenge_method: "S256",
          scope: "openid",
          nonce: "nonce-ec",
        },
        cookie,
      ),
      d1Env,
    );
    const ecCode = ((await authRes2.json()) as { code: string }).code;
    const tokRes2 = await idp.handleToken(
      postJson("/api/federation/token", {
        grant_type: "authorization_code",
        client_id: "companion-ec",
        code: ecCode,
        redirect_uri: `${COMPANION_ORIGIN}/ec/callback`,
        code_verifier: pkce2.codeVerifier,
      }),
      d1Env,
    );
    const tok2 = (await tokRes2.json()) as { access_token: string; id_token: string };
    const idv2 = await companionVerifier.verifyIdToken(tok2.id_token, {
      expectedIss: ISSUER,
      expectedAud: "companion-ec",
      expectedNonce: "nonce-ec",
      allowedAlgs: ["ES256"],
    });
    expect(idv2.ok).toBe(true);
    if (idv2.ok) expect(idv2.alg).toBe("ES256");

    // /userinfo with full scope vs openid-only
    const uiFull = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { Authorization: `Bearer ${tok1.access_token}` },
      }),
      d1Env,
    );
    expect(uiFull.status).toBe(200);
    expect(await uiFull.json()).toEqual({
      sub: memberId,
      email: "oidc-member@example.org",
      email_verified: true,
      name: "Alan Turing",
    });

    const uiMin = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { [VERIFIED_SESSION_HEADER]: tok2.access_token },
      }),
      d1Env,
    );
    expect(uiMin.status).toBe(200);
    expect(await uiMin.json()).toEqual({ sub: memberId });

    // Deleted member loses /userinfo access immediately
    await env.DB.prepare("DELETE FROM community_members WHERE id = ?").bind(memberId).run();
    const uiDeleted = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { Authorization: `Bearer ${tok1.access_token}` },
      }),
      d1Env,
    );
    expect(uiDeleted.status).toBe(401);
    expect(uiDeleted.headers.get("WWW-Authenticate")).toContain("invalid_token");

    // /userinfo enforces rate limiting
    const limitedEnv: D1AuthEnv = {
      ...d1Env,
      AUTH_RATE_LIMIT: createMemoryRateLimiter({ limit: 0, windowMs: 60_000 }),
    };
    const uiLimited = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { Authorization: `Bearer ${tok1.access_token}` },
      }),
      limitedEnv,
    );
    expect(uiLimited.status).toBe(429);
  });

  it("keeps founders_waitlist strictly isolated during assertion and OIDC federation flows", async () => {
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS founders_waitlist (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, status TEXT NOT NULL)",
    ).run();
    await env.DB.prepare("DELETE FROM founders_waitlist").run();
    await env.DB.prepare(
      "INSERT INTO founders_waitlist (id, email, status) VALUES (?, ?, ?)",
    )
      .bind("fw_isolated_1", "founder-only@example.org", "waitlisted")
      .run();

    const { cookie } = await createVerifiedMember("community-member@example.org", d1Env);
    const kp = await generateMlDsa65KeyPair(true);
    const keyring = createFederationSigningKeyring({
      active: { kid: "iso-k1", privateKey: kp.privateKey, publicKey: kp.publicKey },
    });
    const idp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring,
      allowedAudiences: [COMPANION_ORIGIN],
    });

    const res = await idp.handleIssueAssertion(
      postJson("/api/federation/assertion", { audience: COMPANION_ORIGIN }, cookie),
      d1Env,
    );
    expect(res.status).toBe(200);
    const { token } = (await res.json()) as { token: string };

    // Companion verification against isolated sub rejects with SUBJECT_MISMATCH
    const mw = await requireVerifiedMember(
      new Request(`${COMPANION_ORIGIN}/api/me`, {
        headers: { [VERIFIED_SESSION_HEADER]: token },
      }),
      toDualVerifyKeyring(keyring),
      {
        expectedIss: ISSUER,
        expectedAud: COMPANION_ORIGIN,
        expectedSub: "fw_isolated_1",
      },
    );
    expect(mw.ok).toBe(false);
    if (!mw.ok) expect(mw.code).toBe("SUBJECT_MISMATCH");

    // founders_waitlist remains untouched
    const rows = await env.DB.prepare("SELECT id, email, status FROM founders_waitlist").all<{
      id: string;
      email: string;
      status: string;
    }>();
    expect(rows.results).toEqual([
      { id: "fw_isolated_1", email: "founder-only@example.org", status: "waitlisted" },
    ]);
  });

  it("handles trailing-slash issuer, session auth_time, per-client unverified email, 17+ audiences, and >32 scopes", async () => {
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const slashIssuer = "https://auth.example.org/";
    const loginTime = new Date("2026-12-25T09:00:00Z");
    const authorizeTime = new Date("2026-12-25T15:00:00Z");

    const { memberId } = await createVerifiedMember("timing@example.org", d1Env, "Tim Berners-Lee");
    const oldSession = await createMemberSession(env.DB, memberId, loginTime, 86_400);
    const oldCookie = `cs_session=${oldSession.token}`;

    // Also create an unverified member directly in community_members with a session
    await env.DB.prepare(
      "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
    )
      .bind("unv_member_1", "unverified@example.org", loginTime.toISOString(), loginTime.toISOString())
      .run();
    const unvSession = await createMemberSession(env.DB, "unv_member_1", loginTime, 86_400);
    const unvCookie = `cs_session=${unvSession.token}`;

    const kp = await generateMlDsa65KeyPair(true);
    const { privateKey: pKey, publicKey: pubKey } = kp;
    const keyring = createFederationSigningKeyring({
      active: { kid: "edge-k1", privateKey: pKey, publicKey: pubKey },
    });
    const extraScopes = Array.from({ length: 34 }, (_, i) => `app:s${i}`);
    const manyClients = Array.from({ length: 17 }, (_, i) => ({
      clientId: `many-client-${i}`,
      redirectUris: [`https://c${i}.example.org/cb`],
    }));

    const idp = createFederationIdpHandlers({
      issuer: slashIssuer,
      keyring,
      allowedAudiences: [COMPANION_ORIGIN],
      scopesSupported: ["openid", "email", "profile", ...extraScopes],
      now: () => authorizeTime,
      clients: [
        ...manyClients,
        {
          clientId: "unv-allowed-client",
          redirectUris: [`${COMPANION_ORIGIN}/unv/cb`],
          requireEmailVerified: false,
        },
        {
          clientId: "default-strict-client",
          redirectUris: [`${COMPANION_ORIGIN}/strict/cb`],
        },
      ],
    });

    // 1) Trailing-slash issuer preserved verbatim; endpoint URLs avoid double slash
    const disc = (await idp.handleOpenIdConfiguration().json()) as {
      issuer: string;
      authorization_endpoint: string;
      jwks_uri: string;
    };
    expect(disc.issuer).toBe(slashIssuer);
    expect(disc.authorization_endpoint).toBe("https://auth.example.org/api/federation/authorize");
    expect(disc.jwks_uri).toBe("https://auth.example.org/.well-known/jwks.json");

    // 2) >32 scopes rejected with 400 invalid_scope on /assertion and /authorize
    const tooManyAssert = await idp.handleIssueAssertion(
      postJson(
        "/api/federation/assertion",
        { audience: COMPANION_ORIGIN, scopes: extraScopes },
        oldCookie,
      ),
      d1Env,
    );
    expect(tooManyAssert.status).toBe(400);

    const pkceBig = await createPkce();
    const tooManyAuth = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          client_id: "many-client-0",
          redirect_uri: "https://c0.example.org/cb",
          code_challenge: pkceBig.codeChallenge,
          code_challenge_method: "S256",
          scope: ["openid", ...extraScopes].join(" "),
        },
        oldCookie,
      ),
      d1Env,
    );
    expect(tooManyAuth.status).toBe(400);

    // 3) auth_time reflects session creation time (09:00), not authorize time (15:00); 17+ audiences work on /userinfo
    const pkceMany = await createPkce();
    const authMany = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          client_id: "many-client-0",
          redirect_uri: "https://c0.example.org/cb",
          code_challenge: pkceMany.codeChallenge,
          code_challenge_method: "S256",
          scope: "openid email",
        },
        oldCookie,
      ),
      d1Env,
    );
    expect(authMany.status).toBe(200);
    const codeMany = ((await authMany.json()) as { code: string }).code;
    const tokMany = (await (
      await idp.handleToken(
        postJson("/api/federation/token", {
          grant_type: "authorization_code",
          client_id: "many-client-0",
          code: codeMany,
          redirect_uri: "https://c0.example.org/cb",
          code_verifier: pkceMany.codeVerifier,
        }),
        d1Env,
      )
    ).json()) as { access_token: string; id_token: string };

    const verifier = createRemoteJwksVerifier({
      jwksUrl: "https://auth.example.org/.well-known/jwks.json",
      fetchImpl: async () => await idp.handleJwks(),
    });
    const idv = await verifier.verifyIdToken(tokMany.id_token, {
      expectedIss: slashIssuer,
      expectedAud: "many-client-0",
      nowSeconds: Math.floor(authorizeTime.getTime() / 1000),
    });
    expect(idv.ok).toBe(true);
    if (idv.ok) {
      expect(idv.claims.iss).toBe(slashIssuer);
      expect(idv.claims.auth_time).toBe(Math.floor(loginTime.getTime() / 1000));
    }

    const uiMany = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { Authorization: `Bearer ${tokMany.access_token}` },
      }),
      d1Env,
    );
    expect(uiMany.status).toBe(200);

    // 4) Unverified member works end-to-end for requireEmailVerified: false client, rejected for default client
    const pkceUnv = await createPkce();
    const authStrict = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          client_id: "default-strict-client",
          redirect_uri: `${COMPANION_ORIGIN}/strict/cb`,
          code_challenge: pkceUnv.codeChallenge,
          code_challenge_method: "S256",
          scope: "openid email",
        },
        unvCookie,
      ),
      d1Env,
    );
    expect(authStrict.status).toBe(403);

    const authUnv = await idp.handleAuthorize(
      postJson(
        "/api/federation/authorize",
        {
          client_id: "unv-allowed-client",
          redirect_uri: `${COMPANION_ORIGIN}/unv/cb`,
          code_challenge: pkceUnv.codeChallenge,
          code_challenge_method: "S256",
          scope: "openid email",
        },
        unvCookie,
      ),
      d1Env,
    );
    expect(authUnv.status).toBe(200);
    const codeUnv = ((await authUnv.json()) as { code: string }).code;
    const tokUnvRes = await idp.handleToken(
      postJson("/api/federation/token", {
        grant_type: "authorization_code",
        client_id: "unv-allowed-client",
        code: codeUnv,
        redirect_uri: `${COMPANION_ORIGIN}/unv/cb`,
        code_verifier: pkceUnv.codeVerifier,
      }),
      d1Env,
    );
    expect(tokUnvRes.status).toBe(200);
    const tokUnv = (await tokUnvRes.json()) as { access_token: string };
    const uiUnv = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { Authorization: `Bearer ${tokUnv.access_token}` },
      }),
      d1Env,
    );
    expect(uiUnv.status).toBe(200);
    expect(await uiUnv.json()).toEqual({
      sub: "unv_member_1",
      email: "unverified@example.org",
      email_verified: false,
    });
  });

  it("supports browser GET /authorize, login redirect, consent modes, and 302 callback redirect (PQ-15)", async () => {
    const d1Env: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };
    const { cookie, memberId } = await createVerifiedMember(
      "fed-browser@example.org",
      d1Env,
      "Ada Lovelace",
    );
    const now = new Date();
    await env.DB.prepare(
      "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
    )
      .bind("unv_fed_browser", "unv-browser@example.org", now.toISOString(), now.toISOString())
      .run();
    const unvSession = await createMemberSession(env.DB, "unv_fed_browser", now, 86_400);
    const unvCookie = `cs_session=${unvSession.token}`;

    const pq = await generateMlDsa65KeyPair(true);
    const keyring = createFederationSigningKeyring({
      active: { kid: "browser-pq-1", privateKey: pq.privateKey, publicKey: pq.publicKey },
    });
    const clientCallback = "http://127.0.0.1:54399/callback";
    const idp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring,
      allowedAudiences: [COMPANION_ORIGIN],
      clients: [
        {
          clientId: "companion-browser",
          redirectUris: [`${COMPANION_ORIGIN}/oidc/callback`, "http://127.0.0.1/callback"],
          idTokenAlg: "ML-DSA-65",
        },
      ],
    });

    const pkce = await createPkce();
    const validParams = new URLSearchParams({
      response_type: "code",
      client_id: "companion-browser",
      redirect_uri: clientCallback,
      code_challenge: pkce.codeChallenge,
      code_challenge_method: "S256",
      scope: "openid email profile",
      state: "fed-st-1",
      nonce: "fed-nonce-1",
    });

    // Invalid client_id or redirect_uri returns inline 400 without redirecting
    const badClient = await idp.handleAuthorizeGet(
      new Request(
        `${ISSUER}/api/federation/authorize?response_type=code&client_id=nope&redirect_uri=${encodeURIComponent(clientCallback)}`,
      ),
      d1Env,
    );
    expect(badClient.status).toBe(400);
    expect(badClient.headers.get("Location")).toBeNull();

    const badRedirect = await idp.handleAuthorizeGet(
      new Request(
        `${ISSUER}/api/federation/authorize?response_type=code&client_id=companion-browser&redirect_uri=${encodeURIComponent("https://evil.example/cb")}&code_challenge=${pkce.codeChallenge}&code_challenge_method=S256&scope=openid`,
      ),
      d1Env,
    );
    expect(badRedirect.status).toBe(400);
    expect(badRedirect.headers.get("Location")).toBeNull();

    // Unauthenticated GET /authorize redirects 302 to /login?next=...
    const unauthGet = await idp.handleAuthorizeGet(
      new Request(`${ISSUER}/api/federation/authorize?${validParams.toString()}`),
      d1Env,
    );
    expect(unauthGet.status).toBe(302);
    const loginLoc = new URL(unauthGet.headers.get("Location")!, ISSUER);
    expect(loginLoc.pathname).toBe("/login");
    expect(loginLoc.searchParams.get("next")).toContain("/api/federation/authorize?");

    // Unverified email on strict client returns inline 403 without redirecting
    const unvGet = await idp.handleAuthorizeGet(
      new Request(`${ISSUER}/api/federation/authorize?${validParams.toString()}`, {
        headers: { Cookie: unvCookie },
      }),
      d1Env,
    );
    expect(unvGet.status).toBe(403);
    expect(unvGet.headers.get("Location")).toBeNull();

    // Authenticated GET /authorize renders CSP-hardened consent HTML
    const consentGet = await idp.handleAuthorizeGet(
      new Request(`${ISSUER}/api/federation/authorize?${validParams.toString()}`, {
        headers: { Cookie: cookie, Accept: "text/html" },
      }),
      d1Env,
    );
    expect(consentGet.status).toBe(200);
    expect(consentGet.headers.get("Cache-Control")).toBe("no-store");
    expect(consentGet.headers.get("Referrer-Policy")).toBe("same-origin");
    expect(consentGet.headers.get("Content-Security-Policy")).toContain(
      "form-action 'self' http://127.0.0.1:54399",
    );
    const html = await consentGet.text();
    expect(html).toContain("companion-browser");
    expect(html).toContain('name="decision" value="approve"');
    expect(html).toContain('name="decision" value="deny"');

    // Cross-site form POST rejected by CSRF check
    const csrfPost = await idp.handleAuthorize(
      new Request(`${ISSUER}/api/federation/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://evil.example",
          "Sec-Fetch-Site": "cross-site",
          Cookie: cookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(validParams), decision: "approve" }).toString(),
      }),
      d1Env,
    );
    expect(csrfPost.status).toBe(403);

    // Deny redirects 302 with error=access_denied
    const denyPost = await idp.handleAuthorize(
      new Request(`${ISSUER}/api/federation/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: ISSUER,
          "Sec-Fetch-Site": "same-origin",
          Cookie: cookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(validParams), decision: "deny" }).toString(),
      }),
      d1Env,
    );
    expect(denyPost.status).toBe(302);
    const denyLoc = new URL(denyPost.headers.get("Location")!);
    expect(denyLoc.searchParams.get("error")).toBe("access_denied");
    expect(denyLoc.searchParams.get("state")).toBe("fed-st-1");

    // Approve form POST redirects 302 with code + state -> /token -> verified ML-DSA-65 ID token + /userinfo
    const approvePost = await idp.handleAuthorize(
      new Request(`${ISSUER}/api/federation/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: ISSUER,
          "Sec-Fetch-Site": "same-origin",
          Cookie: cookie,
        },
        body: new URLSearchParams({ ...Object.fromEntries(validParams), decision: "approve" }).toString(),
      }),
      d1Env,
    );
    expect(approvePost.status).toBe(302);
    const cbUrl = new URL(approvePost.headers.get("Location")!);
    expect(cbUrl.origin + cbUrl.pathname).toBe(clientCallback);
    expect(cbUrl.searchParams.get("state")).toBe("fed-st-1");
    const code = cbUrl.searchParams.get("code")!;

    const tokRes = await idp.handleToken(
      new Request(`${ISSUER}/api/federation/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: "companion-browser",
          code,
          redirect_uri: clientCallback,
          code_verifier: pkce.codeVerifier,
        }).toString(),
      }),
      d1Env,
    );
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as { access_token: string; id_token: string };

    const verifier = createRemoteJwksVerifier({
      jwksUrl: `${ISSUER}/.well-known/jwks.json`,
      fetchImpl: async () => await idp.handleJwks(),
    });
    const idv = await verifier.verifyIdToken(tok.id_token, {
      expectedIss: ISSUER,
      expectedAud: "companion-browser",
      expectedNonce: "fed-nonce-1",
      allowedAlgs: ["ML-DSA-65"],
    });
    expect(idv.ok).toBe(true);
    if (idv.ok) {
      expect(idv.claims.sub).toBe(memberId);
      expect(idv.claims.email).toBe("fed-browser@example.org");
    }

    const userInfo = await idp.handleUserInfo(
      new Request(`${ISSUER}/api/federation/userinfo`, {
        headers: { Authorization: `Bearer ${tok.access_token}` },
      }),
      d1Env,
    );
    expect(userInfo.status).toBe(200);
    expect(await userInfo.json()).toEqual({
      sub: memberId,
      email: "fed-browser@example.org",
      email_verified: true,
      name: "Ada Lovelace",
    });

    // Invalid scope token redirects with error=invalid_scope (not stripped silently)
    const badScopeGet = await idp.handleAuthorizeGet(
      new Request(
        `${ISSUER}/api/federation/authorize?response_type=code&client_id=companion-browser&redirect_uri=${encodeURIComponent(clientCallback)}&code_challenge=${pkce.codeChallenge}&code_challenge_method=S256&scope=${encodeURIComponent("openid bad$scope")}&state=fed-st-2`,
      ),
      d1Env,
    );
    expect(badScopeGet.status).toBe(302);
    const badScopeLoc = new URL(badScopeGet.headers.get("Location")!);
    expect(badScopeLoc.searchParams.get("error")).toBe("invalid_scope");
    expect(badScopeLoc.searchParams.get("state")).toBe("fed-st-2");

    // Custom renderConsent and consentPath modes
    const customIdp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring,
      allowedAudiences: [COMPANION_ORIGIN],
      clients: [
        {
          clientId: "companion-browser",
          redirectUris: [`${COMPANION_ORIGIN}/oidc/callback`, "http://127.0.0.1/callback"],
        },
      ],
      renderConsent: (ctx) =>
        new Response(JSON.stringify({ custom: true, clientId: ctx.client.clientId }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    const customRes = await customIdp.handleAuthorizeGet(
      new Request(`${ISSUER}/api/federation/authorize?${validParams.toString()}`, {
        headers: { Cookie: cookie },
      }),
      d1Env,
    );
    expect(customRes.status).toBe(200);
    expect(customRes.headers.get("Cache-Control")).toBe("no-store");
    expect(await customRes.json()).toEqual({ custom: true, clientId: "companion-browser" });

    const redirectIdp = createFederationIdpHandlers({
      issuer: ISSUER,
      keyring,
      allowedAudiences: [COMPANION_ORIGIN],
      clients: [
        {
          clientId: "companion-browser",
          redirectUris: [`${COMPANION_ORIGIN}/oidc/callback`, "http://127.0.0.1/callback"],
        },
      ],
      consentPath: "/oauth/consent",
    });
    const redirRes = await redirectIdp.handleAuthorizeGet(
      new Request(`${ISSUER}/api/federation/authorize?${validParams.toString()}`, {
        headers: { Cookie: cookie },
      }),
      d1Env,
    );
    expect(redirRes.status).toBe(302);
    const consentLoc = new URL(redirRes.headers.get("Location")!, ISSUER);
    expect(consentLoc.pathname).toBe("/oauth/consent");
    expect(consentLoc.searchParams.get("nonce")).toBe("fed-nonce-1");
  });
});
