import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import exampleWorker, {
  createExampleRouter,
  type ExampleWorkerEnv,
} from "../../examples/cloudflare-worker/src/index.js";
import type { AuthEmailDispatch, ExecutionContextLike } from "../../packages/cloudflare-d1/index.js";
import {
  exportMlDsa65PrivateSeed,
  exportMlKem768PrivateSeed,
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
} from "../../packages/core/index.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "example-worker-boot-test-pepper";

function createCtx(): { ctx: ExecutionContextLike; pending: Promise<unknown>[] } {
  const pending: Promise<unknown>[] = [];
  return {
    pending,
    ctx: {
      waitUntil(promise: Promise<unknown>) {
        pending.push(promise);
      },
    },
  };
}

describe("examples/cloudflare-worker workerd boot test", () => {
  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM federation_auth_codes"),
      env.DB.prepare("DELETE FROM ai_client_grants"),
      env.DB.prepare("DELETE FROM ai_pairing_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_auth_codes"),
      env.DB.prepare("DELETE FROM ai_oauth_clients"),
      env.DB.prepare("DELETE FROM member_recovery_codes"),
      env.DB.prepare("DELETE FROM member_totp_factors"),
      env.DB.prepare("DELETE FROM member_webauthn_challenges"),
      env.DB.prepare("DELETE FROM member_passkeys"),
      env.DB.prepare("DELETE FROM member_oauth_identities"),
      env.DB.prepare("DELETE FROM member_quests"),
      env.DB.prepare("DELETE FROM member_sources"),
      env.DB.prepare("DELETE FROM member_preferences"),
      env.DB.prepare("DELETE FROM member_auth_tokens"),
      env.DB.prepare("DELETE FROM member_sessions"),
      env.DB.prepare("DELETE FROM community_members"),
      env.DB.prepare("DELETE FROM email_suppressions"),
    ]);
  });

  it("boots with default bindings and serves /healthz and unauthenticated /api/auth/me", async () => {
    const workerEnv: ExampleWorkerEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
    };
    const { ctx, pending } = createCtx();

    const healthRes = await exampleWorker.fetch(
      new Request(`${ORIGIN}/healthz`),
      workerEnv,
      ctx,
    );
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get("Cache-Control")).toContain("no-store");
    const health = (await healthRes.json()) as {
      ok: boolean;
      algorithms: { signing: string; kem: string };
    };
    expect(health.ok).toBe(true);
    expect(health.algorithms.signing).toBe("ML-DSA-65");
    expect(health.algorithms.kem).toBe("ML-KEM-768");

    const meRes = await exampleWorker.fetch(
      new Request(`${ORIGIN}/api/auth/me`),
      workerEnv,
      ctx,
    );
    expect(meRes.status).toBe(401);
    expect(meRes.headers.get("X-PQ-TLS-Status")).toBe("unavailable:none");

    await exampleWorker.scheduled(
      { cron: "0 * * * *", scheduledTime: Date.now() },
      workerEnv,
      ctx,
    );
    await Promise.all(pending);
  });

  it("serves discovery, public-only JWKS, AI apps, and join flow when PQ seeds are configured", async () => {
    const dsa = await generateMlDsa65KeyPair(true);
    const kem = await generateMlKem768KeyPair(true);
    const dsaSeed = await exportMlDsa65PrivateSeed(dsa.privateKey);
    const kemSeed = await exportMlKem768PrivateSeed(kem.privateKey);

    const workerEnv: ExampleWorkerEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      AUTH_ISSUER: ORIGIN,
      AUTH_AUDIENCES: "https://app.example.org",
      PQ_SIGNING_KID: "dsa-example-1",
      PQ_KEM_KID: "kem-example-1",
      PQ_TLS_MODE: "observe",
      PQ_SIGNING_SEED_V2: dsaSeed,
      PQ_KEM_PRIVATE_SEED_V1: kemSeed,
    };
    const { ctx, pending } = createCtx();

    const oidcRes = await exampleWorker.fetch(
      new Request(`${ORIGIN}/.well-known/openid-configuration`),
      workerEnv,
      ctx,
    );
    expect(oidcRes.status).toBe(200);
    const oidc = (await oidcRes.json()) as {
      issuer: string;
      id_token_signing_alg_values_supported: string[];
    };
    expect(oidc.issuer).toBe(ORIGIN);
    expect(oidc.id_token_signing_alg_values_supported).toContain("ML-DSA-65");

    const jwksRes = await exampleWorker.fetch(
      new Request(`${ORIGIN}/.well-known/jwks.json`),
      workerEnv,
      ctx,
    );
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as { keys: Array<Record<string, unknown>> };
    expect(jwks.keys).toHaveLength(1);
    const jwk = jwks.keys[0]!;
    expect(jwk["kty"]).toBe("AKP");
    expect(jwk["alg"]).toBe("ML-DSA-65");
    expect(jwk["kid"]).toBe("dsa-example-1");
    for (const privateField of ["priv", "d", "p", "q", "dp", "dq", "qi"]) {
      expect(jwk[privateField]).toBeUndefined();
    }

    const prmRes = await exampleWorker.fetch(
      new Request(`${ORIGIN}/.well-known/oauth-protected-resource`),
      workerEnv,
      ctx,
    );
    expect(prmRes.status).toBe(200);

    const appsRes = await exampleWorker.fetch(
      new Request(`${ORIGIN}/api/ai-oauth/apps`),
      workerEnv,
      ctx,
    );
    expect(appsRes.status).toBe(200);
    const appsBody = (await appsRes.json()) as { apps: unknown[] };
    expect(appsBody.apps).toHaveLength(23);

    const sent: AuthEmailDispatch[] = [];
    const router = await createExampleRouter(workerEnv, {
      onSendAuthEmail: (dispatch) => {
        sent.push(dispatch);
      },
    });
    const joinRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          "CF-Connecting-IP": "203.0.113.10",
        },
        body: JSON.stringify({
          email: "adopter@example.org",
          display_name: "Example Adopter",
          newsletter_opt_in: false,
          consent_terms: true,
          consent_privacy: true,
          source_channel: "example_worker_test",
        }),
      }),
      workerEnv,
      ctx,
    );
    expect(joinRes.status).toBe(200);
    await Promise.all(pending);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.email).toBe("adopter@example.org");
  });

  it("allows fresh-session account deletion when only PQ_SIGNING_SEED_V2 is configured", async () => {
    const dsa = await generateMlDsa65KeyPair(true);
    const dsaSeed = await exportMlDsa65PrivateSeed(dsa.privateKey);

    const workerEnv: ExampleWorkerEnv = {
      DB: env.DB,
      PASSWORD_PEPPER: TEST_PEPPER,
      AUTH_ISSUER: ORIGIN,
      AUTH_AUDIENCES: "https://app.example.org",
      PQ_SIGNING_KID: "dsa-only-1",
      PQ_SIGNING_SEED_V2: dsaSeed,
    };
    const { ctx, pending } = createCtx();
    const sent: AuthEmailDispatch[] = [];
    const router = await createExampleRouter(workerEnv, {
      onSendAuthEmail: (dispatch) => {
        sent.push(dispatch);
      },
    });

    const joinRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          "CF-Connecting-IP": "203.0.113.11",
        },
        body: JSON.stringify({
          email: "signing-only@example.org",
          display_name: "Signing Only",
          newsletter_opt_in: false,
          consent_terms: true,
          consent_privacy: true,
          source_channel: "example_worker_test",
        }),
      }),
      workerEnv,
      ctx,
    );
    expect(joinRes.status).toBe(200);
    await Promise.all(pending);
    expect(sent).toHaveLength(1);

    const verifyRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          "CF-Connecting-IP": "203.0.113.11",
        },
        body: JSON.stringify({
          token: sent[0]!.token,
          purpose: sent[0]!.purpose,
        }),
      }),
      workerEnv,
      ctx,
    );
    expect(verifyRes.status).toBe(200);
    const sessionPair = verifyRes.headers
      .getSetCookie()
      .map((header) => header.split(";")[0] ?? "")
      .find((pair) => pair.startsWith("cs_session="));
    expect(sessionPair).toBeTruthy();

    const delRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/account`, {
        method: "DELETE",
        headers: {
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          "CF-Connecting-IP": "203.0.113.11",
          Cookie: sessionPair!,
        },
      }),
      workerEnv,
      ctx,
    );
    expect(delRes.status).toBe(200);
    expect(await delRes.json()).toMatchObject({
      ok: true,
      deleted: true,
      suppressed: true,
    });
  });
});
