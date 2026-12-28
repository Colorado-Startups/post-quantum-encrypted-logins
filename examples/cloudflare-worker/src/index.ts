import {
  jsonResponse,
  type AuthEmailDispatch,
  type D1AuthEnv,
  type ExecutionContextLike,
} from "@colorado-startups/post-quantum-encrypted-logins/cloudflare-d1";
import {
  PQ_ALGORITHMS,
  deriveMlKem768PublicKey,
  importMlKem768PrivateKey,
} from "@colorado-startups/post-quantum-encrypted-logins/core";
import {
  createFederationSigningKeyring,
  createMlDsa65KeyEntryFromSeed,
  toDualVerifyKeyring,
} from "@colorado-startups/post-quantum-encrypted-logins/federation";
import {
  createPqAuthRouter,
  handleScheduledCleanup,
  type PqAuthRouter,
  type PqAuthRouterConfig,
  type ScheduledControllerLike,
} from "@colorado-startups/post-quantum-encrypted-logins/router";

/**
 * Runtime bindings for the example Worker.
 * Run `wrangler types` after customizing bindings in `wrangler.jsonc`.
 */
export interface ExampleWorkerEnv extends D1AuthEnv {
  AUTH_ISSUER?: string | undefined;
  AUTH_AUDIENCES?: string | undefined;
  PQ_SIGNING_KID?: string | undefined;
  PQ_KEM_KID?: string | undefined;
  PQ_TLS_MODE?: string | undefined;
  /** Secret binding (provision via `wrangler secret put PQ_SIGNING_SEED_V2`). */
  PQ_SIGNING_SEED_V2?: string | undefined;
  /** Secret binding (provision via `wrangler secret put PQ_KEM_PRIVATE_SEED_V1`). */
  PQ_KEM_PRIVATE_SEED_V1?: string | undefined;
}

export interface CreateExampleRouterOptions {
  /** Override email delivery (for example, wire Resend or another transactional provider). */
  onSendAuthEmail?: ((dispatch: AuthEmailDispatch) => Promise<void> | void) | undefined;
}

function parseAudiences(raw: string | undefined): string[] {
  const values = (raw ?? "https://app.example.org")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  return values.length > 0 ? values : ["https://app.example.org"];
}

function defaultOnSendAuthEmail(dispatch: AuthEmailDispatch): void {
  // Replace with your transactional email provider (for example Resend).
  // Never log raw email addresses, tokens, passwords, cookies, or invite URLs.
  console.log(
    JSON.stringify({
      event: "auth_email_queued",
      purpose: dispatch.purpose,
      memberId: dispatch.memberId,
    }),
  );
}

/**
 * Builds the composed post-quantum authentication router from Worker bindings.
 * Federation and step-up proofs activate when `PQ_SIGNING_SEED_V2` is set;
 * envelope-encrypted TOTP MFA activates when `PQ_KEM_PRIVATE_SEED_V1` is set.
 */
export async function createExampleRouter(
  env: ExampleWorkerEnv,
  options?: CreateExampleRouterOptions,
): Promise<PqAuthRouter> {
  const issuer = (env.AUTH_ISSUER?.trim() || "https://auth.example.org").replace(/\/+$/, "");
  const allowedAudiences = parseAudiences(env.AUTH_AUDIENCES);
  const signingKid = env.PQ_SIGNING_KID?.trim() || "dsa-v2-primary";
  const kemKid = env.PQ_KEM_KID?.trim() || "kem-v1-primary";
  const tlsMode = env.PQ_TLS_MODE === "enforce" ? "enforce" : "observe";

  const config: PqAuthRouterConfig = {
    tls: { mode: tlsMode },
    allowFreshSessionForStepUp: true,
    coreAuth: {
      onSendAuthEmail: options?.onSendAuthEmail ?? defaultOnSendAuthEmail,
    },
    accountLifecycle: true,
    aiConnectors: {
      issuer,
      resource: `${issuer}/mcp`,
    },
    notFound: (request) => {
      const url = new URL(request.url);
      if (request.method === "GET" && url.pathname === "/healthz") {
        return jsonResponse({ ok: true, algorithms: PQ_ALGORITHMS }, 200);
      }
      return jsonResponse({ error: "not_found" }, 404);
    },
  };

  const hasSigningSeed = Boolean(env.PQ_SIGNING_SEED_V2 && env.PQ_SIGNING_SEED_V2.trim().length > 0);
  const hasKemSeed = Boolean(
    env.PQ_KEM_PRIVATE_SEED_V1 && env.PQ_KEM_PRIVATE_SEED_V1.trim().length > 0,
  );

  if (hasSigningSeed) {
    const active = await createMlDsa65KeyEntryFromSeed(signingKid, env.PQ_SIGNING_SEED_V2!);
    const federationKeyring = createFederationSigningKeyring({ active });
    config.federation = {
      issuer,
      allowedAudiences,
      keyring: federationKeyring,
    };
    // Only require signed step-up proofs when a proof-issuing route (TOTP) is also mounted.
    if (hasKemSeed) {
      const verifyKeyring = toDualVerifyKeyring(federationKeyring);
      config.stepUpSigningKey = { kid: signingKid, privateKey: active.privateKey };
      config.stepUpVerifyKeyring = verifyKeyring;
    }
  }

  if (hasKemSeed) {
    const kemPrivateKey = await importMlKem768PrivateKey(env.PQ_KEM_PRIVATE_SEED_V1!, {
      format: "raw-seed",
      extractable: false,
    });
    const kemPublicKey = await deriveMlKem768PublicKey(kemPrivateKey);
    config.totp = {
      issuer: "PQ Auth Example",
      recipient: { kid: kemKid, publicKey: kemPublicKey },
      keyring: [{ kid: kemKid, privateKey: kemPrivateKey }],
    };
  }

  return createPqAuthRouter(config);
}

export default {
  async fetch(
    request: Request,
    env: ExampleWorkerEnv,
    ctx: ExecutionContextLike,
  ): Promise<Response> {
    const router = await createExampleRouter(env);
    return await router.fetch(request, env, ctx);
  },

  async scheduled(
    controller: ScheduledControllerLike,
    env: ExampleWorkerEnv,
    ctx: ExecutionContextLike,
  ): Promise<void> {
    await handleScheduledCleanup(controller, env, ctx, {
      onPruned: (result) => {
        console.log(
          JSON.stringify({
            event: "auth_prune_complete",
            totalDeleted: result.totalDeleted,
            counts: result.counts,
          }),
        );
      },
    });
  },
};
