import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

import {
  STEP_UP_HEADER,
  hashPassword,
  verifyPassword,
  type AuthEmailDispatch,
  type D1AuthEnv,
} from "../../packages/cloudflare-d1/index.js";
import { DEFAULT_AUTH_SWEEP_INTERVAL_MS } from "../../packages/cloudflare-do/index.js";
import {
  decryptEnvelopeToString,
  deriveMlDsa65PublicKey,
  encryptEnvelope,
  exportMlDsa65PrivateSeed,
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
  importMlDsa65PrivateKey,
  rotateEnvelope,
  signTokenV2,
  verifyTokenDual,
} from "../../packages/core/index.js";
import {
  VERIFIED_SESSION_HEADER,
  verifyVerifiedSessionRequest,
} from "../../packages/federation/index.js";
import { createPqAuthWorker } from "../../packages/router/index.js";
import { generateTotpCode } from "../../packages/totp/index.js";
import type { TestAuthDurableObject } from "./fixture-worker.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "bench-worker-pepper-value-only";
const TEST_PASSWORD = "correct horse battery staple";
const WORKERS_FREE_CPU_MS = 10;

interface BenchResult {
  readonly label: string;
  readonly algorithm: string;
  readonly samples: number;
  readonly opsPerSample: number;
  readonly minMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly maxMs: number;
  readonly meanMs: number;
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx]!;
}

/**
 * Benchmarks an async operation inside local `workerd`.
 *
 * `workerd` quantizes `performance.now()` to 1 ms ticks (Spectre mitigation).
 * Setting `opsPerSample > 1` amortizes fast native crypto ops over a tight
 * loop so sub-millisecond costs are resolved accurately instead of rounding to 0.
 */
async function bench(
  label: string,
  algorithm: string,
  samples: number,
  warmup: number,
  opsPerSample: number,
  fn: (sampleIndex: number, opIndex: number) => Promise<void>,
): Promise<BenchResult> {
  for (let w = 0; w < warmup; w += 1) {
    await fn(-1 - w, 0);
  }

  const timings: number[] = [];
  for (let s = 0; s < samples; s += 1) {
    const start = performance.now();
    for (let o = 0; o < opsPerSample; o += 1) {
      await fn(s, o);
    }
    const elapsed = Math.max(0, performance.now() - start) / opsPerSample;
    timings.push(elapsed);
  }

  const sorted = [...timings].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const result: BenchResult = {
    label,
    algorithm,
    samples,
    opsPerSample,
    minMs: sorted[0] ?? 0,
    p50Ms: percentile(sorted, 50),
    p95Ms: percentile(sorted, 95),
    maxMs: sorted[sorted.length - 1] ?? 0,
    meanMs: sorted.length > 0 ? sum / sorted.length : 0,
  };

  expect(Number.isFinite(result.p50Ms)).toBe(true);
  expect(result.p50Ms).toBeGreaterThanOrEqual(0);
  expect(result.p95Ms).toBeGreaterThanOrEqual(result.p50Ms);
  return result;
}

function formatMs(value: number): string {
  return value.toFixed(3);
}

function formatMarkdownTable(title: string, rows: readonly BenchResult[]): string {
  const lines = [
    `\n### ${title}`,
    "| Operation | Crypto / Work | Samples x Ops | p50 (ms/op) | p95 (ms/op) | max (ms/op) | vs 10 ms Free |",
    "| --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const row of rows) {
    const verdict =
      row.p95Ms < WORKERS_FREE_CPU_MS
        ? "Under 10 ms"
        : row.p50Ms < WORKERS_FREE_CPU_MS
          ? "Borderline"
          : "Exceeds 10 ms";
    lines.push(
      `| ${row.label} | ${row.algorithm} | ${row.samples}x${row.opsPerSample} | ${formatMs(row.p50Ms)} | ${formatMs(row.p95Ms)} | ${formatMs(row.maxMs)} | ${verdict} |`,
    );
  }
  return lines.join("\n");
}

function sameOriginHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    Origin: ORIGIN,
    "Sec-Fetch-Site": "same-origin",
    "CF-Connecting-IP": "203.0.113.10",
    ...extra,
  };
}

function makeJsonReq(
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Request {
  return new Request(`${ORIGIN}${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...sameOriginHeaders(headers),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

function extractCookiePair(response: Response, name: string): string {
  for (const header of response.headers.getSetCookie()) {
    const pair = header.split(";")[0] ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  throw new Error(`Missing Set-Cookie for ${name}`);
}

async function expectStatus(res: Response, expected: number, label: string): Promise<Response> {
  if (res.status !== expected) {
    const body = await res.clone().text();
    throw new Error(`${label}: expected HTTP ${expected}, got ${res.status} (${body})`);
  }
  return res;
}

async function clearAuthTables(): Promise<void> {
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
}

interface ModernSubtleCrypto extends SubtleCrypto {
  encapsulateBits(
    algorithm: AlgorithmIdentifier,
    encapsulationKey: CryptoKey,
  ): Promise<{ ciphertext: ArrayBuffer; sharedKey: ArrayBuffer }>;
  decapsulateBits(
    algorithm: AlgorithmIdentifier,
    decapsulationKey: CryptoKey,
    ciphertext: BufferSource,
  ): Promise<ArrayBuffer>;
}

describe("PQ-16 workerd 10 ms Free CPU budget benchmarks", () => {
  it("benchmarks native PQ primitives and PBKDF2-SHA256 under workerd", async () => {
    const subtle = crypto.subtle as ModernSubtleCrypto;
    const dsa = await generateMlDsa65KeyPair(true);
    const dsaSeed = await exportMlDsa65PrivateSeed(dsa.privateKey);
    const kem = await generateMlKem768KeyPair(true);
    const kemRotated = await generateMlKem768KeyPair(true);

    const nowSec = Math.floor(Date.now() / 1000);
    const sampleToken = await signTokenV2(
      { sub: "m-bench", iss: ORIGIN, aud: "https://app.example.org", emailVerified: true },
      { kid: "k-dsa-1", privateKey: dsa.privateKey },
      { nowSeconds: nowSec, ttlSeconds: 300 },
    );
    const verifyKeyring = { mlDsa65Keys: [{ kid: "k-dsa-1", publicKey: dsa.publicKey }] };

    const sampleEncap = await subtle.encapsulateBits("ML-KEM-768", kem.publicKey);
    const sampleEnvelope = await encryptEnvelope(
      "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
      { kid: "k-kem-1", publicKey: kem.publicKey },
      { aad: "member:m-bench:totp_seed" },
    );
    const kemDecryptKeys = [{ kid: "k-kem-1", privateKey: kem.privateKey }];
    const samplePasswordHash = await hashPassword(TEST_PASSWORD, TEST_PEPPER);

    const results: BenchResult[] = [];

    results.push(
      await bench("ML-DSA-65 keygen", "FIPS 204", 5, 1, 20, async () => {
        const pair = await generateMlDsa65KeyPair(false);
        expect(pair.privateKey.type).toBe("private");
      }),
    );

    results.push(
      await bench("ML-DSA-65 seed import + pubkey", "FIPS 204", 5, 1, 20, async () => {
        const priv = await importMlDsa65PrivateKey(dsaSeed, {
          format: "raw-seed",
          extractable: false,
        });
        const pub = await deriveMlDsa65PublicKey(priv);
        expect(pub.type).toBe("public");
      }),
    );

    const rDsaSign = await bench("ML-DSA-65 token sign (v2)", "FIPS 204", 5, 1, 20, async () => {
      const tok = await signTokenV2(
        { sub: "m-bench", iss: ORIGIN, aud: "https://app.example.org", emailVerified: true },
        { kid: "k-dsa-1", privateKey: dsa.privateKey },
        { nowSeconds: nowSec, ttlSeconds: 300 },
      );
      expect(tok.startsWith("v2.k-dsa-1.")).toBe(true);
    });
    results.push(rDsaSign);

    const rDsaVerify = await bench("ML-DSA-65 token verify (v2)", "FIPS 204", 5, 1, 50, async () => {
      const res = await verifyTokenDual(sampleToken, verifyKeyring, {
        nowSeconds: nowSec,
        allowV1: false,
        expectedIss: ORIGIN,
        expectedAud: "https://app.example.org",
      });
      expect(res.ok).toBe(true);
    });
    results.push(rDsaVerify);

    results.push(
      await bench("ML-KEM-768 keygen", "FIPS 203", 5, 1, 100, async () => {
        const pair = await generateMlKem768KeyPair(false);
        expect(pair.privateKey.type).toBe("private");
      }),
    );

    const rKemEncap = await bench("ML-KEM-768 encapsulate", "FIPS 203", 5, 1, 100, async () => {
      const res = await subtle.encapsulateBits("ML-KEM-768", kem.publicKey);
      expect(res.ciphertext.byteLength).toBe(1088);
    });
    results.push(rKemEncap);

    const rKemDecap = await bench("ML-KEM-768 decapsulate", "FIPS 203", 5, 1, 100, async () => {
      const shared = await subtle.decapsulateBits(
        "ML-KEM-768",
        kem.privateKey,
        sampleEncap.ciphertext,
      );
      expect(shared.byteLength).toBe(32);
    });
    results.push(rKemDecap);

    const rEnvEnc = await bench(
      "Envelope encrypt (pqe1)",
      "ML-KEM-768 + HKDF + AES-256-GCM",
      5,
      1,
      50,
      async () => {
        const envStr = await encryptEnvelope(
          "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
          { kid: "k-kem-1", publicKey: kem.publicKey },
          { aad: "member:m-bench:totp_seed" },
        );
        expect(envStr.startsWith("pqe1.k-kem-1.")).toBe(true);
      },
    );
    results.push(rEnvEnc);

    const rEnvDec = await bench(
      "Envelope decrypt (pqe1)",
      "ML-KEM-768 + HKDF + AES-256-GCM",
      5,
      1,
      50,
      async () => {
        const plain = await decryptEnvelopeToString(sampleEnvelope, kemDecryptKeys, {
          aad: "member:m-bench:totp_seed",
        });
        expect(plain).toBe("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
      },
    );
    results.push(rEnvDec);

    results.push(
      await bench(
        "Envelope rotate (pqe1)",
        "ML-KEM-768 decaps + encaps",
        5,
        1,
        25,
        async () => {
          const rotated = await rotateEnvelope(
            sampleEnvelope,
            kemDecryptKeys,
            { kid: "k-kem-2", publicKey: kemRotated.publicKey },
            { aad: "member:m-bench:totp_seed" },
          );
          expect(rotated.startsWith("pqe1.k-kem-2.")).toBe(true);
        },
      ),
    );

    results.push(
      await bench("Password hash", "PBKDF2-SHA256 (100k) + HMAC pepper", 5, 1, 1, async () => {
        const h = await hashPassword(TEST_PASSWORD, TEST_PEPPER);
        expect(h.startsWith("v1$pbkdf2-sha256$")).toBe(true);
      }),
    );

    results.push(
      await bench("Password verify", "PBKDF2-SHA256 (100k) + HMAC pepper", 5, 1, 1, async () => {
        expect(await verifyPassword(TEST_PASSWORD, samplePasswordHash, TEST_PEPPER)).toBe(true);
      }),
    );

    // Core native PQ operations must stay strictly below the 10 ms Free CPU cap.
    for (const coreOp of [rDsaSign, rDsaVerify, rKemEncap, rKemDecap, rEnvEnc, rEnvDec]) {
      expect(coreOp.p50Ms).toBeLessThan(WORKERS_FREE_CPU_MS);
    }

    if (env.PQ_BENCH_REPORT === "1") {
      console.log(formatMarkdownTable("Native workerd Cryptographic Primitives", results));
    }
  });

  it("benchmarks core auth routes and DO alarm() sweep under workerd + D1", async () => {
    await clearAuthTables();

    let clock = new Date("2026-12-28T12:00:00.000Z");
    const sent: AuthEmailDispatch[] = [];
    const dsa = await generateMlDsa65KeyPair(true);
    const kem = await generateMlKem768KeyPair(true);
    const fedKeyring = {
      active: { kid: "f1", privateKey: dsa.privateKey, publicKey: dsa.publicKey },
      verifyKeys: [{ kid: "f1", publicKey: dsa.publicKey }],
    };
    const verifyKeyring = { mlDsa65Keys: [{ kid: "f1", publicKey: dsa.publicKey }] };

    const worker = createPqAuthWorker({
      now: () => clock,
      stepUpSigningKey: { kid: "f1", privateKey: dsa.privateKey },
      stepUpVerifyKeyring: verifyKeyring,
      stepUpMaxAgeSeconds: 300,
      allowFreshSessionForStepUp: true,
      tls: { mode: "observe" },
      coreAuth: {
        onSendAuthEmail: (d) => {
          sent.push(d);
        },
      },
      totp: {
        issuer: "Bench Auth",
        recipient: { kid: "k1", publicKey: kem.publicKey },
        keyring: [{ kid: "k1", privateKey: kem.privateKey }],
      },
      federation: {
        issuer: ORIGIN,
        allowedAudiences: ["https://app.example.org"],
        keyring: fedKeyring,
      },
    });
    const authEnv: D1AuthEnv = { DB: env.DB, PASSWORD_PEPPER: TEST_PEPPER };

    // Seed one verified password member and active session.
    sent.length = 0;
    const seedJoin = await expectStatus(
      await worker.fetch(
        makeJsonReq("POST", "/api/auth/join", {
          email: "bench-main@example.org",
          password: TEST_PASSWORD,
          display_name: "Bench Member",
          consent_terms: true,
          consent_privacy: true,
        }),
        authEnv,
      ),
      200,
      "seed join",
    );
    expect(seedJoin.status).toBe(200);
    const seedVerify = await expectStatus(
      await worker.fetch(
        makeJsonReq("POST", "/api/auth/verify", {
          token: sent[0]!.token,
          purpose: "verify_email",
        }),
        authEnv,
      ),
      200,
      "seed verify",
    );
    const sessionCookie = extractCookiePair(seedVerify, "cs_session");
    const cookieHeader = { Cookie: sessionCookie };

    const results: BenchResult[] = [];

    results.push(
      await bench("GET /api/auth/me", "SHA-256 session cookie + D1 read", 10, 2, 1, async () => {
        await expectStatus(
          await worker.fetch(new Request(`${ORIGIN}/api/auth/me`, { headers: cookieHeader }), authEnv),
          200,
          "GET /api/auth/me",
        );
      }),
    );

    results.push(
      await bench(
        "POST /api/auth/join (magic-link)",
        "CSPRNG token + D1 batch write",
        10,
        2,
        1,
        async (i) => {
          const email = i < 0 ? `pwless-w-${-i}@example.org` : `pwless-${i}@example.org`;
          await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/join", {
                email,
                consent_terms: true,
                consent_privacy: true,
              }),
              authEnv,
            ),
            200,
            "POST /api/auth/join (magic-link)",
          );
        },
      ),
    );

    results.push(
      await bench(
        "POST /api/auth/join (password)",
        "PBKDF2-SHA256 (100k) + D1 batch write",
        5,
        1,
        1,
        async (i) => {
          const email = i < 0 ? `pw-w-${-i}@example.org` : `pw-${i}@example.org`;
          await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/join", {
                email,
                password: TEST_PASSWORD,
                consent_terms: true,
                consent_privacy: true,
              }),
              authEnv,
            ),
            200,
            "POST /api/auth/join (password)",
          );
        },
      ),
    );

    const verifyTokens: Array<{ token: string; purpose: string }> = [];
    for (let i = 0; i < 12; i += 1) {
      sent.length = 0;
      await expectStatus(
        await worker.fetch(
          makeJsonReq("POST", "/api/auth/join", { email: `ver-iso-${i}@example.org` }),
          authEnv,
        ),
        200,
        "seed verify token",
      );
      verifyTokens.push({ token: sent[0]!.token, purpose: sent[0]!.purpose });
    }
    results.push(
      await bench(
        "POST /api/auth/verify",
        "Atomic D1 token redeem + session create",
        10,
        2,
        1,
        async (i) => {
          const idx = i < 0 ? -i - 1 : i + 2;
          const entry = verifyTokens[idx]!;
          await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/verify", {
                token: entry.token,
                purpose: entry.purpose,
              }),
              authEnv,
            ),
            200,
            "POST /api/auth/verify",
          );
        },
      ),
    );

    results.push(
      await bench(
        "POST /api/auth/login (magic-link)",
        "SHA-256 token + D1 write",
        10,
        2,
        1,
        async () => {
          await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/login", { email: "bench-main@example.org" }),
              authEnv,
            ),
            202,
            "POST /api/auth/login (magic-link)",
          );
        },
      ),
    );

    results.push(
      await bench(
        "POST /api/auth/login (password)",
        "PBKDF2-SHA256 (100k) + D1 session write",
        5,
        1,
        1,
        async () => {
          await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/login", {
                email: "bench-main@example.org",
                password: TEST_PASSWORD,
              }),
              authEnv,
            ),
            200,
            "POST /api/auth/login (password)",
          );
        },
      ),
    );

    let latestTotpSecret = "";
    results.push(
      await bench(
        "POST /api/auth/totp/enroll",
        "ML-KEM-768 encryptEnvelope + D1 write",
        10,
        2,
        1,
        async () => {
          const res = await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/totp/enroll", undefined, cookieHeader),
              authEnv,
            ),
            201,
            "POST /api/auth/totp/enroll",
          );
          const json = (await res.json()) as { secret: string };
          latestTotpSecret = json.secret;
        },
      ),
    );

    const confirmCode = (
      await generateTotpCode(latestTotpSecret, {
        timestampSeconds: Math.floor(clock.getTime() / 1000),
      })
    ).code;
    await expectStatus(
      await worker.fetch(
        makeJsonReq("POST", "/api/auth/totp/confirm", { code: confirmCode }, cookieHeader),
        authEnv,
      ),
      200,
      "POST /api/auth/totp/confirm",
    );

    // Pre-generate TOTP codes across distinct 30s steps so timing excludes generator cost.
    const totpSteps: Array<{ time: Date; code: string }> = [];
    let stepTime = clock.getTime();
    for (let i = 0; i < 12; i += 1) {
      stepTime += 30_000;
      const code = (
        await generateTotpCode(latestTotpSecret, {
          timestampSeconds: Math.floor(stepTime / 1000),
        })
      ).code;
      totpSteps.push({ time: new Date(stepTime), code });
    }

    let stepUpToken = "";
    results.push(
      await bench(
        "POST /api/auth/totp/verify",
        "ML-KEM-768 decrypt + TOTP + ML-DSA-65 sign",
        10,
        2,
        1,
        async (i) => {
          const idx = i < 0 ? -i - 1 : i + 2;
          const entry = totpSteps[idx]!;
          clock = entry.time;
          const res = await expectStatus(
            await worker.fetch(
              makeJsonReq("POST", "/api/auth/totp/verify", { code: entry.code }, cookieHeader),
              authEnv,
            ),
            200,
            "POST /api/auth/totp/verify",
          );
          const json = (await res.json()) as { step_up_token: string };
          stepUpToken = json.step_up_token;
        },
      ),
    );

    let lastAssertion = "";
    results.push(
      await bench(
        "POST /api/federation/assertion",
        "D1 session read + ML-DSA-65 v2 sign",
        10,
        2,
        1,
        async () => {
          const res = await expectStatus(
            await worker.fetch(
              makeJsonReq(
                "POST",
                "/api/federation/assertion",
                { audience: "https://app.example.org" },
                cookieHeader,
              ),
              authEnv,
            ),
            200,
            "POST /api/federation/assertion",
          );
          const json = (await res.json()) as { token: string };
          lastAssertion = json.token;
        },
      ),
    );

    results.push(
      await bench(
        "verifyVerifiedSessionRequest",
        "ML-DSA-65 v2 assertion verify",
        5,
        1,
        50,
        async () => {
          const verified = await verifyVerifiedSessionRequest(
            new Request("https://app.example.org/api/me", {
              headers: { [VERIFIED_SESSION_HEADER]: lastAssertion },
            }),
            verifyKeyring,
            {
              expectedIss: ORIGIN,
              expectedAud: "https://app.example.org",
              nowSeconds: Math.floor(clock.getTime() / 1000),
              allowV1: false,
            },
          );
          expect(verified.ok).toBe(true);
        },
      ),
    );

    results.push(
      await bench(
        "GET /.well-known/jwks.json",
        "Public AKP JWKS JSON response",
        10,
        2,
        1,
        async () => {
          await expectStatus(
            await worker.fetch(new Request(`${ORIGIN}/.well-known/jwks.json`), authEnv),
            200,
            "GET /.well-known/jwks.json",
          );
        },
      ),
    );

    // Pre-seed 12 verified accounts with fresh sessions so DELETE /api/auth/account measures isolated delete cost.
    const deleteCookies: Array<{ Cookie: string }> = [];
    for (let i = 0; i < 12; i += 1) {
      sent.length = 0;
      await expectStatus(
        await worker.fetch(
          makeJsonReq("POST", "/api/auth/join", { email: `del-b-${i}@example.org` }),
          authEnv,
        ),
        200,
        "seed delete account",
      );
      const verRes = await expectStatus(
        await worker.fetch(
          makeJsonReq("POST", "/api/auth/verify", {
            token: sent[0]!.token,
            purpose: sent[0]!.purpose,
          }),
          authEnv,
        ),
        200,
        "seed delete verify",
      );
      deleteCookies.push({ Cookie: extractCookiePair(verRes, "cs_session") });
    }
    expect(stepUpToken.startsWith("v2.")).toBe(true);

    results.push(
      await bench(
        "DELETE /api/auth/account",
        "Atomic D1 multi-table delete + suppression",
        10,
        2,
        1,
        async (i) => {
          const idx = i < 0 ? -i - 1 : i + 2;
          await expectStatus(
            await worker.fetch(
              makeJsonReq("DELETE", "/api/auth/account", undefined, deleteCookies[idx]!),
              authEnv,
            ),
            200,
            "DELETE /api/auth/account",
          );
        },
      ),
    );

    // Verify step-up-gated DELETE /api/auth/account succeeds once with the ML-DSA-65 proof.
    await expectStatus(
      await worker.fetch(
        makeJsonReq("DELETE", "/api/auth/account", undefined, {
          ...cookieHeader,
          [STEP_UP_HEADER]: stepUpToken,
        }),
        authEnv,
      ),
      200,
      "step-up DELETE /api/auth/account",
    );

    // DO alarm() sweep across all 6 tables (seeding occurs outside the timer).
    const sweepStub = env.AUTH_DO.getByName("pq16-bench-alarm-sweep");
    const nowMs = clock.getTime();
    const past = new Date(nowMs - 3_600_000).toISOString();
    const future = new Date(nowMs + 3_600_000).toISOString();

    await runInDurableObject<void, TestAuthDurableObject>(sweepStub, async (instance) => {
      await instance.db.batch([
        instance.db
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES ('m-b', 'bench-do@example.org', ?, ?)",
          )
          .bind(past, past),
        instance.db
          .prepare(
            "INSERT INTO ai_oauth_clients (client_id, client_name, redirect_uris, allowed_scopes, created_at, last_used_at) VALUES ('c-b', 'Client', '[\"http://127.0.0.1/cb\"]', '[\"mcp:read\"]', ?, ?)",
          )
          .bind(past, past),
      ]);
    });

    const sweepSamples: number[] = [];
    for (let i = -2; i < 10; i += 1) {
      const tag = i < 0 ? `w${-i}` : `r${i}`;
      await runInDurableObject<void, TestAuthDurableObject>(sweepStub, async (instance) => {
        await instance.db.batch([
          instance.db
            .prepare(
              "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, 'm-b', ?, ?, ?)",
            )
            .bind(`s-${tag}`, past, past, past),
          instance.db
            .prepare(
              "INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, consumed_at, created_at) VALUES (?, 'm-b', 'magic_login', ?, NULL, ?)",
            )
            .bind(`t-${tag}`, past, past),
          instance.db
            .prepare(
              "INSERT INTO member_webauthn_challenges (challenge_hash, member_id, ceremony, rp_id, expected_origin, expires_at, consumed_at, created_at) VALUES (?, 'm-b', 'registration', 'auth.example.org', ?, ?, NULL, ?)",
            )
            .bind(`w-${tag}`, ORIGIN, past, past),
          instance.db
            .prepare(
              "INSERT INTO ai_oauth_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, consumed_at, created_at) VALUES (?, 'm-b', 'c-b', 'http://127.0.0.1/cb', 'ch', 'S256', '[\"mcp:read\"]', ?, NULL, ?)",
            )
            .bind(`a-${tag}`, past, past),
          instance.db
            .prepare(
              "INSERT INTO ai_pairing_codes (code_hash, member_id, ai_client_id, scopes, expires_at, consumed_at, created_at) VALUES (?, 'm-b', 'claude', '[\"mcp:read\"]', ?, ?, ?)",
            )
            .bind(`p-${tag}`, future, past, past),
          instance.db
            .prepare(
              "INSERT INTO federation_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, auth_time, expires_at, consumed_at, created_at) VALUES (?, 'm-b', 'fed', 'https://app.example.org/cb', 'ch', 'S256', '[\"openid\"]', 1, ?, NULL, ?)",
            )
            .bind(`f-${tag}`, past, past),
        ]);
      });
      await sweepStub.configureSweep({
        intervalMs: DEFAULT_AUTH_SWEEP_INTERVAL_MS,
        nowMs,
      });
      await sweepStub.ensureSweepAlarm({
        intervalMs: DEFAULT_AUTH_SWEEP_INTERVAL_MS,
        nowMs,
      });
      const start = performance.now();
      const ran = await runDurableObjectAlarm(sweepStub);
      const elapsed = Math.max(0, performance.now() - start);
      expect(ran).toBe(true);
      const sweepRes = await sweepStub.getLastSweepResult();
      expect(sweepRes?.totalDeleted).toBe(6);
      if (i >= 0) {
        sweepSamples.push(elapsed);
      }
    }
    const sortedSweep = [...sweepSamples].sort((a, b) => a - b);
    const sweepSum = sortedSweep.reduce((acc, v) => acc + v, 0);
    results.push({
      label: "DO alarm() sweep (6 tables)",
      algorithm: "pruneExpiredAuthRecords + setAlarm",
      samples: sortedSweep.length,
      opsPerSample: 1,
      minMs: sortedSweep[0] ?? 0,
      p50Ms: percentile(sortedSweep, 50),
      p95Ms: percentile(sortedSweep, 95),
      maxMs: sortedSweep[sortedSweep.length - 1] ?? 0,
      meanMs: sweepSum / sortedSweep.length,
    });
    await sweepStub.cancelSweepAlarm();

    if (env.PQ_BENCH_REPORT === "1") {
      console.log(formatMarkdownTable("Core Auth Routes & DO Alarm Sweep (workerd)", results));
    }
  });
});
