import { execFile, spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import { describe, expect, it } from "vitest";

import { joinMember } from "../../packages/cloudflare-d1/index.js";
import {
  applyAuthMigrations,
  createDurableObjectAuthDb,
  type DurableObjectStorageLike,
  type SqlStorageCursorLike,
} from "../../packages/cloudflare-do/index.js";
import {
  ML_DSA_65_SEED_BYTES,
  ML_KEM_768_SEED_BYTES,
  generateMlKem768KeyPair,
  importMlDsa65PrivateKey,
  importMlDsa65PublicKey,
  importMlKem768PrivateKey,
  importMlKem768PublicKey,
} from "../../packages/core/pq-crypto.js";
import {
  enrollMemberTotp,
  generateTotpCode,
  rotateTotpEnvelopesBatch,
  verifyMemberTotp,
} from "../../packages/totp/index.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const KEYGEN_SCRIPT = path.join(REPO_ROOT, "tools/pq-keygen.mjs");
const VERIFY_EDGE_SCRIPT = path.join(REPO_ROOT, "tools/verify-edge-pq.mjs");

function createTestSqliteDb() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON");
  let txDepth = 0;

  const storage: DurableObjectStorageLike = {
    sql: {
      exec(query: string, ...bindings: unknown[]): SqlStorageCursorLike<Record<string, unknown>> {
        const beforeRow = db.prepare("SELECT total_changes() AS n").get() as { n: number };
        const stmt = db.prepare(query);
        const rows = stmt.all(...(bindings as SQLInputValue[])) as Record<string, unknown>[];
        const afterRow = db.prepare("SELECT total_changes() AS n").get() as { n: number };
        const rowsWritten = Math.max(0, afterRow.n - beforeRow.n);
        return {
          rowsRead: rows.length,
          rowsWritten,
          columnNames: rows[0] ? Object.keys(rows[0]) : [],
          toArray: () => rows,
        };
      },
    },
    transactionSync<T>(closure: () => T): T {
      if (txDepth > 0) return closure();
      txDepth += 1;
      db.exec("BEGIN");
      try {
        const res = closure();
        db.exec("COMMIT");
        return res;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      } finally {
        txDepth -= 1;
      }
    },
  };

  const authDb = createDurableObjectAuthDb(storage);
  applyAuthMigrations(storage);
  return { rawDb: db, db: authDb };
}

function runNode(args: string[]) {
  return spawnSync(process.execPath, args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
}

function runNodeAsync(args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(process.execPath, args, { cwd: REPO_ROOT, encoding: "utf8" }, (err, stdout, stderr) => {
      const code =
        err && typeof (err as { code?: unknown }).code === "number"
          ? (err as { code: number }).code
          : err
            ? 1
            : 0;
      resolve({ status: code, stdout, stderr });
    });
  });
}

describe("PQ-13 rotateTotpEnvelopesBatch (node)", () => {
  it("rotates mixed kids with cursor pagination, filters fromKids, isolates corrupted rows, and stays idempotent", async () => {
    const { rawDb, db } = createTestSqliteDb();
    const k0 = await generateMlKem768KeyPair(true);
    const k1 = await generateMlKem768KeyPair(true);
    const k2 = await generateMlKem768KeyPair(true);
    const kWrong = await generateMlKem768KeyPair(true);
    const ts = 1_700_000_000;

    const createMember = async (email: string) => {
      const joined = await joinMember(db, { email }, { now: new Date(ts * 1000) });
      if (!joined.created) throw new Error(`Expected member creation for ${email}`);
      return joined.memberId;
    };

    const m1 = await createMember("m1@example.org");
    const m2 = await createMember("m2@example.org");
    const m3 = await createMember("m3@example.org");
    const m4 = await createMember("m4@example.org");
    const m5 = await createMember("m5@example.org");
    const m6 = await createMember("m6@example.org");

    const e1 = await enrollMemberTotp(db, {
      memberId: m1,
      accountName: "m1@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
    });
    const e2 = await enrollMemberTotp(db, {
      memberId: m2,
      accountName: "m2@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
    });
    const e3 = await enrollMemberTotp(db, {
      memberId: m3,
      accountName: "m3@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v2", publicKey: k2.publicKey },
    });
    await enrollMemberTotp(db, {
      memberId: m4,
      accountName: "m4@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v0", publicKey: k0.publicKey },
    });
    await enrollMemberTotp(db, {
      memberId: m5,
      accountName: "m5@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
    });
    await enrollMemberTotp(db, {
      memberId: m6,
      accountName: "m6@example.org",
      issuer: "PQ Test",
      recipient: { kid: "kem-v1", publicKey: k1.publicKey },
    });

    // Mark m1, m2, m3 verified so TOTP verification continuity can be checked.
    for (const id of [m1, m2, m3]) {
      rawDb
        .prepare("UPDATE member_totp_factors SET verified_at = ? WHERE member_id = ?")
        .run(new Date(ts * 1000).toISOString(), id);
    }

    // Corrupt m5 envelope format and m6 envelope ciphertext (valid header/kid, bad AES-GCM payload).
    const badEnvelope = "NOT_A_VALID_ENVELOPE_PAYLOAD";
    rawDb
      .prepare("UPDATE member_totp_factors SET encrypted_secret = ? WHERE member_id = ?")
      .run(badEnvelope, m5);

    const m6Row = rawDb
      .prepare("SELECT encrypted_secret FROM member_totp_factors WHERE member_id = ?")
      .get(m6) as { encrypted_secret: string };
    const m6Parts = m6Row.encrypted_secret.split(".");
    const tamperedAes = m6Parts[4]!.slice(0, -1) + (m6Parts[4]!.endsWith("A") ? "B" : "A");
    rawDb
      .prepare("UPDATE member_totp_factors SET encrypted_secret = ? WHERE member_id = ?")
      .run(`${m6Parts[0]}.${m6Parts[1]}.${m6Parts[2]}.${m6Parts[3]}.${tamperedAes}`, m6);

    // Pre-rotation: m1 verifies under kem-v1.
    const c1Before = (await generateTotpCode(e1.secretBase32, { timestampSeconds: ts })).code;
    expect(
      (
        await verifyMemberTotp(db, {
          memberId: m1,
          code: c1Before,
          keyring: [{ kid: "kem-v1", privateKey: k1.privateKey }],
          timestampSeconds: ts,
        })
      ).valid,
    ).toBe(true);

    // Page through with batchSize=2, maxBatches=1, filtering only fromKids=["kem-v1"].
    let cursor: string | null = null;
    let totalScanned = 0;
    let totalRotated = 0;
    let totalSkipped = 0;
    let totalFailed = 0;
    let pages = 0;
    const allFailures: Array<{ memberId: string; kid: string | null; reason: string }> = [];

    do {
      const res = await rotateTotpEnvelopesBatch(
        db,
        [{ kid: "kem-v1", privateKey: k1.privateKey }],
        {
          newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
          fromKids: ["kem-v1"],
          batchSize: 2,
          maxBatches: 1,
          cursor,
          now: new Date((ts + 10) * 1000),
        },
      );
      totalScanned += res.scanned;
      totalRotated += res.rotated;
      totalSkipped += res.skipped;
      totalFailed += res.failed;
      allFailures.push(...res.failures);
      pages += 1;
      cursor = res.nextCursor;
      if (res.done) expect(cursor).toBeNull();
    } while (cursor !== null);

    expect(pages).toBe(3);
    expect(totalScanned).toBe(6);
    expect(totalRotated).toBe(2); // m1, m2
    expect(totalSkipped).toBe(2); // m3 (already kem-v2), m4 (kem-v0 filtered out)
    expect(totalFailed).toBe(2); // m5 (malformed), m6 (tampered)

    const failuresJson = JSON.stringify(allFailures);
    expect(failuresJson).not.toContain(badEnvelope);
    expect(failuresJson).not.toContain(tamperedAes);
    expect(allFailures.find((f) => f.memberId === m5)).toEqual({
      memberId: m5,
      kid: null,
      reason: "MALFORMED_ENVELOPE",
    });
    expect(allFailures.find((f) => f.memberId === m6)).toEqual({
      memberId: m6,
      kid: "kem-v1",
      reason: "ROTATION_FAILED",
    });

    // Without kem-v0 in keyring, m4 reports UNKNOWN_KID without halting.
    const unknownKidPass = await rotateTotpEnvelopesBatch(
      db,
      [{ kid: "kem-v2", privateKey: k2.privateKey }],
      { newRecipient: { kid: "kem-v2", publicKey: k2.publicKey } },
    );
    expect(unknownKidPass.failures.find((f) => f.memberId === m4)).toEqual({
      memberId: m4,
      kid: "kem-v0",
      reason: "UNKNOWN_KID",
    });

    // Wrong private key for kem-v0 triggers ROTATION_FAILED.
    const wrongKeyPass = await rotateTotpEnvelopesBatch(
      db,
      [{ kid: "kem-v0", privateKey: kWrong.privateKey }],
      {
        newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
        fromKids: ["kem-v0"],
      },
    );
    expect(wrongKeyPass.failures.find((f) => f.memberId === m4)).toEqual({
      memberId: m4,
      kid: "kem-v0",
      reason: "ROTATION_FAILED",
    });

    // Rotate m4 with the real kem-v0 key.
    const m4Pass = await rotateTotpEnvelopesBatch(
      db,
      [{ kid: "kem-v0", privateKey: k0.privateKey }],
      {
        newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
        fromKids: ["kem-v0"],
      },
    );
    expect(m4Pass.rotated).toBe(1);

    // Idempotent re-run with empty keyring skips all kem-v2 rows (m1..m4).
    const idem = await rotateTotpEnvelopesBatch(db, [], {
      newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
    });
    expect(idem.rotated).toBe(0);
    expect(idem.skipped).toBe(4);
    expect(idem.failed).toBe(2);

    // Post-retirement: m1, m2, m3 all verify with ONLY kem-v2 in keyring.
    for (const [id, secret] of [
      [m1, e1.secretBase32],
      [m2, e2.secretBase32],
      [m3, e3.secretBase32],
    ] as const) {
      const code = (await generateTotpCode(secret, { timestampSeconds: ts + 30 })).code;
      expect(
        (
          await verifyMemberTotp(db, {
            memberId: id,
            code,
            keyring: [{ kid: "kem-v2", privateKey: k2.privateKey }],
            timestampSeconds: ts + 30,
          })
        ).valid,
      ).toBe(true);
    }

    // Invalid option validation.
    await expect(
      rotateTotpEnvelopesBatch(db, [], {
        newRecipient: { kid: "bad kid!", publicKey: k2.publicKey },
      }),
    ).rejects.toThrow(/newRecipient\.kid/);
    await expect(
      rotateTotpEnvelopesBatch(db, [], {
        newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
        batchSize: 0,
      }),
    ).rejects.toThrow(/batchSize/);
    await expect(
      rotateTotpEnvelopesBatch(db, [], {
        newRecipient: { kid: "kem-v2", publicKey: k2.publicKey },
        maxBatches: 0,
      }),
    ).rejects.toThrow(/maxBatches/);
  });
});

describe("PQ-13 tools/pq-keygen.mjs CLI", () => {
  it("passes --self-test and emits public-only JSON on --dry-run", () => {
    const selfTest = runNode([KEYGEN_SCRIPT, "--self-test"]);
    expect(selfTest.status).toBe(0);
    expect(JSON.parse(selfTest.stdout)).toMatchObject({ ok: true });

    const dsaDry = runNode([KEYGEN_SCRIPT, "--type", "ml-dsa-65", "--kid", "dsa-2026", "--dry-run", "--wrangler"]);
    expect(dsaDry.status).toBe(0);
    const dsaOut = JSON.parse(dsaDry.stdout) as {
      type: string;
      kid: string;
      secret_name: string;
      secret_bytes: number;
      public_jwk: { kty: string; alg: string; use: string; kid: string; pub: string };
      delivery: string;
      wrangler_command: string[];
    };
    expect(dsaOut.type).toBe("ml-dsa-65");
    expect(dsaOut.secret_name).toBe("PQ_SIGNING_SEED_V2");
    expect(dsaOut.secret_bytes).toBe(ML_DSA_65_SEED_BYTES);
    expect(dsaOut.public_jwk).toMatchObject({ kty: "AKP", alg: "ML-DSA-65", use: "sig", kid: "dsa-2026" });
    expect("priv" in dsaOut.public_jwk).toBe(false);
    expect(dsaOut.delivery).toBe("dry-run");
    expect(dsaOut.wrangler_command).toEqual([
      "npx",
      "--no-install",
      "wrangler",
      "secret",
      "put",
      "PQ_SIGNING_SEED_V2",
    ]);

    const kemDry = runNode([KEYGEN_SCRIPT, "--type", "ml-kem-768", "--kid", "kem-2026", "--dry-run"]);
    expect(kemDry.status).toBe(0);
    const kemOut = JSON.parse(kemDry.stdout) as {
      secret_name: string;
      secret_bytes: number;
      public_jwk: { kty: string; alg: string; use: string; kid: string; pub: string };
    };
    expect(kemOut.secret_name).toBe("PQ_KEM_PRIVATE_SEED_V1");
    expect(kemOut.secret_bytes).toBe(ML_KEM_768_SEED_BYTES);
    expect(kemOut.public_jwk).toMatchObject({ kty: "AKP", alg: "ML-KEM-768", use: "enc", kid: "kem-2026" });

    const pepDry = runNode([KEYGEN_SCRIPT, "--type", "pepper", "--dry-run"]);
    expect(pepDry.status).toBe(0);
    const pepOut = JSON.parse(pepDry.stdout) as {
      secret_name: string;
      public_jwk: unknown;
      public_sha256: unknown;
    };
    expect(pepOut.secret_name).toBe("PASSWORD_PEPPER");
    expect(pepOut.public_jwk).toBeNull();
    expect(pepOut.public_sha256).toBeNull();
  });

  it("pipes raw seed over stdin to --wrangler-bin and writes atomic 0600 files without overwrite or symlinks", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "pq-keygen-test-"));
    try {
      const capturedPath = path.join(tmpDir, "captured-stdin.txt");
      const capturedArgsPath = path.join(tmpDir, "captured-args.json");
      const stubBin = path.join(tmpDir, "wrangler-stub.mjs");
      writeFileSync(
        stubBin,
        `#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
const input = readFileSync(0, "utf8");
writeFileSync(${JSON.stringify(capturedPath)}, input, "utf8");
writeFileSync(${JSON.stringify(capturedArgsPath)}, JSON.stringify(process.argv.slice(2)), "utf8");
`,
        "utf8",
      );
      chmodSync(stubBin, 0o700);

      // 1. ML-DSA-65 piped to wrangler stub
      const dsaRun = runNode([
        KEYGEN_SCRIPT,
        "--type",
        "ml-dsa-65",
        "--kid",
        "stub-dsa",
        "--secret-name",
        "PQ_SIGNING_SEED_V2",
        "--wrangler",
        "--wrangler-bin",
        stubBin,
        "--env",
        "staging",
      ]);
      expect(dsaRun.status).toBe(0);
      const pipedSeed = readFileSync(capturedPath, "utf8");
      expect(dsaRun.stdout).not.toContain(pipedSeed);
      expect(dsaRun.stderr).not.toContain(pipedSeed);
      const stubArgs = JSON.parse(readFileSync(capturedArgsPath, "utf8")) as string[];
      expect(stubArgs).toEqual(["secret", "put", "PQ_SIGNING_SEED_V2", "--env", "staging"]);

      const dsaOut = JSON.parse(dsaRun.stdout) as {
        public_jwk: { kty: string; alg: string; pub: string };
      };
      const privKey = await importMlDsa65PrivateKey(pipedSeed, { format: "raw-seed" });
      const pubKey = await importMlDsa65PublicKey(dsaOut.public_jwk as JsonWebKey, { format: "jwk" });
      const msg = new TextEncoder().encode("verify-keygen-seed");
      const sig = await crypto.subtle.sign("ML-DSA-65" as AlgorithmIdentifier, privKey, msg);
      expect(await crypto.subtle.verify("ML-DSA-65" as AlgorithmIdentifier, pubKey, sig, msg)).toBe(
        true,
      );

      // 2. ML-KEM-768 written to atomic 0600 file
      const kemFile = path.join(tmpDir, "kem.secret");
      const kemRun = runNode([
        KEYGEN_SCRIPT,
        "--type",
        "ml-kem-768",
        "--kid",
        "file-kem",
        "--out-file",
        kemFile,
      ]);
      expect(kemRun.status).toBe(0);
      expect(statSync(kemFile).mode & 0o777).toBe(0o600);
      const kemSeed = readFileSync(kemFile, "utf8");
      expect(kemRun.stdout).not.toContain(kemSeed);
      const kemOut = JSON.parse(kemRun.stdout) as {
        public_jwk: { kty: string; alg: string; pub: string };
      };
      const kemPriv = await importMlKem768PrivateKey(kemSeed, { format: "raw-seed" });
      const kemPub = await importMlKem768PublicKey(kemOut.public_jwk as JsonWebKey, { format: "jwk" });
      expect(kemPriv.type).toBe("private");
      expect(kemPub.type).toBe("public");

      // Refuses overwrite
      const overwriteRun = runNode([KEYGEN_SCRIPT, "--type", "pepper", "--out-file", kemFile]);
      expect(overwriteRun.status).toBe(1);

      // Refuses symlink target
      const symlinkTarget = path.join(tmpDir, "symlink-target.secret");
      symlinkSync(path.join(tmpDir, "does-not-exist"), symlinkTarget);
      const symlinkRun = runNode([KEYGEN_SCRIPT, "--type", "pepper", "--out-file", symlinkTarget]);
      expect(symlinkRun.status).toBe(1);

      // Rejects combining --wrangler and --out-file
      const comboRun = runNode([
        KEYGEN_SCRIPT,
        "--type",
        "pepper",
        "--wrangler",
        "--out-file",
        path.join(tmpDir, "combo.secret"),
      ]);
      expect(comboRun.status).toBe(2);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("PQ-13 tools/verify-edge-pq.mjs CLI", () => {
  it("passes --self-test, supports --dry-run, and rejects non-loopback HTTP", () => {
    const selfTest = runNode([VERIFY_EDGE_SCRIPT, "--self-test"]);
    expect(selfTest.status).toBe(0);
    expect(JSON.parse(selfTest.stdout)).toMatchObject({ ok: true });

    const dry = runNode([
      VERIFY_EDGE_SCRIPT,
      "--dry-run",
      "https://auth.example.org/tenant",
      "--tls-endpoint",
      "/api/tls",
    ]);
    expect(dry.status).toBe(0);
    const dryJson = JSON.parse(dry.stdout) as {
      ok: boolean;
      dry_run: boolean;
      probes: {
        discovery: string;
        jwks: string;
        protectedResource: string;
        tlsEndpoint: string;
      };
    };
    expect(dryJson.ok).toBe(true);
    expect(dryJson.dry_run).toBe(true);
    expect(dryJson.probes).toEqual({
      expectedIssuer: "https://auth.example.org/tenant",
      discovery: "https://auth.example.org/tenant/.well-known/openid-configuration",
      jwks: "https://auth.example.org/tenant/.well-known/jwks.json",
      protectedResource: "https://auth.example.org/.well-known/oauth-protected-resource",
      tlsEndpoint: "https://auth.example.org/api/tls",
    });

    const customPrm = runNode([
      VERIFY_EDGE_SCRIPT,
      "--dry-run",
      "https://auth.example.org/tenant",
      "--resource-metadata-path",
      "/tenant/.well-known/oauth-protected-resource",
    ]);
    expect(customPrm.status).toBe(0);
    expect(JSON.parse(customPrm.stdout).probes.protectedResource).toBe(
      "https://auth.example.org/tenant/.well-known/oauth-protected-resource",
    );

    const insecure = runNode([VERIFY_EDGE_SCRIPT, "http://auth.example.org"]);
    expect(insecure.status).toBe(2);

    const backslashEndpoint = runNode([
      VERIFY_EDGE_SCRIPT,
      "--dry-run",
      "https://auth.example.org",
      "--tls-endpoint",
      "/\\evil.example.org",
    ]);
    expect(backslashEndpoint.status).toBe(2);
  });

  it("validates a path-based loopback issuer and flags leaked private fields or classical TLS", async () => {
    const pair = (await crypto.subtle.generateKey(
      "ML-DSA-65" as AlgorithmIdentifier,
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const pubB64 = Buffer.from(
      new Uint8Array(await crypto.subtle.exportKey("raw-public" as "raw", pair.publicKey)),
    ).toString("base64url");

    let mode:
      | "valid"
      | "leaked-priv"
      | "classical"
      | "cross-origin-jwks"
      | "wrong-issuer"
      | "enc-use-only" = "valid";
    let baseOrigin = "";

    const server = http.createServer((req, res) => {
      const headers = {
        "Content-Type": "application/json",
        "X-Content-Type-Options": "nosniff",
        "X-PQ-TLS-Status": mode === "classical" ? "classical:X25519" : "pq:X25519MLKEM768",
        "Cache-Control": "public, max-age=300",
      };
      if (req.url === "/tenant/.well-known/openid-configuration") {
        res.writeHead(200, headers);
        res.end(
          JSON.stringify({
            issuer: mode === "wrong-issuer" ? `${baseOrigin}/other` : `${baseOrigin}/tenant`,
            authorization_endpoint: `${baseOrigin}/tenant/api/federation/authorize`,
            token_endpoint: `${baseOrigin}/tenant/api/federation/token`,
            jwks_uri:
              mode === "cross-origin-jwks"
                ? "http://127.0.0.1:1/cross-origin-jwks.json"
                : `${baseOrigin}/tenant/.well-known/jwks.json`,
            id_token_signing_alg_values_supported: ["ML-DSA-65"],
            code_challenge_methods_supported: ["S256"],
          }),
        );
        return;
      }
      if (req.url === "/tenant/.well-known/jwks.json") {
        res.writeHead(200, headers);
        const key: Record<string, string> = {
          kty: "AKP",
          alg: "ML-DSA-65",
          use: mode === "enc-use-only" ? "enc" : "sig",
          kid: "tenant-k1",
          pub: pubB64,
        };
        if (mode === "leaked-priv") key["priv"] = "LEAKED";
        res.end(JSON.stringify({ keys: [key] }));
        return;
      }
      if (req.url === "/.well-known/oauth-protected-resource") {
        res.writeHead(200, headers);
        res.end(
          JSON.stringify({
            resource: `${baseOrigin}/mcp`,
            authorization_servers: [baseOrigin],
            bearer_methods_supported: ["header"],
            scopes_supported: ["mcp:read"],
          }),
        );
        return;
      }
      if (req.url === "/tenant/.well-known/oauth-protected-resource") {
        res.writeHead(200, headers);
        res.end(
          JSON.stringify({
            resource: `${baseOrigin}/tenant/mcp`,
            authorization_servers: [`${baseOrigin}/tenant`],
            bearer_methods_supported: ["header"],
            scopes_supported: ["mcp:read"],
          }),
        );
        return;
      }
      res.writeHead(404, headers);
      res.end("{}");
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as { port: number };
    baseOrigin = `http://127.0.0.1:${addr.port}`;

    try {
      const ok = await runNodeAsync([
        VERIFY_EDGE_SCRIPT,
        "--allow-http-loopback",
        "--require-pq-tls",
        `${baseOrigin}/tenant`,
      ]);
      expect(ok.status).toBe(0);
      expect(JSON.parse(ok.stdout)).toMatchObject({ ok: true });

      mode = "leaked-priv";
      const priv = await runNodeAsync([
        VERIFY_EDGE_SCRIPT,
        "--allow-http-loopback",
        `${baseOrigin}/tenant`,
      ]);
      expect(priv.status).toBe(1);
      expect(priv.stdout).toContain("forbidden private field");

      mode = "classical";
      const classical = await runNodeAsync([
        VERIFY_EDGE_SCRIPT,
        "--allow-http-loopback",
        "--require-pq-tls",
        `${baseOrigin}/tenant`,
      ]);
      expect(classical.status).toBe(1);
      expect(classical.stdout).toContain("classical:X25519");

      mode = "cross-origin-jwks";
      const crossOrigin = await runNodeAsync([
        VERIFY_EDGE_SCRIPT,
        "--allow-http-loopback",
        `${baseOrigin}/tenant`,
      ]);
      expect(crossOrigin.status).toBe(1);
      expect(crossOrigin.stdout).toContain("does not match discovery origin");

      mode = "wrong-issuer";
      const wrongIss = await runNodeAsync([
        VERIFY_EDGE_SCRIPT,
        "--allow-http-loopback",
        `${baseOrigin}/tenant`,
      ]);
      expect(wrongIss.status).toBe(1);
      expect(wrongIss.stdout).toContain("does not match expected");

      mode = "enc-use-only";
      const encUse = await runNodeAsync([
        VERIFY_EDGE_SCRIPT,
        "--allow-http-loopback",
        `${baseOrigin}/tenant`,
      ]);
      expect(encUse.status).toBe(1);
      expect(encUse.stdout).toContain("ML-DSA-65");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 20_000);
});
