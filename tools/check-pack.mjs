#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Verify npm pack allowlist, clean tarball install (no .npmrc), runtime ESM
// imports across every package.json export, TypeScript NodeNext and Bundler
// resolution, and packed-tarball typecheck of examples/cloudflare-worker/.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const NPM_CMD = process.platform === "win32" ? "npm.cmd" : "npm";
const TSC_JS = join(ROOT, "node_modules", "typescript", "bin", "tsc");

function runNpm(args, options) {
  const npmExecPath = process.env.npm_execpath;
  if (npmExecPath && existsSync(npmExecPath)) {
    return execFileSync(process.execPath, [npmExecPath, ...args], options);
  }
  return execFileSync(NPM_CMD, args, {
    ...options,
    shell: process.platform === "win32",
  });
}

function runTsc(args, options) {
  return execFileSync(process.execPath, [TSC_JS, ...args], options);
}

const EXPECTED_EXPORTS = [
  ".",
  "./core",
  "./cloudflare-d1",
  "./cloudflare-do",
  "./webauthn",
  "./totp",
  "./oauth",
  "./ai-connectors",
  "./federation",
  "./router",
];

const EXPECTED_MIGRATIONS = [
  "migrations/0001_core_auth.sql",
  "migrations/0002_webauthn_totp.sql",
  "migrations/0003_ai_connectors.sql",
  "migrations/0004_federation.sql",
  "migrations/0005_ai_grant_refresh_scopes.sql",
];

const EXPECTED_ROOT_FILES = [
  "package.json",
  "LICENSE",
  "README.md",
  "CHANGELOG.md",
  "SECURITY.md",
  "THREAT-MODEL.md",
  "llms.txt",
];

const FORBIDDEN_EXACT = new Set([
  "tsconfig.json",
  "tsconfig.build.json",
  "package-lock.json",
  "Cargo.toml",
  "Cargo.lock",
  "rust-toolchain.toml",
  "rustfmt.toml",
  "vitest.config.ts",
  "wrangler.jsonc",
  ".gitleaks.toml",
  ".nvmrc",
  ".npmrc",
  "AGENTS.md",
  "CLAUDE.md",
]);

function isForbiddenPackedPath(filePath) {
  return (
    /^(test|tools|crates|examples|docs|\.github)\//.test(filePath) ||
    /\.test\.(m?js|ts)$/.test(filePath) ||
    FORBIDDEN_EXACT.has(filePath) ||
    filePath.startsWith(".env") ||
    filePath === ".dev.vars"
  );
}

function parsePackEntry(rawJson, label) {
  const parsed = JSON.parse(rawJson);
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === "object"
      ? Object.values(parsed)
      : [];
  assert.equal(entries.length, 1, `Expected single ${label} JSON entry`);
  const [entry] = entries;
  assert.ok(
    entry && typeof entry.filename === "string" && Array.isArray(entry.files),
    `Invalid ${label} JSON entry`,
  );
  return entry;
}

function normalizeRelative(p) {
  return p.replace(/^\.\//, "");
}

function main() {
  assert.ok(existsSync(TSC_JS), `Missing local TypeScript compiler at ${TSC_JS}. Run npm ci.`);

  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  const examplePkg = JSON.parse(
    readFileSync(join(ROOT, "examples", "cloudflare-worker", "package.json"), "utf8"),
  );
  const expectedExampleRange = `^${pkg.version}`;
  assert.equal(
    examplePkg.dependencies?.[pkg.name],
    expectedExampleRange,
    `examples/cloudflare-worker/package.json must depend on ${pkg.name}@${expectedExampleRange}`,
  );
  const exportKeys = Object.keys(pkg.exports ?? {}).sort();
  assert.deepEqual(
    exportKeys,
    [...EXPECTED_EXPORTS].sort(),
    `Unexpected package.json exports: ${exportKeys.join(", ")}`,
  );

  // Ensure built output exists before packing (npm pack also triggers prepare).
  if (!existsSync(join(ROOT, "dist", "packages", "core", "index.js"))) {
    runNpm(["run", "build"], { cwd: ROOT, stdio: "inherit" });
  }

  // Validate npm pack --dry-run --json output first.
  const dryRunJson = runNpm(["pack", "--dry-run", "--json"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  const dryRunEntry = parsePackEntry(dryRunJson, "npm pack --dry-run");
  const dryRunPaths = new Set(dryRunEntry.files.map((f) => f.path));

  const tmpRoot = mkdtempSync(join(tmpdir(), "pq-auth-pack-check-"));
  const packDir = join(tmpRoot, "pack");
  const consumerDir = join(tmpRoot, "consumer");
  const exampleCopyDir = join(consumerDir, "example-worker");

  try {
    mkdirSync(packDir, { recursive: true });
    mkdirSync(consumerDir, { recursive: true });
    mkdirSync(exampleCopyDir, { recursive: true });

    const packJson = runNpm(["pack", "--json", "--pack-destination", packDir], {
      cwd: ROOT,
      encoding: "utf8",
    });
    const entry = parsePackEntry(packJson, "npm pack");
    const tarballPath = join(packDir, entry.filename);
    assert.ok(existsSync(tarballPath), `Missing tarball: ${tarballPath}`);

    const actual = new Set(entry.files.map((f) => f.path));
    assert.deepEqual(
      [...actual].sort(),
      [...dryRunPaths].sort(),
      "npm pack --dry-run file list differs from actual tarball",
    );

    // Every declared export JS and .d.ts file must be packed.
    for (const [subpath, spec] of Object.entries(pkg.exports)) {
      assert.ok(spec && typeof spec === "object", `Invalid export entry for ${subpath}`);
      const defaultPath = normalizeRelative(spec.default);
      const typesPath = normalizeRelative(spec.types);
      assert.ok(actual.has(defaultPath), `Missing JS export for ${subpath}: ${defaultPath}`);
      assert.ok(actual.has(typesPath), `Missing types export for ${subpath}: ${typesPath}`);
    }

    for (const requiredFile of [...EXPECTED_ROOT_FILES, ...EXPECTED_MIGRATIONS]) {
      assert.ok(actual.has(requiredFile), `Missing required file in tarball: ${requiredFile}`);
    }

    const forbidden = [...actual].filter(isForbiddenPackedPath).sort();
    assert.equal(forbidden.length, 0, `Forbidden files leaked into tarball: ${forbidden.join(", ")}`);

    // Clean consumer project with default npm settings (no .npmrc).
    writeFileSync(
      join(consumerDir, "package.json"),
      `${JSON.stringify({ name: "pq-auth-pack-consumer", private: true, type: "module" }, null, 2)}\n`,
      "utf8",
    );

    runNpm(
      ["install", "--prefer-offline", "--no-audit", "--no-fund", "--ignore-scripts", tarballPath],
      { cwd: consumerDir, encoding: "utf8" },
    );

    // Runtime ESM import smoke test across all 10 package.json exports.
    const runtimeSmoke = `
import assert from "node:assert/strict";
import {
  COMPATIBLE_D1_AUTH_TABLES,
  HOST_ONLY_COOKIES,
  ISOLATED_TENANT_TABLES,
  PQ_ALGORITHMS,
  REQUIRED_WRANGLER_COMPATIBILITY_FLAG,
} from "@colorado-startups/post-quantum-encrypted-logins";
import { generateMlDsa65KeyPair, generateMlKem768KeyPair } from "@colorado-startups/post-quantum-encrypted-logins/core";
import { createD1AuthHandlers, requireStepUp } from "@colorado-startups/post-quantum-encrypted-logins/cloudflare-d1";
import {
  AUTH_MIGRATIONS,
  DEFAULT_AUTH_SWEEP_INTERVAL_MS,
  createDurableObjectAuthDb,
  createDurableObjectAuthSweeper,
  ensureAuthSweepAlarm,
  handleAuthSweepAlarm,
} from "@colorado-startups/post-quantum-encrypted-logins/cloudflare-do";
import { COSE_ALG_ML_DSA_65, createWebAuthnHandlers } from "@colorado-startups/post-quantum-encrypted-logins/webauthn";
import { createTotpHandlers, rotateTotpEnvelopesBatch } from "@colorado-startups/post-quantum-encrypted-logins/totp";
import { OAUTH_PROVIDER_IDS, createOAuthHandlers } from "@colorado-startups/post-quantum-encrypted-logins/oauth";
import { AI_CLIENTS, AI_CLIENT_IDS, createAiConnectorHandlers, resolveAiClientId } from "@colorado-startups/post-quantum-encrypted-logins/ai-connectors";
import { VERIFIED_SESSION_HEADER, createFederationIdpHandlers } from "@colorado-startups/post-quantum-encrypted-logins/federation";
import { createPqAuthRouter, createPqAuthWorker, handleScheduledCleanup } from "@colorado-startups/post-quantum-encrypted-logins/router";

assert.equal(PQ_ALGORITHMS.signing, "ML-DSA-65");
assert.equal(PQ_ALGORITHMS.kem, "ML-KEM-768");
assert.equal(REQUIRED_WRANGLER_COMPATIBILITY_FLAG, "webcrypto_modern_algorithms");
assert.equal(HOST_ONLY_COOKIES.session, "cs_session");
assert.equal(ISOLATED_TENANT_TABLES.includes("founders_waitlist"), true);
assert.equal(COMPATIBLE_D1_AUTH_TABLES.includes("founders_waitlist"), false);
assert.equal(typeof generateMlDsa65KeyPair, "function");
assert.equal(typeof generateMlKem768KeyPair, "function");
assert.equal(typeof createD1AuthHandlers, "function");
assert.equal(typeof requireStepUp, "function");
assert.equal(AUTH_MIGRATIONS.length, 5);
assert.equal(DEFAULT_AUTH_SWEEP_INTERVAL_MS, 3_600_000);
assert.equal(typeof createDurableObjectAuthDb, "function");
assert.equal(typeof createDurableObjectAuthSweeper, "function");
assert.equal(typeof ensureAuthSweepAlarm, "function");
assert.equal(typeof handleAuthSweepAlarm, "function");
assert.equal(COSE_ALG_ML_DSA_65, -49);
assert.equal(typeof createWebAuthnHandlers, "function");
assert.equal(typeof createTotpHandlers, "function");
assert.equal(typeof rotateTotpEnvelopesBatch, "function");
assert.equal(OAUTH_PROVIDER_IDS.length, 15);
assert.equal(typeof createOAuthHandlers, "function");
assert.equal(AI_CLIENT_IDS.length, 23);
assert.equal(typeof AI_CLIENTS, "object");
assert.equal(resolveAiClientId("gemini-cli"), "gemini");
assert.equal(typeof createAiConnectorHandlers, "function");
assert.equal(VERIFIED_SESSION_HEADER, "X-CS-Verified-Session");
assert.equal(typeof createFederationIdpHandlers, "function");
assert.equal(typeof createPqAuthWorker, "function");
assert.equal(typeof handleScheduledCleanup, "function");
const router = createPqAuthRouter({ coreAuth: true });
assert.equal(typeof router.fetch, "function");
assert.equal(typeof router.scheduled, "function");
`;

    execFileSync(process.execPath, ["--input-type=module", "-e", runtimeSmoke], {
      cwd: consumerDir,
      encoding: "utf8",
    });

    // Strict TypeScript NodeNext and Bundler resolution checks across all 10 exports.
    const typeSmokeSource = `
import {
  COMPATIBLE_D1_AUTH_TABLES,
  ISOLATED_TENANT_TABLES,
  PQ_ALGORITHMS,
  type PqAlgorithm,
} from "@colorado-startups/post-quantum-encrypted-logins";
import {
  generateMlDsa65KeyPair,
  type DualVerifyKeyring,
} from "@colorado-startups/post-quantum-encrypted-logins/core";
import {
  createD1AuthHandlers,
  type D1AuthEnv,
} from "@colorado-startups/post-quantum-encrypted-logins/cloudflare-d1";
import {
  AUTH_MIGRATIONS,
  DEFAULT_AUTH_SWEEP_INTERVAL_MS,
  createDurableObjectAuthDb,
  createDurableObjectAuthSweeper,
  ensureAuthSweepAlarm,
  handleAuthSweepAlarm,
  type AuthMigration,
  type AuthSweepAlarmResult,
} from "@colorado-startups/post-quantum-encrypted-logins/cloudflare-do";
import {
  createWebAuthnHandlers,
  type WebAuthnHandlerOptions,
} from "@colorado-startups/post-quantum-encrypted-logins/webauthn";
import {
  rotateTotpEnvelopesBatch,
  type TotpHandlerOptions,
} from "@colorado-startups/post-quantum-encrypted-logins/totp";
import {
  OAUTH_PROVIDER_IDS,
  createOAuthHandlers,
  type OAuthProviderId,
} from "@colorado-startups/post-quantum-encrypted-logins/oauth";
import {
  AI_CLIENTS,
  resolveAiClientId,
  type AiClientId,
} from "@colorado-startups/post-quantum-encrypted-logins/ai-connectors";
import {
  createFederationIdpHandlers,
  type FederationSigningKeyring,
} from "@colorado-startups/post-quantum-encrypted-logins/federation";
import {
  createPqAuthRouter,
  handleScheduledCleanup,
  type PqAuthRouterConfig,
} from "@colorado-startups/post-quantum-encrypted-logins/router";

const alg: PqAlgorithm = PQ_ALGORITHMS.signing;
const client: AiClientId | null = resolveAiClientId("gemini-cli");
const migration: AuthMigration | undefined = AUTH_MIGRATIONS[0];
const provider: OAuthProviderId | undefined = OAUTH_PROVIDER_IDS[0];
const config: PqAuthRouterConfig = { coreAuth: true };
const router = createPqAuthRouter(config);

export type CheckTypes = {
  alg: typeof alg;
  client: typeof client;
  migration: typeof migration;
  provider: typeof provider;
  tables: typeof COMPATIBLE_D1_AUTH_TABLES;
  isolated: typeof ISOLATED_TENANT_TABLES;
  clients: typeof AI_CLIENTS;
  router: typeof router;
  cleanup: typeof handleScheduledCleanup;
  gen: typeof generateMlDsa65KeyPair;
  d1: typeof createD1AuthHandlers;
  d1Env: D1AuthEnv;
  doDb: typeof createDurableObjectAuthDb;
  doSweepInterval: typeof DEFAULT_AUTH_SWEEP_INTERVAL_MS;
  doSweeper: typeof createDurableObjectAuthSweeper;
  doEnsureAlarm: typeof ensureAuthSweepAlarm;
  doHandleAlarm: typeof handleAuthSweepAlarm;
  doSweepResult: AuthSweepAlarmResult;
  webauthn: typeof createWebAuthnHandlers;
  webauthnOpts: WebAuthnHandlerOptions;
  totp: typeof rotateTotpEnvelopesBatch;
  totpOpts: TotpHandlerOptions;
  oauth: typeof createOAuthHandlers;
  fed: typeof createFederationIdpHandlers;
  fedKeyring: FederationSigningKeyring;
  verifyKeyring: DualVerifyKeyring;
};
`;

    writeFileSync(join(consumerDir, "smoke-types.ts"), typeSmokeSource, "utf8");

    const baseCompilerOptions = {
      target: "ESNext",
      lib: ["ESNext", "WebWorker"],
      strict: true,
      noUncheckedIndexedAccess: true,
      exactOptionalPropertyTypes: true,
      noImplicitOverride: true,
      verbatimModuleSyntax: true,
      isolatedModules: true,
      skipLibCheck: false,
      noEmit: true,
    };

    const nodeNextConfigPath = join(consumerDir, "tsconfig.nodenext.json");
    writeFileSync(
      nodeNextConfigPath,
      JSON.stringify(
        {
          compilerOptions: {
            ...baseCompilerOptions,
            module: "NodeNext",
            moduleResolution: "NodeNext",
          },
          include: ["smoke-types.ts"],
        },
        null,
        2,
      ),
      "utf8",
    );

    const bundlerConfigPath = join(consumerDir, "tsconfig.bundler.json");
    writeFileSync(
      bundlerConfigPath,
      JSON.stringify(
        {
          compilerOptions: {
            ...baseCompilerOptions,
            module: "ESNext",
            moduleResolution: "Bundler",
          },
          include: ["smoke-types.ts"],
        },
        null,
        2,
      ),
      "utf8",
    );

    runTsc(["--noEmit", "-p", nodeNextConfigPath], {
      cwd: consumerDir,
      stdio: "inherit",
    });
    runTsc(["--noEmit", "-p", bundlerConfigPath], {
      cwd: consumerDir,
      stdio: "inherit",
    });

    // Typecheck the standalone Cloudflare Worker example directly against the packed tarball.
    cpSync(join(ROOT, "examples", "cloudflare-worker", "src"), join(exampleCopyDir, "src"), {
      recursive: true,
    });
    cpSync(
      join(ROOT, "examples", "cloudflare-worker", "tsconfig.json"),
      join(exampleCopyDir, "tsconfig.json"),
    );
    runTsc(["--noEmit", "-p", join(exampleCopyDir, "tsconfig.json")], {
      cwd: exampleCopyDir,
      stdio: "inherit",
    });

    process.stdout.write(
      `check-pack: OK (${entry.filename}, ${actual.size} files, ${EXPECTED_EXPORTS.length} exports, NodeNext + Bundler + example-worker verified)\n`,
    );
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main();
