import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  AUTH_MIGRATIONS,
  ALL_AUTH_SCHEMA_STATEMENTS,
} from "../../packages/cloudflare-do/index.js";
import {
  COMPATIBLE_D1_AUTH_TABLES,
  HOST_ONLY_COOKIES,
  ISOLATED_TENANT_TABLES,
  PQ_ALGORITHMS,
  REQUIRED_WRANGLER_COMPATIBILITY_FLAG,
} from "../../packages/core/index.js";
import { MFA_D1_TABLES, MFA_SCHEMA_STATEMENTS } from "../../packages/webauthn/index.js";

describe("architecture contracts", () => {
  it("exports the expected post-quantum algorithm identifiers", () => {
    expect(PQ_ALGORITHMS).toEqual({
      signing: "ML-DSA-65",
      kem: "ML-KEM-768",
      tlsKeyExchangeGroup: "X25519MLKEM768",
      aead: "AES-256-GCM",
      kdf: "HKDF-SHA-256",
      legacyMac: "HMAC-SHA256",
    });
    expect(REQUIRED_WRANGLER_COMPATIBILITY_FLAG).toBe("webcrypto_modern_algorithms");
  });

  it("keeps compatible D1 auth tables strictly isolated from founders_waitlist", () => {
    expect(COMPATIBLE_D1_AUTH_TABLES).toEqual([
      "community_members",
      "member_sessions",
      "member_auth_tokens",
      "member_preferences",
      "member_sources",
      "email_suppressions",
      "member_quests",
      "member_oauth_identities",
    ]);

    for (const isolated of ISOLATED_TENANT_TABLES) {
      expect(COMPATIBLE_D1_AUTH_TABLES).not.toContain(isolated);
    }
    expect(ISOLATED_TENANT_TABLES).toContain("founders_waitlist");
  });

  it("declares host-only session cookie names", () => {
    expect(HOST_ONLY_COOKIES.session).toBe("cs_session");
    expect(HOST_ONLY_COOKIES.loggedInHint).toBe("cs_logged_in");
  });

  it("ships dist/ and migrations/ in package.json files allowlist", () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
      files: string[];
    };
    expect(pkg.files).toContain("dist/");
    expect(pkg.files).toContain("migrations/");
  });

  it("exports MFA_SCHEMA_STATEMENTS matching migrations/0002_webauthn_totp.sql", () => {
    const normalize = (sql: string) => sql.replace(/\s+/g, " ").trim();
    const rawSql = readFileSync(
      new URL("../../migrations/0002_webauthn_totp.sql", import.meta.url),
      "utf8",
    );
    const migrationStatements = rawSql
      .split("\n")
      .filter((line) => !line.trimStart().startsWith("--"))
      .join("\n")
      .split(";")
      .map(normalize)
      .filter((stmt) => stmt.length > 0);

    expect(MFA_SCHEMA_STATEMENTS).toHaveLength(8);
    expect(MFA_SCHEMA_STATEMENTS.map(normalize)).toEqual(migrationStatements);

    const combined = MFA_SCHEMA_STATEMENTS.join("\n");
    for (const table of MFA_D1_TABLES) {
      expect(combined).toContain(`CREATE TABLE IF NOT EXISTS ${table}`);
    }
    for (const isolated of ISOLATED_TENANT_TABLES) {
      expect(combined).not.toContain(isolated);
    }
  });

  it("exports ./cloudflare-do and keeps AUTH_MIGRATIONS synced with migrations/0001..0005", () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
      exports: Record<string, { types: string; default: string }>;
    };
    expect(pkg.exports["./cloudflare-do"]).toEqual({
      types: "./dist/packages/cloudflare-do/index.d.ts",
      default: "./dist/packages/cloudflare-do/index.js",
    });

    const normalize = (sql: string) => sql.replace(/\s+/g, " ").trim();
    const parseMigrationFile = (filename: string): string[] => {
      const rawSql = readFileSync(
        new URL(`../../migrations/${filename}`, import.meta.url),
        "utf8",
      );
      return rawSql
        .split("\n")
        .filter((line) => !line.trimStart().startsWith("--"))
        .join("\n")
        .split(";")
        .map(normalize)
        .filter((stmt) => stmt.length > 0);
    };

    expect(AUTH_MIGRATIONS.map((m) => m.id)).toEqual([
      "0001_core_auth",
      "0002_webauthn_totp",
      "0003_ai_connectors",
      "0004_federation",
      "0005_ai_grant_refresh_scopes",
    ]);

    for (const migration of AUTH_MIGRATIONS) {
      const expected = parseMigrationFile(`${migration.id}.sql`);
      expect(migration.statements.map(normalize)).toEqual(expected);
      const combined = migration.statements.join("\n");
      for (const isolated of ISOLATED_TENANT_TABLES) {
        expect(combined).not.toContain(isolated);
      }
    }

    expect(ALL_AUTH_SCHEMA_STATEMENTS).toHaveLength(
      AUTH_MIGRATIONS.reduce((sum, m) => sum + m.statements.length, 0),
    );
  });

  it("exports ./router and includes migrations/** in ci.yml standard-paths", () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
      exports: Record<string, { types: string; default: string }>;
    };
    expect(pkg.exports["./router"]).toEqual({
      types: "./dist/packages/router/index.d.ts",
      default: "./dist/packages/router/index.js",
    });

    const ciYaml = readFileSync(
      new URL("../../.github/workflows/ci.yml", import.meta.url),
      "utf8",
    );
    expect(ciYaml).toMatch(/standard-paths:\s*\|\s*(?:.*\n)*?\s*migrations\/\*\*/);
  });

  it("ships CHANGELOG.md, isolates example Worker config, and covers examples/tools in CI", () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
      files: string[];
    };
    expect(pkg.files).toContain("CHANGELOG.md");

    const exampleWranglerRaw = readFileSync(
      new URL("../../examples/cloudflare-worker/wrangler.jsonc", import.meta.url),
      "utf8",
    );
    expect(exampleWranglerRaw).toContain(`"${REQUIRED_WRANGLER_COMPATIBILITY_FLAG}"`);
    expect(exampleWranglerRaw).toContain(`"00000000-0000-0000-0000-000000000000"`);
    expect(exampleWranglerRaw).not.toContain("founders_waitlist");

    const stripped = exampleWranglerRaw
      .split("\n")
      .filter((line) => !line.trimStart().startsWith("//"))
      .join("\n");
    const exampleWrangler = JSON.parse(stripped) as {
      compatibility_flags: string[];
      observability?: { enabled?: boolean; traces?: { enabled?: boolean } };
      d1_databases?: Array<{ database_id?: string }>;
    };
    expect(exampleWrangler.compatibility_flags).toContain(REQUIRED_WRANGLER_COMPATIBILITY_FLAG);
    expect(exampleWrangler.observability?.enabled).toBe(true);
    expect(exampleWrangler.observability?.traces?.enabled).toBe(true);
    expect(exampleWrangler.d1_databases?.[0]?.database_id).toBe(
      "00000000-0000-0000-0000-000000000000",
    );

    const exampleSrc = readFileSync(
      new URL("../../examples/cloudflare-worker/src/index.ts", import.meta.url),
      "utf8",
    );
    expect(exampleSrc).not.toContain("founders_waitlist");

    const ciYaml = readFileSync(
      new URL("../../.github/workflows/ci.yml", import.meta.url),
      "utf8",
    );
    expect(ciYaml).toMatch(/standard-paths:\s*\|\s*(?:.*\n)*?\s*examples\/\*\*/);
    expect(ciYaml).toMatch(/standard-paths:\s*\|\s*(?:.*\n)*?\s*tools\/\*\*/);
  });
});
