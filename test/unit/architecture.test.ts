import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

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
});
