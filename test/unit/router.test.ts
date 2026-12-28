import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import { describe, expect, it } from "vitest";

import {
  createMemberSession,
  deleteMemberAccount,
  exportMemberData,
  hashEmailForSuppression,
  isEmailSuppressed,
  joinMember,
  pruneExpiredAuthRecords,
  type D1AuthEnv,
  type PruneExpiredAuthRecordsResult,
} from "../../packages/cloudflare-d1/index.js";
import {
  AUTH_MIGRATIONS,
  applyAuthMigrations,
  createDurableObjectAuthDb,
  type DurableObjectStorageLike,
  type SqlStorageCursorLike,
} from "../../packages/cloudflare-do/index.js";
import {
  generateMlDsa65KeyPair,
  generateMlKem768KeyPair,
} from "../../packages/core/index.js";
import {
  createPqAuthRouter,
  createPqAuthWorker,
  handleScheduledCleanup,
} from "../../packages/router/index.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "unit-router-pepper-value-only";

function createTestSqliteDb(options?: { coreOnly?: boolean }) {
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
  if (options?.coreOnly) {
    const coreMigration = AUTH_MIGRATIONS[0]!;
    for (const sql of coreMigration.statements) {
      db.exec(sql);
    }
  } else {
    applyAuthMigrations(storage);
  }
  return { rawDb: db, db: authDb };
}

function requestWithCf(
  url: string,
  init: RequestInit,
  cf?: { tlsClientKeyExchangeGroup?: string; tlsVersion?: string },
): Request {
  const req = new Request(url, init);
  if (cf !== undefined) {
    Object.defineProperty(req, "cf", { value: cf, configurable: true });
  }
  return req;
}

describe("PQ-12 unified router & lifecycle unit tests", () => {
  it("mounts all modules, enforces 404/405 with Allow headers, and isolates disabled modules", async () => {
    const { db } = createTestSqliteDb();
    const dsa = await generateMlDsa65KeyPair();
    const kem = await generateMlKem768KeyPair();
    const env: D1AuthEnv = { DB: db, PASSWORD_PEPPER: TEST_PEPPER };

    const router = createPqAuthRouter({
      coreAuth: {},
      webauthn: {
        rpId: "auth.example.org",
        rpName: "Example Auth",
        expectedOrigin: ORIGIN,
      },
      totp: {
        issuer: "Example Auth",
        recipient: { kid: "k1", publicKey: kem.publicKey },
        keyring: [{ kid: "k1", privateKey: kem.privateKey }],
      },
      oauth: {},
      aiConnectors: {
        issuer: ORIGIN,
        resource: `${ORIGIN}/mcp`,
      },
      federation: {
        issuer: ORIGIN,
        allowedAudiences: ["https://app.example.org"],
        keyring: {
          active: { kid: "f1", privateKey: dsa.privateKey, publicKey: dsa.publicKey },
          verifyKeys: [{ kid: "f1", publicKey: dsa.publicKey }],
        },
      },
    });

    // Discovery / metadata routes succeed.
    expect(
      (await router.fetch(new Request(`${ORIGIN}/api/auth/oauth/providers`), env)).status,
    ).toBe(200);
    expect((await router.fetch(new Request(`${ORIGIN}/api/ai-oauth/apps`), env)).status).toBe(200);
    expect(
      (await router.fetch(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`), env))
        .status,
    ).toBe(200);
    expect(
      (await router.fetch(new Request(`${ORIGIN}/.well-known/oauth-protected-resource`), env))
        .status,
    ).toBe(200);
    expect(
      (await router.fetch(new Request(`${ORIGIN}/.well-known/openid-configuration`), env)).status,
    ).toBe(200);
    expect((await router.fetch(new Request(`${ORIGIN}/.well-known/jwks.json`), env)).status).toBe(
      200,
    );

    // 404 on unknown route and unknown OAuth provider.
    expect((await router.fetch(new Request(`${ORIGIN}/api/auth/nonexistent`), env)).status).toBe(404);
    expect(
      (await router.fetch(new Request(`${ORIGIN}/api/auth/oauth/unknown/start`), env)).status,
    ).toBe(404);

    // 405 with exact Allow headers.
    const rLogin = await router.fetch(new Request(`${ORIGIN}/api/auth/login`), env);
    expect(rLogin.status).toBe(405);
    expect(rLogin.headers.get("Allow")).toBe("POST");

    const rMe = await router.fetch(
      new Request(`${ORIGIN}/api/auth/me`, { method: "POST" }),
      env,
    );
    expect(rMe.status).toBe(405);
    expect(rMe.headers.get("Allow")).toBe("GET");

    const rGithubCb = await router.fetch(
      new Request(`${ORIGIN}/api/auth/oauth/github/callback`, { method: "POST" }),
      env,
    );
    expect(rGithubCb.status).toBe(405);
    expect(rGithubCb.headers.get("Allow")).toBe("GET");

    const rAppleCb = await router.fetch(
      new Request(`${ORIGIN}/api/auth/oauth/apple/callback`, { method: "DELETE" }),
      env,
    );
    expect(rAppleCb.status).toBe(405);
    expect(rAppleCb.headers.get("Allow")).toBe("GET, POST");

    const rPasskey = await router.fetch(
      new Request(`${ORIGIN}/api/auth/passkey/cred-123`, { method: "GET" }),
      env,
    );
    expect(rPasskey.status).toBe(405);
    expect(rPasskey.headers.get("Allow")).toBe("DELETE");

    const rAccount = await router.fetch(
      new Request(`${ORIGIN}/api/auth/account`, { method: "POST" }),
      env,
    );
    expect(rAccount.status).toBe(405);
    expect(rAccount.headers.get("Allow")).toBe("DELETE");

    // Malformed percent-encoding on passkey delete returns 400.
    const rBadCred = await router.fetch(
      new Request(`${ORIGIN}/api/auth/passkey/%E0%A4%A`, { method: "DELETE" }),
      env,
    );
    expect(rBadCred.status).toBe(400);

    // Disabled modules return 404.
    const minimal = createPqAuthWorker({ coreAuth: true, accountLifecycle: false });
    expect((await minimal.fetch(new Request(`${ORIGIN}/api/auth/me`), env)).status).toBe(401);
    expect(
      (await minimal.fetch(new Request(`${ORIGIN}/api/auth/account`, { method: "DELETE" }), env))
        .status,
    ).toBe(404);
    expect(
      (await minimal.fetch(new Request(`${ORIGIN}/api/auth/oauth/providers`), env)).status,
    ).toBe(404);
    expect((await minimal.fetch(new Request(`${ORIGIN}/api/ai-oauth/apps`), env)).status).toBe(404);

    // Duplicate route conflict throws at init.
    expect(() =>
      createPqAuthRouter({
        coreAuth: { routePrefix: "/api/auth" },
        accountLifecycle: { routePrefix: "/api/auth" },
        federation: {
          issuer: ORIGIN,
          allowedAudiences: ["https://app.example.org"],
          routePrefix: "/api/auth",
          jwksPath: "/api/auth/me",
          keyring: {
            active: { kid: "f1", privateKey: dsa.privateKey, publicKey: dsa.publicKey },
            verifyKeys: [{ kid: "f1", publicKey: dsa.publicKey }],
          },
        },
      }),
    ).toThrow(/Duplicate route registration/);
  });

  it("applies edge TLS observe and enforce modes with strict localhost bypass", async () => {
    const { db } = createTestSqliteDb();
    const env: D1AuthEnv = { DB: db, PASSWORD_PEPPER: TEST_PEPPER };

    const observeRouter = createPqAuthRouter({
      coreAuth: true,
      tls: { mode: "observe" },
    });
    const obsRes = await observeRouter.fetch(
      requestWithCf(`${ORIGIN}/api/auth/unknown`, {}, { tlsClientKeyExchangeGroup: "X25519" }),
      env,
    );
    expect(obsRes.status).toBe(404);
    expect(obsRes.headers.get("X-PQ-TLS-Status")).toBe("classical:X25519");

    const enforceRouter = createPqAuthRouter({
      coreAuth: true,
      tls: { mode: "enforce", allowLocalhost: true },
    });
    const blockedClassical = await enforceRouter.fetch(
      requestWithCf(`${ORIGIN}/api/auth/me`, {}, { tlsClientKeyExchangeGroup: "X25519" }),
      env,
    );
    expect(blockedClassical.status).toBe(426);
    expect(blockedClassical.headers.get("X-PQ-TLS-Status")).toBe("classical:X25519");

    const blockedMissingCfRemote = await enforceRouter.fetch(
      requestWithCf(`${ORIGIN}/api/auth/me`, {}),
      env,
    );
    expect(blockedMissingCfRemote.status).toBe(426);

    const allowedPq = await enforceRouter.fetch(
      requestWithCf(
        `${ORIGIN}/api/auth/me`,
        {},
        { tlsClientKeyExchangeGroup: "X25519MLKEM768" },
      ),
      env,
    );
    expect(allowedPq.status).toBe(401);
    expect(allowedPq.headers.get("X-PQ-TLS-Status")).toBe("pq:X25519MLKEM768");

    const allowedLocal = await enforceRouter.fetch(
      new Request("http://127.0.0.1:8787/api/auth/me"),
      env,
    );
    expect(allowedLocal.status).toBe(401);
    expect(allowedLocal.headers.get("X-PQ-TLS-Status")).toBe("localhost-bypass");

    // Loopback with explicit classical cf metadata must still be blocked.
    const blockedLocalWithCf = await enforceRouter.fetch(
      requestWithCf(
        "http://127.0.0.1:8787/api/auth/me",
        {},
        { tlsClientKeyExchangeGroup: "X25519" },
      ),
      env,
    );
    expect(blockedLocalWithCf.status).toBe(426);
  });

  it("exports sanitized member data with zero secrets, hashes, seeds, or revoked/expired grants", async () => {
    const { rawDb, db } = createTestSqliteDb();
    const now = new Date("2026-12-28T12:00:00Z");
    const future = "2027-01-28T12:00:00.000Z";
    const past = "2026-12-01T12:00:00.000Z";

    const rawPassword = "super-secret-password-value";
    const joined = await joinMember(
      db,
      {
        email: "export@example.org",
        password: rawPassword,
        displayName: "Export User",
        company: "Example Co",
        newsletterOptIn: true,
        consentTerms: true,
        consentPrivacy: true,
        sourceChannel: "cli_test",
        completedQuests: ["join_community"],
      },
      { pepper: TEST_PEPPER, now },
    );
    if (!joined.created) throw new Error("Expected member creation");

    const session = await createMemberSession(db, joined.memberId, now);
    const encSecret = "pqe1.k1.SENSITIVE_ENCRYPTED_TOTP_SEED_PAYLOAD";
    const recoveryHash = "SENSITIVE_RECOVERY_CODE_HASH_VALUE";
    const passkeyCose = "SENSITIVE_PASSKEY_COSE_PUBLIC_KEY_BYTES";
    const accessHash = "SENSITIVE_AI_ACCESS_TOKEN_HASH";
    const refreshHash = "SENSITIVE_AI_REFRESH_TOKEN_HASH";

    rawDb
      .prepare(
        `INSERT INTO member_totp_factors (member_id, encrypted_secret, algorithm, digits, period, verified_at, created_at, updated_at)
         VALUES (?, ?, 'SHA-1', 6, 30, ?, ?, ?)`,
      )
      .run(joined.memberId, encSecret, now.toISOString(), now.toISOString(), now.toISOString());

    rawDb
      .prepare(
        `INSERT INTO member_recovery_codes (id, member_id, code_hash, consumed_at, created_at)
         VALUES ('rc1', ?, ?, NULL, ?), ('rc2', ?, 'consumed-hash', ?, ?)`,
      )
      .run(joined.memberId, recoveryHash, now.toISOString(), joined.memberId, now.toISOString(), now.toISOString());

    rawDb
      .prepare(
        `INSERT INTO member_passkeys (credential_id, member_id, cose_alg, public_key_cose, sign_count, transports, backup_eligible, backup_state, nickname, created_at, updated_at)
         VALUES ('pk1', ?, -49, ?, 0, '["internal"]', 1, 0, 'Laptop', ?, ?)`,
      )
      .run(joined.memberId, passkeyCose, now.toISOString(), now.toISOString());

    rawDb
      .prepare(
        `INSERT INTO member_oauth_identities (id, member_id, provider, provider_subject, provider_username, provider_email, email_verified, created_at, updated_at)
         VALUES ('oa1', ?, 'github', 'gh-123', 'octo', 'export@example.org', 1, ?, ?)`,
      )
      .run(joined.memberId, now.toISOString(), now.toISOString());

    // Active, revoked, and expired AI grants.
    rawDb
      .prepare(
        `INSERT INTO ai_client_grants (id, member_id, ai_client_id, label, link_method, scopes, access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at, revoked_at, created_at, updated_at)
         VALUES
           ('g-active', ?, 'claude', 'Active', 'pairing_code', '["mcp:read"]', ?, ?, ?, ?, NULL, ?, ?),
           ('g-revoked', ?, 'cursor', 'Revoked', 'pairing_code', '["mcp:read"]', 'rev-a', 'rev-r', ?, ?, ?, ?, ?),
           ('g-expired', ?, 'vscode', 'Expired', 'pairing_code', '["mcp:read"]', 'exp-a', 'exp-r', ?, ?, NULL, ?, ?)`,
      )
      .run(
        joined.memberId, accessHash, refreshHash, future, future, now.toISOString(), now.toISOString(),
        joined.memberId, future, future, now.toISOString(), now.toISOString(), now.toISOString(),
        joined.memberId, past, past, now.toISOString(), now.toISOString(),
      );

    const exported = await exportMemberData(db, joined.memberId, { now });
    expect(exported).not.toBeNull();
    expect(exported?.schema_version).toBe("1");
    expect(exported?.member.email).toBe("export@example.org");
    expect(exported?.member.has_password).toBe(true);
    expect(exported?.preferences?.newsletter_opt_in).toBe(true);
    expect(exported?.sources.map((s) => s.source_channel)).toEqual(["cli_test"]);
    expect(exported?.quests.map((q) => q.quest_id)).toEqual(["join_community"]);
    expect(exported?.mfa).toEqual({
      totp_enabled: true,
      totp_algorithm: "SHA-1",
      totp_digits: 6,
      totp_period: 30,
      totp_verified_at: now.toISOString(),
      remaining_recovery_codes: 1,
    });
    expect(exported?.passkeys).toHaveLength(1);
    expect(exported?.passkeys[0]?.post_quantum).toBe(true);
    expect(exported?.passkeys[0]?.transports).toEqual(["internal"]);
    expect(exported?.oauth_identities).toHaveLength(1);
    expect(exported?.ai_client_grants.map((g) => g.id)).toEqual(["g-active"]);
    expect(exported?.active_session_count).toBe(1);

    const serialized = JSON.stringify(exported);
    for (const forbidden of [
      "password_hash",
      rawPassword,
      session.token,
      session.tokenHash,
      "encrypted_secret",
      encSecret,
      recoveryHash,
      "public_key_cose",
      passkeyCose,
      "access_token_hash",
      "refresh_token_hash",
      accessHash,
      refreshHash,
      "g-revoked",
      "g-expired",
    ]) {
      expect(serialized).not.toContain(forbidden);
    }

    expect(await exportMemberData(db, "missing-id", { now })).toBeNull();
  });

  it("atomically deletes member accounts across all child tables, preserves SHA-256 suppression, and supports core-only DBs", async () => {
    const { rawDb, db } = createTestSqliteDb();
    const now = new Date("2026-12-28T12:00:00Z");
    const future = "2027-01-28T12:00:00.000Z";
    const email = "delete-me@example.org";

    const joined = await joinMember(
      db,
      { email, newsletterOptIn: true, consentTerms: true, consentPrivacy: true },
      { now },
    );
    if (!joined.created) throw new Error("Expected member");

    await createMemberSession(db, joined.memberId, now);
    await createMemberSession(db, joined.memberId, now);
    rawDb
      .prepare(
        `INSERT INTO ai_oauth_clients (client_id, client_name, redirect_uris, allowed_scopes, created_at, last_used_at)
         VALUES ('c1', 'Client 1', '["http://127.0.0.1/cb"]', '["mcp:read"]', ?, ?)`,
      )
      .run(now.toISOString(), now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO ai_client_grants (id, member_id, client_id, link_method, scopes, access_token_hash, access_expires_at, created_at, updated_at)
         VALUES ('g1', ?, 'c1', 'oauth21_dcr', '["mcp:read"]', 'hash1', ?, ?, ?)`,
      )
      .run(joined.memberId, future, now.toISOString(), now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO ai_oauth_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, created_at)
         VALUES ('ac1', ?, 'c1', 'http://127.0.0.1/cb', 'chal', 'S256', '["mcp:read"]', ?, ?)`,
      )
      .run(joined.memberId, future, now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO ai_pairing_codes (code_hash, member_id, ai_client_id, scopes, expires_at, created_at)
         VALUES ('pc1', ?, 'claude', '["mcp:read"]', ?, ?)`,
      )
      .run(joined.memberId, future, now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO federation_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, auth_time, expires_at, created_at)
         VALUES ('fc1', ?, 'fed-c', 'https://app.example.org/cb', 'chal', 'S256', '["openid"]', 1000, ?, ?)`,
      )
      .run(joined.memberId, future, now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO member_passkeys (credential_id, member_id, cose_alg, public_key_cose, created_at, updated_at)
         VALUES ('pk1', ?, -49, 'cose', ?, ?)`,
      )
      .run(joined.memberId, now.toISOString(), now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO member_totp_factors (member_id, encrypted_secret, created_at, updated_at)
         VALUES (?, 'enc', ?, ?)`,
      )
      .run(joined.memberId, now.toISOString(), now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO member_recovery_codes (id, member_id, code_hash, created_at)
         VALUES ('rc1', ?, 'rch', ?)`,
      )
      .run(joined.memberId, now.toISOString());
    rawDb
      .prepare(
        `INSERT INTO member_webauthn_challenges (challenge_hash, member_id, ceremony, rp_id, expected_origin, expires_at, created_at)
         VALUES ('wh1', ?, 'registration', 'auth.example.org', ?, ?, ?)`,
      )
      .run(joined.memberId, ORIGIN, future, now.toISOString());

    const deleted = await deleteMemberAccount(db, joined.memberId, {
      reason: "user_requested",
      now,
    });
    expect(deleted).toEqual({
      deleted: true,
      suppressed: true,
      sessionsRevoked: 2,
      aiGrantsRevoked: 1,
    });

    // Duplicate delete returns clean non-deleted result.
    expect(await deleteMemberAccount(db, joined.memberId, { now })).toEqual({
      deleted: false,
      suppressed: false,
      sessionsRevoked: 0,
      aiGrantsRevoked: 0,
    });

    // Suppression hash preserved with zero raw email in any table.
    expect(await isEmailSuppressed(db, email)).toBe(true);
    const expectedHash = await hashEmailForSuppression(email);
    const supRow = rawDb
      .prepare("SELECT email_sha256, reason FROM email_suppressions")
      .get() as { email_sha256: string; reason: string };
    expect(supRow).toEqual({ email_sha256: expectedHash, reason: "user_requested" });

    for (const table of [
      "community_members",
      "member_sessions",
      "member_auth_tokens",
      "member_preferences",
      "member_sources",
      "member_quests",
      "member_oauth_identities",
      "member_passkeys",
      "member_webauthn_challenges",
      "member_totp_factors",
      "member_recovery_codes",
      "ai_oauth_auth_codes",
      "ai_pairing_codes",
      "ai_client_grants",
      "federation_auth_codes",
    ]) {
      const cnt = rawDb.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
      expect(cnt.n).toBe(0);
    }

    // Re-join respects preserved suppression.
    const rejoined = await joinMember(db, { email, newsletterOptIn: true }, { now });
    expect(rejoined.created).toBe(true);
    if (rejoined.created) {
      expect(rejoined.suppressed).toBe(true);
      expect(rejoined.newsletterOptIn).toBe(false);
    }

    // Core-only database (0001_core_auth.sql only) works without optional tables.
    const coreOnly = createTestSqliteDb({ coreOnly: true });
    const coreJoined = await joinMember(coreOnly.db, { email: "core@example.org" }, { now });
    if (!coreJoined.created) throw new Error("Expected core join");
    expect((await exportMemberData(coreOnly.db, coreJoined.memberId, { now }))?.mfa.totp_enabled).toBe(
      false,
    );
    expect(await deleteMemberAccount(coreOnly.db, coreJoined.memberId, { now })).toEqual({
      deleted: true,
      suppressed: true,
      sessionsRevoked: 0,
      aiGrantsRevoked: 0,
    });
    expect(await pruneExpiredAuthRecords(coreOnly.db, now)).toMatchObject({
      counts: {
        member_webauthn_challenges: 0,
        ai_oauth_auth_codes: 0,
        ai_pairing_codes: 0,
        federation_auth_codes: 0,
      },
    });

    // Introspection DB errors must propagate rather than silently skipping optional tables.
    const failingDb: typeof db = {
      prepare(query: string) {
        if (query.includes("sqlite_master")) {
          return {
            bind() { return this; },
            async first() { throw new Error("d1_unavailable"); },
            async run() { throw new Error("d1_unavailable"); },
            async all() { throw new Error("d1_unavailable"); },
          };
        }
        return db.prepare(query);
      },
      batch: (stmts) => db.batch(stmts),
    };
    await expect(exportMemberData(failingDb, "any-id", { now })).rejects.toThrow("d1_unavailable");
    await expect(pruneExpiredAuthRecords(failingDb, now)).rejects.toThrow("d1_unavailable");
  });

  it("prunes expired/consumed rows across all 6 tables while preserving active rows and suppressions", async () => {
    const { rawDb, db } = createTestSqliteDb();
    const now = new Date("2026-12-28T12:00:00Z");
    const past = "2026-12-28T11:00:00.000Z";
    const future = "2026-12-28T13:00:00.000Z";

    const joined = await joinMember(db, { email: "prune@example.org" }, { now });
    if (!joined.created) throw new Error("Expected member");

    rawDb
      .prepare(
        `INSERT INTO email_suppressions (email_sha256, reason, created_at) VALUES ('keep-sup', 'opt_out', ?)`,
      )
      .run(past);
    rawDb
      .prepare(
        `INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at)
         VALUES ('s-exp', ?, ?, ?, ?), ('s-act', ?, ?, ?, ?)`,
      )
      .run(joined.memberId, past, past, past, joined.memberId, past, future, past);
    rawDb
      .prepare(
        `INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, consumed_at, created_at)
         VALUES ('t-exp', ?, 'magic_login', ?, NULL, ?), ('t-con', ?, 'magic_login', ?, ?, ?)`,
      )
      .run(joined.memberId, past, past, joined.memberId, future, past, past);
    rawDb
      .prepare(
        `INSERT INTO member_webauthn_challenges (challenge_hash, member_id, ceremony, rp_id, expected_origin, expires_at, consumed_at, created_at)
         VALUES ('w-exp', ?, 'registration', 'auth.example.org', ?, ?, NULL, ?),
                ('w-con', ?, 'registration', 'auth.example.org', ?, ?, ?, ?),
                ('w-act', ?, 'registration', 'auth.example.org', ?, ?, NULL, ?)`,
      )
      .run(
        joined.memberId, ORIGIN, past, past,
        joined.memberId, ORIGIN, future, past, past,
        joined.memberId, ORIGIN, future, past,
      );
    rawDb
      .prepare(
        `INSERT INTO ai_oauth_clients (client_id, client_name, redirect_uris, allowed_scopes, created_at, last_used_at)
         VALUES ('c1', 'Client', '["http://127.0.0.1/cb"]', '["mcp:read"]', ?, ?)`,
      )
      .run(past, past);
    rawDb
      .prepare(
        `INSERT INTO ai_oauth_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, consumed_at, created_at)
         VALUES ('a-exp', ?, 'c1', 'http://127.0.0.1/cb', 'ch', 'S256', '["mcp:read"]', ?, NULL, ?),
                ('a-act', ?, 'c1', 'http://127.0.0.1/cb', 'ch', 'S256', '["mcp:read"]', ?, NULL, ?)`,
      )
      .run(joined.memberId, past, past, joined.memberId, future, past);
    rawDb
      .prepare(
        `INSERT INTO ai_pairing_codes (code_hash, member_id, ai_client_id, scopes, expires_at, consumed_at, created_at)
         VALUES ('p-con', ?, 'claude', '["mcp:read"]', ?, ?, ?),
                ('p-act', ?, 'claude', '["mcp:read"]', ?, NULL, ?)`,
      )
      .run(joined.memberId, future, past, past, joined.memberId, future, past);
    rawDb
      .prepare(
        `INSERT INTO federation_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, auth_time, expires_at, consumed_at, created_at)
         VALUES ('f-exp', ?, 'fed', 'https://app.example.org/cb', 'ch', 'S256', '["openid"]', 1, ?, NULL, ?),
                ('f-act', ?, 'fed', 'https://app.example.org/cb', 'ch', 'S256', '["openid"]', 1, ?, NULL, ?)`,
      )
      .run(joined.memberId, past, past, joined.memberId, future, past);

    let notified: PruneExpiredAuthRecordsResult | null = null;
    const waited: Promise<unknown>[] = [];
    const pruned = await handleScheduledCleanup(
      { cron: "0 * * * *", scheduledTime: now.getTime() },
      { DB: db },
      { waitUntil: (p) => waited.push(p) },
      {
        onPruned: (res) => {
          notified = res;
        },
      },
    );
    await Promise.all(waited);

    expect(pruned).toEqual({
      prunedAt: now.toISOString(),
      totalDeleted: 8,
      counts: {
        member_sessions: 1,
        member_auth_tokens: 2,
        member_webauthn_challenges: 2,
        ai_oauth_auth_codes: 1,
        ai_pairing_codes: 1,
        federation_auth_codes: 1,
      },
    });
    expect(notified).toEqual(pruned);

    // Every active row + email_suppressions remains intact.
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM member_sessions").get() as { n: number }).n).toBe(1);
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM member_auth_tokens").get() as { n: number }).n).toBe(1);
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM member_webauthn_challenges").get() as { n: number }).n).toBe(1);
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM ai_oauth_auth_codes").get() as { n: number }).n).toBe(1);
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM ai_pairing_codes").get() as { n: number }).n).toBe(1);
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM federation_auth_codes").get() as { n: number }).n).toBe(1);
    expect((rawDb.prepare("SELECT COUNT(*) AS n FROM email_suppressions").get() as { n: number }).n).toBe(1);
  });

  it("inherits coreAuth custom session cookie names for auto-enabled accountLifecycle and mounts path-based federation issuers", async () => {
    const { db } = createTestSqliteDb();
    const dsa = await generateMlDsa65KeyPair();
    const env: D1AuthEnv = { DB: db, PASSWORD_PEPPER: TEST_PEPPER };
    let verifyToken = "";

    const router = createPqAuthRouter({
      coreAuth: {
        sessionCookieName: "member_session",
        loggedInCookieName: "member_logged_in",
        onSendAuthEmail: (d) => {
          verifyToken = d.token;
        },
      },
      federation: {
        issuer: `${ORIGIN}/tenant`,
        allowedAudiences: ["https://app.example.org"],
        keyring: {
          active: { kid: "f1", privateKey: dsa.privateKey, publicKey: dsa.publicKey },
          verifyKeys: [{ kid: "f1", publicKey: dsa.publicKey }],
        },
      },
    });

    // Core-only custom cookie flows cleanly into auto-enabled account export.
    const sameOrigin = {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      "CF-Connecting-IP": "203.0.113.9",
    };
    const joinRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/join`, {
        method: "POST",
        headers: sameOrigin,
        body: JSON.stringify({ email: "cookie-inherit@example.org" }),
      }),
      env,
    );
    expect(joinRes.status).toBe(200);
    const verifyRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: sameOrigin,
        body: JSON.stringify({ token: verifyToken, purpose: "magic_login" }),
      }),
      env,
    );
    expect(verifyRes.status).toBe(200);
    const cookieHeader = verifyRes.headers
      .getSetCookie()
      .find((c) => c.startsWith("member_session="))
      ?.split(";")[0];
    expect(cookieHeader).toBeTruthy();

    const exportRes = await router.fetch(
      new Request(`${ORIGIN}/api/auth/account/export`, {
        headers: { Cookie: cookieHeader! },
      }),
      env,
    );
    expect(exportRes.status).toBe(200);
    expect(((await exportRes.json()) as { member: { email: string } }).member.email).toBe(
      "cookie-inherit@example.org",
    );

    // Path-based federation issuer serves discovery and advertised jwks_uri under /tenant.
    const discRes = await router.fetch(
      new Request(`${ORIGIN}/tenant/.well-known/openid-configuration`),
      env,
    );
    expect(discRes.status).toBe(200);
    const disc = (await discRes.json()) as { jwks_uri: string; token_endpoint: string };
    expect(disc.jwks_uri).toBe(`${ORIGIN}/tenant/.well-known/jwks.json`);
    expect(disc.token_endpoint).toBe(`${ORIGIN}/tenant/api/federation/token`);
    expect((await router.fetch(new Request(disc.jwks_uri), env)).status).toBe(200);
    expect(
      (await router.fetch(new Request(`${ORIGIN}/.well-known/openid-configuration`), env)).status,
    ).toBe(404);
  });

  it("includes issuer pathname prefix in authorizeAction for path-based OIDC consent forms (#56)", async () => {
    const { db } = createTestSqliteDb();
    const dsa = await generateMlDsa65KeyPair();
    const env: D1AuthEnv = { DB: db, PASSWORD_PEPPER: TEST_PEPPER };
    let verifyToken = "";

    const clientRedirect = "https://rp.example.org/callback";
    const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    const buildRouter = (issuer: string, authorizeAction?: string) =>
      createPqAuthRouter({
        coreAuth: {
          onSendAuthEmail: (d) => {
            verifyToken = d.token;
          },
        },
        federation: {
          issuer,
          allowedAudiences: ["rp-client"],
          clients: [
            {
              clientId: "rp-client",
              redirectUris: [clientRedirect],
              allowedScopes: ["openid", "profile", "email"],
            },
          ],
          ...(authorizeAction !== undefined ? { authorizeAction } : {}),
          keyring: {
            active: { kid: "f1", privateKey: dsa.privateKey, publicKey: dsa.publicKey },
            verifyKeys: [{ kid: "f1", publicKey: dsa.publicKey }],
          },
        },
      });

    const tenantRouter = buildRouter(`${ORIGIN}/tenant/`);
    const sameOrigin = {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      "CF-Connecting-IP": "203.0.113.10",
    };

    expect(
      (
        await tenantRouter.fetch(
          new Request(`${ORIGIN}/api/auth/join`, {
            method: "POST",
            headers: sameOrigin,
            body: JSON.stringify({ email: "tenant-consent@example.org" }),
          }),
          env,
        )
      ).status,
    ).toBe(200);
    const verifyRes = await tenantRouter.fetch(
      new Request(`${ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: sameOrigin,
        body: JSON.stringify({ token: verifyToken, purpose: "magic_login" }),
      }),
      env,
    );
    expect(verifyRes.status).toBe(200);
    const sessionCookie = verifyRes.headers
      .getSetCookie()
      .find((c) => c.startsWith("cs_session="))
      ?.split(";")[0];
    expect(sessionCookie).toBeTruthy();

    const query = new URLSearchParams({
      response_type: "code",
      client_id: "rp-client",
      redirect_uri: clientRedirect,
      scope: "openid email",
      state: "xyz-state",
      code_challenge: challenge,
      code_challenge_method: "S256",
    });

    const consentRes = await tenantRouter.fetch(
      new Request(`${ORIGIN}/tenant/api/federation/authorize?${query.toString()}`, {
        headers: { Cookie: sessionCookie! },
      }),
      env,
    );
    expect(consentRes.status).toBe(200);
    const html = await consentRes.text();
    expect(html).toContain('<form method="post" action="/tenant/api/federation/authorize">');

    // Submitting the form target approves and redirects with code + state.
    const approveBody = new URLSearchParams({
      response_type: "code",
      response_mode: "redirect",
      client_id: "rp-client",
      redirect_uri: clientRedirect,
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "openid email",
      state: "xyz-state",
      decision: "approve",
    });
    const postRes = await tenantRouter.fetch(
      new Request(`${ORIGIN}/tenant/api/federation/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: sessionCookie!,
        },
        body: approveBody.toString(),
      }),
      env,
    );
    expect(postRes.status).toBe(302);
    const location = new URL(postRes.headers.get("Location")!);
    expect(location.origin + location.pathname).toBe(clientRedirect);
    expect(location.searchParams.get("code")).toBeTruthy();
    expect(location.searchParams.get("state")).toBe("xyz-state");

    // Root issuers keep /api/federation/authorize without double slashes.
    for (const rootIssuer of [ORIGIN, `${ORIGIN}/`]) {
      const rootRouter = buildRouter(rootIssuer);
      const res = await rootRouter.fetch(
        new Request(`${ORIGIN}/api/federation/authorize?${query.toString()}`, {
          headers: { Cookie: sessionCookie! },
        }),
        env,
      );
      expect(res.status).toBe(200);
      expect(await res.text()).toContain('<form method="post" action="/api/federation/authorize">');
    }

    // Explicit authorizeAction override takes precedence.
    const overrideRouter = buildRouter(`${ORIGIN}/tenant`, "/custom/authorize");
    const overrideRes = await overrideRouter.fetch(
      new Request(`${ORIGIN}/tenant/api/federation/authorize?${query.toString()}`, {
        headers: { Cookie: sessionCookie! },
      }),
      env,
    );
    expect(overrideRes.status).toBe(200);
    expect(await overrideRes.text()).toContain('<form method="post" action="/custom/authorize">');

    // Protocol-relative issuer pathname is rejected.
    expect(() => buildRouter(`${ORIGIN}//evil`)).toThrow(/must not start with \/\//);
  });
});
