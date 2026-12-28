import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import { describe, expect, it } from "vitest";

import {
  DEFAULT_AUTH_SWEEP_INTERVAL_MS,
  MAX_AUTH_SWEEP_INTERVAL_MS,
  MIN_AUTH_SWEEP_INTERVAL_MS,
  SCHEMA_MIGRATIONS_TABLE,
  applyAuthMigrations,
  assertSqlIsolatesTenantTables,
  createDurableObjectAuthDb,
  createDurableObjectAuthSweeper,
  ensureAuthSweepAlarm,
  handleAuthSweepAlarm,
  type AuthSweepAlarmResult,
  type DurableObjectAlarmStorageLike,
  type DurableObjectStorageLike,
  type SqlStorageCursorLike,
} from "../../packages/cloudflare-do/index.js";
import { COMPATIBLE_D1_AUTH_TABLES, ISOLATED_TENANT_TABLES } from "../../packages/core/index.js";

function createNodeSqliteStorage(): { db: DatabaseSync; storage: DurableObjectStorageLike } {
  const db = new DatabaseSync(":memory:");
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
      if (txDepth > 0) {
        return closure();
      }
      txDepth += 1;
      db.exec("BEGIN");
      try {
        const result = closure();
        db.exec("COMMIT");
        return result;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      } finally {
        txDepth -= 1;
      }
    },
  };

  return { db, storage };
}

describe("PQ-8 cloudflare-do unit adapter & migrations", () => {
  it("supports minimal mock SqlStorageLike with fallback rowsWritten, bind immutability, and validation", async () => {
    const calls: Array<{ query: string; bindings: unknown[] }> = [];
    const mockStorage: DurableObjectStorageLike = {
      sql: {
        exec(query: string, ...bindings: unknown[]) {
          calls.push({ query, bindings });
          if (query === "SELECT changes() AS changes") {
            throw new Error("changes() not implemented on minimal mock");
          }
          if (query.startsWith("INSERT")) {
            return {
              rowsRead: 0,
              rowsWritten: 3,
              toArray: () => [{ id: "m1", active: 1 }],
            };
          }
          if (query.startsWith("SELECT")) {
            return {
              rowsRead: 1,
              rowsWritten: 0,
              toArray: () => [{ id: "m1", label: "ok" }],
            };
          }
          return {
            rowsRead: 0,
            rowsWritten: 0,
            toArray: () => [],
          };
        },
      },
      transactionSync<T>(closure: () => T): T {
        return closure();
      },
    };

    const db = createDurableObjectAuthDb(mockStorage);

    // Reject empty SQL query
    expect(() => db.prepare("")).toThrow(TypeError);
    expect(() => db.prepare("   ")).toThrow(TypeError);

    // bind() is immutable and converts booleans to 1/0 while rejecting undefined
    const base = db.prepare("INSERT INTO community_members (id, active) VALUES (?, ?) RETURNING id, active");
    const boundA = base.bind("m1", true);
    const boundB = base.bind("m2", false);
    expect(() => base.bind("m3", undefined)).toThrow(TypeError);

    const resA = await boundA.run<{ id: string; active: number }>();
    expect(resA.results).toEqual([{ id: "m1", active: 1 }]);
    expect(resA.meta.changes).toBe(3);
    expect(calls[0]?.bindings).toEqual(["m1", 1]);

    await boundB.run();
    expect(calls[2]?.bindings).toEqual(["m2", 0]);

    // first(colName) returns column value and throws if missing
    expect(await db.prepare("SELECT id, label FROM community_members").first<string>("label")).toBe("ok");
    await expect(
      db.prepare("SELECT id, label FROM community_members").first("missing_col"),
    ).rejects.toThrow(/missing_col/);

    // batch([]) returns empty array without touching storage
    const countBeforeEmpty = calls.length;
    expect(await db.batch([])).toEqual([]);
    expect(calls.length).toBe(countBeforeEmpty);

    // Foreign prepared statement is rejected in batch()
    const otherDb = createDurableObjectAuthDb(mockStorage);
    const foreignStmt = otherDb.prepare("SELECT 1 AS n");
    await expect(db.batch([foreignStmt])).rejects.toThrow(TypeError);
  });

  it("applies all 5 auth migrations idempotently, enables foreign keys, and rolls back failed custom migrations", () => {
    const { db, storage } = createNodeSqliteStorage();
    const fixedNow = () => new Date("2026-12-25T12:00:00Z");

    const first = applyAuthMigrations(storage, { now: fixedNow });
    expect(first.applied).toEqual([
      "0001_core_auth",
      "0002_webauthn_totp",
      "0003_ai_connectors",
      "0004_federation",
      "0005_ai_grant_refresh_scopes",
    ]);
    expect(first.skipped).toEqual([]);

    const fkRow = db.prepare("PRAGMA foreign_keys").get() as { foreign_keys: number };
    expect(fkRow.foreign_keys).toBe(1);

    const tableRows = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
      .all() as Array<{ name: string }>;
    const tableNames = tableRows.map((r) => r.name);
    for (const table of COMPATIBLE_D1_AUTH_TABLES) {
      expect(tableNames).toContain(table);
    }
    expect(tableNames).toContain(SCHEMA_MIGRATIONS_TABLE);
    for (const isolated of ISOLATED_TENANT_TABLES) {
      expect(tableNames).not.toContain(isolated);
    }

    // Re-running is idempotent
    const second = applyAuthMigrations(storage, { now: fixedNow });
    expect(second.applied).toEqual([]);
    expect(second.skipped).toEqual(first.applied);

    // Failing migration rolls back atomically
    expect(() =>
      applyAuthMigrations(storage, {
        migrations: [
          {
            id: "9999_broken",
            statements: [
              "CREATE TABLE partial_should_rollback (id TEXT PRIMARY KEY)",
              "INVALID SQL SYNTAX HERE",
            ],
          },
        ],
      }),
    ).toThrow();

    const afterFailTables = (
      db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>
    ).map((r) => r.name);
    expect(afterFailTables).not.toContain("partial_should_rollback");

    const recorded = db
      .prepare(`SELECT id FROM ${SCHEMA_MIGRATIONS_TABLE} WHERE id = ?`)
      .get("9999_broken");
    expect(recorded).toBeUndefined();
    db.close();
  });

  it("enforces strict founders_waitlist isolation across SQL quoting and comments while permitting literals/bindings", async () => {
    const { db, storage } = createNodeSqliteStorage();
    applyAuthMigrations(storage);
    const authDb = createDurableObjectAuthDb(storage);

    const blockedQueries = [
      "SELECT * FROM founders_waitlist",
      "SELECT * FROM FOUNDERS_WAITLIST",
      'SELECT * FROM "founders_waitlist"',
      "SELECT * FROM 'founders_waitlist'",
      "SELECT * FROM ('founders_waitlist')",
      "SELECT * FROM community_members, 'founders_waitlist'",
      "SELECT * FROM (SELECT * FROM community_members, 'founders_waitlist')",
      "PRAGMA table_info('founders_waitlist')",
      "CREATE TABLE 'founders_waitlist' (id TEXT)",
      "CREATE TABLE IF NOT EXISTS 'founders_waitlist' (id TEXT)",
      "SELECT * FROM main.'founders_waitlist'",
      "DELETE FROM 'founders_waitlist'",
      "INSERT INTO 'founders_waitlist' (id) VALUES ('1')",
      "UPDATE 'founders_waitlist' SET id = '1'",
      "UPDATE OR IGNORE 'founders_waitlist' SET id = '1'",
      "UPDATE OR REPLACE 'founders_waitlist' SET id = '1'",
      "ANALYZE 'founders_waitlist'",
      "REINDEX 'founders_waitlist'",
      "ALTER TABLE community_members RENAME TO 'founders_waitlist'",
      "SELECT * FROM `founders_waitlist`",
      "SELECT * FROM [founders_waitlist]",
      "SELECT * FROM main.founders_waitlist",
      "SELECT/*inline*/ * FROM founders_waitlist",
      "SELECT/*inline*/ * FROM/*inline*/'founders_waitlist'",
      "-- header\nDELETE FROM founders_waitlist",
    ];
    for (const sql of blockedQueries) {
      expect(() => assertSqlIsolatesTenantTables(sql)).toThrow(/strictly|isolated/i);
      expect(() => authDb.prepare(sql)).toThrow(/isolated/i);
      expect(() =>
        applyAuthMigrations(storage, {
          migrations: [{ id: "bad_iso", statements: [sql] }],
        }),
      ).toThrow(/isolated/i);
    }

    // Non-table string literal mentioning founders_waitlist is allowed
    const literalRow = await authDb
      .prepare("SELECT 'founders_waitlist@example.org' AS tag")
      .first<{ tag: string }>();
    expect(literalRow?.tag).toBe("founders_waitlist@example.org");

    // Bound email containing founders_waitlist is allowed
    const inserted = await authDb
      .prepare(
        `INSERT INTO community_members (id, email, created_at, updated_at)
         VALUES (?, ?, ?, ?)
         RETURNING id, email`,
      )
      .bind(
        "m-literal",
        "founders_waitlist@example.org",
        "2026-12-25T12:00:00Z",
        "2026-12-25T12:00:00Z",
      )
      .first<{ id: string; email: string }>();
    expect(inserted).toEqual({ id: "m-literal", email: "founders_waitlist@example.org" });
    db.close();
  });

  it("preserves RETURNING, exact meta.changes on indexed tables, INSERT OR IGNORE, and atomic batch rollback", async () => {
    const { db, storage } = createNodeSqliteStorage();
    applyAuthMigrations(storage);
    const authDb = createDurableObjectAuthDb(storage);
    const now = "2026-12-25T12:00:00Z";

    // RETURNING via run() and all()
    const runRes = await authDb
      .prepare(
        `INSERT INTO community_members (id, email, created_at, updated_at)
         VALUES (?, ?, ?, ?)
         RETURNING id, email`,
      )
      .bind("m1", "one@example.org", now, now)
      .run<{ id: string; email: string }>();
    expect(runRes.results).toEqual([{ id: "m1", email: "one@example.org" }]);
    expect(runRes.meta.changes).toBe(1);

    // INSERT OR IGNORE conflict reports changes === 0
    const ignoreRes = await authDb
      .prepare(
        `INSERT OR IGNORE INTO community_members (id, email, created_at, updated_at)
         VALUES (?, ?, ?, ?)`,
      )
      .bind("m1-dup", "one@example.org", now, now)
      .run();
    expect(ignoreRes.meta.changes).toBe(0);

    // Exact meta.changes on indexed member_sessions delete (2 rows, not index-inflated)
    await authDb.batch([
      authDb
        .prepare(
          "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind("tok-1", "m1", now, "2027-01-25T12:00:00Z", now),
      authDb
        .prepare(
          "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind("tok-2", "m1", now, "2027-01-25T12:00:00Z", now),
    ]);
    const delRes = await authDb
      .prepare("DELETE FROM member_sessions WHERE member_id = ?")
      .bind("m1")
      .run();
    expect(delRes.meta.changes).toBe(2);

    // Atomic batch rollback on UNIQUE violation
    await expect(
      authDb.batch([
        authDb
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
          )
          .bind("m2", "two@example.org", now, now),
        authDb
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
          )
          .bind("m3", "one@example.org", now, now), // duplicate email triggers UNIQUE error
      ]),
    ).rejects.toThrow(/UNIQUE constraint/i);

    const rolledBack = await authDb
      .prepare("SELECT id FROM community_members WHERE id = ?")
      .bind("m2")
      .first();
    expect(rolledBack).toBeNull();
    db.close();
  });
});

function createNodeSqliteAlarmStorage(options?: {
  includeDeleteAlarm?: boolean;
  onExec?: (query: string) => void;
}): {
  db: DatabaseSync;
  storage: DurableObjectAlarmStorageLike;
  getAlarmValue: () => number | null;
  setAlarmCalls: number[];
  deleteAlarmCalls: () => number;
} {
  const { db, storage: baseStorage } = createNodeSqliteStorage();
  let alarmAt: number | null = null;
  const setAlarmCalls: number[] = [];
  let deleteCalls = 0;

  const storage: DurableObjectAlarmStorageLike = {
    sql: {
      exec(query: string, ...bindings: unknown[]) {
        options?.onExec?.(query);
        return baseStorage.sql.exec(query, ...bindings);
      },
    },
    transactionSync<T>(closure: () => T): T {
      return baseStorage.transactionSync(closure);
    },
    async getAlarm(): Promise<number | null> {
      return alarmAt;
    },
    async setAlarm(scheduledTime: number | Date): Promise<void> {
      const epochMs = scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
      alarmAt = epochMs;
      setAlarmCalls.push(epochMs);
    },
    ...(options?.includeDeleteAlarm !== false
      ? {
          async deleteAlarm(): Promise<void> {
            deleteCalls += 1;
            alarmAt = null;
          },
        }
      : {}),
  };

  return {
    db,
    storage,
    getAlarmValue: () => alarmAt,
    setAlarmCalls,
    deleteAlarmCalls: () => deleteCalls,
  };
}

function seedSixSweepableTables(db: DatabaseSync, past: string, future: string): void {
  db.exec(`
    INSERT INTO community_members (id, email, created_at, updated_at)
    VALUES ('m-sweep', 'sweep@example.org', '${past}', '${past}');
    INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at)
    VALUES ('s-exp', 'm-sweep', '${past}', '${past}', '${past}'),
           ('s-act', 'm-sweep', '${past}', '${future}', '${past}');
    INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, consumed_at, created_at)
    VALUES ('t-exp', 'm-sweep', 'magic_login', '${past}', NULL, '${past}'),
           ('t-act', 'm-sweep', 'magic_login', '${future}', NULL, '${past}');
    INSERT INTO member_webauthn_challenges (challenge_hash, member_id, ceremony, rp_id, expected_origin, expires_at, consumed_at, created_at)
    VALUES ('w-exp', 'm-sweep', 'registration', 'auth.example.org', 'https://auth.example.org', '${past}', NULL, '${past}'),
           ('w-act', 'm-sweep', 'registration', 'auth.example.org', 'https://auth.example.org', '${future}', NULL, '${past}');
    INSERT INTO ai_oauth_clients (client_id, client_name, redirect_uris, allowed_scopes, created_at, last_used_at)
    VALUES ('c-sweep', 'Client', '["http://127.0.0.1/cb"]', '["mcp:read"]', '${past}', '${past}');
    INSERT INTO ai_oauth_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, consumed_at, created_at)
    VALUES ('a-exp', 'm-sweep', 'c-sweep', 'http://127.0.0.1/cb', 'ch', 'S256', '["mcp:read"]', '${past}', NULL, '${past}'),
           ('a-act', 'm-sweep', 'c-sweep', 'http://127.0.0.1/cb', 'ch', 'S256', '["mcp:read"]', '${future}', NULL, '${past}');
    INSERT INTO ai_pairing_codes (code_hash, member_id, ai_client_id, scopes, expires_at, consumed_at, created_at)
    VALUES ('p-con', 'm-sweep', 'claude', '["mcp:read"]', '${future}', '${past}', '${past}'),
           ('p-act', 'm-sweep', 'claude', '["mcp:read"]', '${future}', NULL, '${past}');
    INSERT INTO federation_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, auth_time, expires_at, consumed_at, created_at)
    VALUES ('f-exp', 'm-sweep', 'fed', 'https://app.example.org/cb', 'ch', 'S256', '["openid"]', 1, '${past}', NULL, '${past}'),
           ('f-act', 'm-sweep', 'fed', 'https://app.example.org/cb', 'ch', 'S256', '["openid"]', 1, '${future}', NULL, '${past}');
    INSERT INTO email_suppressions (email_sha256, reason, created_at)
    VALUES ('supp-keep', 'opt_out', '${past}');
  `);
}

describe("PQ-16 zero-cron Durable Object alarm() sweep helper", () => {
  it("ensureAuthSweepAlarm schedules, preserves existing alarms unless forced, and validates bounds", async () => {
    const { db, storage, getAlarmValue, setAlarmCalls } = createNodeSqliteAlarmStorage();
    const now = new Date("2026-12-28T12:00:00.000Z");

    const first = await ensureAuthSweepAlarm(storage, { now });
    expect(first).toEqual({
      scheduled: true,
      alarmAt: now.getTime() + DEFAULT_AUTH_SWEEP_INTERVAL_MS,
    });
    expect(getAlarmValue()).toBe(first.alarmAt);
    expect(setAlarmCalls).toHaveLength(1);

    // Existing alarm preserved when force is omitted/false.
    const preserved = await ensureAuthSweepAlarm(storage, {
      intervalMs: MIN_AUTH_SWEEP_INTERVAL_MS,
      now,
    });
    expect(preserved).toEqual({ scheduled: false, alarmAt: first.alarmAt });
    expect(setAlarmCalls).toHaveLength(1);

    // force: true overwrites existing alarm.
    const forced = await ensureAuthSweepAlarm(storage, {
      intervalMs: MIN_AUTH_SWEEP_INTERVAL_MS,
      force: true,
      now,
    });
    expect(forced).toEqual({
      scheduled: true,
      alarmAt: now.getTime() + MIN_AUTH_SWEEP_INTERVAL_MS,
    });
    expect(getAlarmValue()).toBe(forced.alarmAt);
    expect(setAlarmCalls).toHaveLength(2);

    // Reject invalid intervals before touching storage.
    for (const bad of [
      MIN_AUTH_SWEEP_INTERVAL_MS - 1,
      MAX_AUTH_SWEEP_INTERVAL_MS + 1,
      0,
      -60_000,
      60_000.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
    ]) {
      await expect(ensureAuthSweepAlarm(storage, { intervalMs: bad })).rejects.toThrow(RangeError);
      await expect(handleAuthSweepAlarm(storage, { intervalMs: bad })).rejects.toThrow(RangeError);
    }

    // Reject invalid now Date before touching storage.
    const invalidNow = new Date(Number.NaN);
    await expect(ensureAuthSweepAlarm(storage, { now: invalidNow })).rejects.toThrow(RangeError);
    await expect(handleAuthSweepAlarm(storage, { now: invalidNow })).rejects.toThrow(RangeError);

    // Propagate DB errors without calling setAlarm so DO runtime retries with backoff.
    const failingStorage: DurableObjectAlarmStorageLike = {
      sql: {
        exec() {
          throw new Error("sqlite_busy");
        },
      },
      transactionSync<T>(closure: () => T): T {
        return closure();
      },
      async getAlarm() {
        return null;
      },
      async setAlarm() {
        throw new Error("setAlarm must not be called on DB failure");
      },
    };
    await expect(handleAuthSweepAlarm(failingStorage)).rejects.toThrow("sqlite_busy");

    db.close();
  });

  it("prunes all 6 sweepable tables, preserves active rows and email_suppressions, reschedules, and isolates founders_waitlist", async () => {
    const executedQueries: string[] = [];
    const { db, storage, setAlarmCalls } = createNodeSqliteAlarmStorage({
      onExec: (query) => executedQueries.push(query),
    });
    applyAuthMigrations(storage);

    // Create founders_waitlist directly on raw SQLite (bypassing adapter) to prove sweep never touches it.
    db.exec(`
      CREATE TABLE founders_waitlist (id TEXT PRIMARY KEY, email TEXT NOT NULL);
      INSERT INTO founders_waitlist (id, email) VALUES ('fw-1', 'isolated@example.org');
    `);

    const now = new Date("2026-12-28T12:00:00.000Z");
    const past = "2026-12-28T11:00:00.000Z";
    const future = "2026-12-28T13:00:00.000Z";
    seedSixSweepableTables(db, past, future);
    executedQueries.length = 0;

    let observed: AuthSweepAlarmResult | null = null;
    const res = await handleAuthSweepAlarm(storage, {
      intervalMs: 120_000,
      now,
      onSwept: (r) => {
        observed = r;
        throw new Error("observability hook failure must not break sweep");
      },
    });

    expect(res.totalDeleted).toBe(6);
    expect(res.counts).toEqual({
      member_sessions: 1,
      member_auth_tokens: 1,
      member_webauthn_challenges: 1,
      ai_oauth_auth_codes: 1,
      ai_pairing_codes: 1,
      federation_auth_codes: 1,
    });
    expect(res.nextAlarmAt).toBe(now.getTime() + 120_000);
    expect(observed).toEqual(res);
    expect(setAlarmCalls).toEqual([now.getTime() + 120_000]);

    // Verify founders_waitlist was never referenced or modified.
    for (const q of executedQueries) {
      expect(q.toLowerCase()).not.toContain("founders_waitlist");
    }
    const fwRow = db.prepare("SELECT id, email FROM founders_waitlist").get() as {
      id: string;
      email: string;
    };
    expect(fwRow).toEqual({ id: "fw-1", email: "isolated@example.org" });

    // Verify email_suppressions and active rows remain.
    expect((db.prepare("SELECT COUNT(*) AS n FROM email_suppressions").get() as { n: number }).n).toBe(1);
    expect((db.prepare("SELECT COUNT(*) AS n FROM member_sessions").get() as { n: number }).n).toBe(1);

    // reschedule: false runs once without scheduling another alarm.
    const oneShot = await handleAuthSweepAlarm(storage, {
      reschedule: false,
      now: new Date("2026-12-28T14:00:00.000Z"),
    });
    expect(oneShot.totalDeleted).toBe(6);
    expect(oneShot.nextAlarmAt).toBeNull();
    expect(setAlarmCalls).toHaveLength(1);

    db.close();
  });

  it("supports rescheduleWhenIdle: false, external D1 db override, and cancel()", async () => {
    const { db, storage, getAlarmValue, deleteAlarmCalls } = createNodeSqliteAlarmStorage();
    applyAuthMigrations(storage);
    db.exec(`
      CREATE TABLE founders_waitlist (id TEXT PRIMARY KEY);
      INSERT INTO founders_waitlist (id) VALUES ('fw-idle');
    `);

    const past = "2026-12-28T11:00:00.000Z";
    const future = "2026-12-28T13:00:00.000Z";
    seedSixSweepableTables(db, past, future);

    const sweeper = createDurableObjectAuthSweeper(storage, {
      intervalMs: 60_000,
      rescheduleWhenIdle: false,
    });

    const firstNow = new Date("2026-12-28T12:00:00.000Z");
    const first = await sweeper.alarm({ now: firstNow });
    expect(first.totalDeleted).toBe(6);
    expect(first.hasRemainingRecords).toBe(true);
    expect(first.nextAlarmAt).toBe(firstNow.getTime() + 60_000);

    // Cancel clears the alarm and reports true.
    expect(await sweeper.cancel()).toBe(true);
    expect(deleteAlarmCalls()).toBe(1);
    expect(getAlarmValue()).toBeNull();

    // Advance past future: deletes remaining 6 rows and stops rescheduling because idle.
    const idleSweep = await sweeper.alarm({ now: new Date("2026-12-28T14:00:00.000Z") });
    expect(idleSweep.totalDeleted).toBe(6);
    expect(idleSweep.hasRemainingRecords).toBe(false);
    expect(idleSweep.nextAlarmAt).toBeNull();
    expect(getAlarmValue()).toBeNull();
    expect((db.prepare("SELECT COUNT(*) AS n FROM founders_waitlist").get() as { n: number }).n).toBe(1);

    // Missing deleteAlarm returns false cleanly.
    const noDelete = createNodeSqliteAlarmStorage({ includeDeleteAlarm: false });
    expect(await createDurableObjectAuthSweeper(noDelete.storage).cancel()).toBe(false);
    noDelete.db.close();

    // External D1 db override sweeps external DB while storing alarm on DO storage.
    const external = createNodeSqliteAlarmStorage();
    applyAuthMigrations(external.storage);
    seedSixSweepableTables(external.db, past, future);
    const externalDb = createDurableObjectAuthDb(external.storage);

    const alarmHost = createNodeSqliteAlarmStorage();
    const extRes = await handleAuthSweepAlarm(alarmHost.storage, {
      db: externalDb,
      intervalMs: 300_000,
      now: firstNow,
    });
    expect(extRes.totalDeleted).toBe(6);
    expect(extRes.nextAlarmAt).toBe(firstNow.getTime() + 300_000);
    expect(alarmHost.getAlarmValue()).toBe(firstNow.getTime() + 300_000);
    expect((external.db.prepare("SELECT COUNT(*) AS n FROM member_sessions").get() as { n: number }).n).toBe(1);

    external.db.close();
    alarmHost.db.close();
    db.close();
  });
});
