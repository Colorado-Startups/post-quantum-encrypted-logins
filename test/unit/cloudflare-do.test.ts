import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import { describe, expect, it } from "vitest";

import {
  SCHEMA_MIGRATIONS_TABLE,
  applyAuthMigrations,
  assertSqlIsolatesTenantTables,
  createDurableObjectAuthDb,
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
