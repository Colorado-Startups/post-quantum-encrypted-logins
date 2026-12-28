/**
 * Ordered schema migrations for SQLite-backed Cloudflare Durable Objects,
 * reusing the canonical schema statement arrays from each auth package.
 *
 * Strictly excludes `ISOLATED_TENANT_TABLES` (including `founders_waitlist`).
 * Zero runtime dependencies and zero `node:*` imports.
 */

import {
  AI_CONNECTOR_INITIAL_SCHEMA_STATEMENTS,
  AI_CONNECTOR_SCHEMA_STATEMENTS,
  AI_GRANT_REFRESH_SCOPES_MIGRATION_STATEMENTS,
} from "../ai-connectors/store.js";
import { CORE_D1_AUTH_SCHEMA_STATEMENTS } from "../cloudflare-d1/schema.js";
import { FEDERATION_SCHEMA_STATEMENTS } from "../federation/oidc.js";
import { MFA_SCHEMA_STATEMENTS } from "../webauthn/store.js";
import { assertSqlIsolatesTenantTables, type DurableObjectStorageLike } from "./adapter.js";

export const SCHEMA_MIGRATIONS_TABLE = "pq_schema_migrations" as const;

export interface AuthMigration {
  readonly id: string;
  readonly statements: readonly string[];
}

/**
 * Ordered migrations matching `migrations/0001_core_auth.sql` through
 * `migrations/0005_ai_grant_refresh_scopes.sql`.
 */
export const AUTH_MIGRATIONS: readonly AuthMigration[] = [
  {
    id: "0001_core_auth",
    statements: CORE_D1_AUTH_SCHEMA_STATEMENTS,
  },
  {
    id: "0002_webauthn_totp",
    statements: MFA_SCHEMA_STATEMENTS,
  },
  {
    id: "0003_ai_connectors",
    statements: AI_CONNECTOR_INITIAL_SCHEMA_STATEMENTS,
  },
  {
    id: "0004_federation",
    statements: FEDERATION_SCHEMA_STATEMENTS,
  },
  {
    id: "0005_ai_grant_refresh_scopes",
    statements: AI_GRANT_REFRESH_SCOPES_MIGRATION_STATEMENTS,
  },
];

export const ALL_AUTH_SCHEMA_STATEMENTS: readonly string[] = AUTH_MIGRATIONS.flatMap(
  (migration) => migration.statements,
);

export {
  AI_CONNECTOR_INITIAL_SCHEMA_STATEMENTS,
  AI_CONNECTOR_SCHEMA_STATEMENTS,
  AI_GRANT_REFRESH_SCOPES_MIGRATION_STATEMENTS,
  CORE_D1_AUTH_SCHEMA_STATEMENTS,
  FEDERATION_SCHEMA_STATEMENTS,
  MFA_SCHEMA_STATEMENTS,
};

export interface ApplyAuthMigrationsOptions {
  /** Override the ordered migration list (for tests or staged rollouts). */
  migrations?: readonly AuthMigration[] | undefined;
  /** Time provider for deterministic `applied_at` timestamps. */
  now?: (() => Date) | undefined;
}

export interface ApplyAuthMigrationsResult {
  applied: string[];
  skipped: string[];
}

/**
 * Enables `PRAGMA foreign_keys = ON` and idempotently applies ordered auth
 * migrations inside `storage.transactionSync()`, recording applied IDs in
 * `pq_schema_migrations`.
 */
export function applyAuthMigrations(
  storage: DurableObjectStorageLike,
  options?: ApplyAuthMigrationsOptions,
): ApplyAuthMigrationsResult {
  const migrations = options?.migrations ?? AUTH_MIGRATIONS;

  // Validate all migration IDs and SQL statements before touching storage.
  for (const migration of migrations) {
    if (typeof migration.id !== "string" || migration.id.trim().length === 0) {
      throw new TypeError("Migration id must be a non-empty string");
    }
    for (const statement of migration.statements) {
      assertSqlIsolatesTenantTables(statement);
    }
  }

  // SQLite ignores PRAGMA foreign_keys = ON inside an active transaction, so
  // run it unconditionally before transactionSync to enforce FKs on cold start.
  storage.sql.exec("PRAGMA foreign_keys = ON").toArray();

  const nowIso = (options?.now ? options.now() : new Date()).toISOString();

  return storage.transactionSync(() => {
    storage.sql
      .exec(
        `CREATE TABLE IF NOT EXISTS ${SCHEMA_MIGRATIONS_TABLE} (
          id TEXT PRIMARY KEY,
          applied_at TEXT NOT NULL
        )`,
      )
      .toArray();

    const existingRows = storage.sql
      .exec(`SELECT id FROM ${SCHEMA_MIGRATIONS_TABLE}`)
      .toArray();
    const appliedIds = new Set<string>();
    for (const row of existingRows) {
      const id = row["id"];
      if (typeof id === "string") {
        appliedIds.add(id);
      }
    }

    const applied: string[] = [];
    const skipped: string[] = [];

    for (const migration of migrations) {
      if (appliedIds.has(migration.id)) {
        skipped.push(migration.id);
        continue;
      }

      for (const statement of migration.statements) {
        storage.sql.exec(statement).toArray();
      }

      storage.sql
        .exec(`INSERT INTO ${SCHEMA_MIGRATIONS_TABLE} (id, applied_at) VALUES (?, ?)`, migration.id, nowIso)
        .toArray();
      appliedIds.add(migration.id);
      applied.push(migration.id);
    }

    return { applied, skipped };
  });
}
