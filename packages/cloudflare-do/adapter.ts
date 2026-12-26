/**
 * Cloudflare Durable Object SQLite (`SqlStorage`) adapter implementing
 * `D1LikeDatabase` so every auth package runs identically on single-tenant
 * Durable Objects or Cloudflare D1 without duplicating auth logic.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import type {
  D1LikeDatabase,
  D1LikeMeta,
  D1LikePreparedStatement,
  D1LikeResult,
} from "../cloudflare-d1/types.js";
import { ISOLATED_TENANT_TABLES } from "../core/types.js";

export type SqlStorageValue = ArrayBuffer | string | number | null;

export interface SqlStorageCursorLike<T = Record<string, unknown>> {
  readonly rowsRead?: number;
  readonly rowsWritten?: number;
  readonly columnNames?: readonly string[];
  toArray(): T[];
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlStorageCursorLike<Record<string, unknown>>;
}

export interface DurableObjectStorageLike {
  readonly sql: SqlStorageLike;
  transactionSync<T>(closure: () => T): T;
}

export interface DurableObjectD1Meta extends D1LikeMeta {
  changes: number;
  rows_read: number;
  rows_written: number;
}

interface PreparedStatementState {
  readonly query: string;
  readonly bindings: readonly unknown[];
}

const ISOLATED_TABLE_SET: ReadonlySet<string> = new Set(
  ISOLATED_TENANT_TABLES.map((table) => table.toLowerCase()),
);

const ISOLATED_TABLE_PATTERNS: readonly {
  readonly table: string;
  readonly pattern: RegExp;
}[] = ISOLATED_TENANT_TABLES.map((table) => ({
  table,
  pattern: new RegExp(`\\b${table.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i"),
}));

const SQL_LITERAL_AND_COMMENT_PATTERN = /'((?:''|[^'])*)'|--[^\r\n]*|\/\*[\s\S]*?\*\//g;
const DML_KEYWORD_PATTERN = /^(?:INSERT|UPDATE|DELETE|REPLACE|WITH)\b/i;

/**
 * Throws if `sql` references any table listed in `ISOLATED_TENANT_TABLES`
 * (including `founders_waitlist`), including bare, double-quoted, backticked,
 * bracketed, and SQLite single-quoted table identifiers. Non-table string
 * literals and `?` bound values are permitted.
 */
export function assertSqlIsolatesTenantTables(sql: string): void {
  const scrubbed = sql.replace(
    SQL_LITERAL_AND_COMMENT_PATTERN,
    (_match, literalBody: string | undefined) => {
      if (literalBody !== undefined) {
        const unescaped = literalBody.replace(/''/g, "'").toLowerCase();
        if (ISOLATED_TABLE_SET.has(unescaped)) {
          throw new Error(
            `Access denied: SQL references isolated tenant table "${unescaped}"`,
          );
        }
      }
      return " ";
    },
  );
  for (const { table, pattern } of ISOLATED_TABLE_PATTERNS) {
    if (pattern.test(scrubbed)) {
      throw new Error(`Access denied: SQL references isolated tenant table "${table}"`);
    }
  }
}

function normalizeBinding(value: unknown): unknown {
  if (value === undefined) {
    throw new TypeError("Unsupported SQLite binding type: undefined");
  }
  if (typeof value === "boolean") {
    return value ? 1 : 0;
  }
  return value;
}

function normalizeBindings(values: readonly unknown[]): readonly unknown[] {
  return values.map(normalizeBinding);
}

function isDmlStatement(query: string): boolean {
  const statements = query
    .replace(SQL_LITERAL_AND_COMMENT_PATTERN, " ")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  const lastStatement = statements[statements.length - 1];
  return lastStatement !== undefined && DML_KEYWORD_PATTERN.test(lastStatement);
}

function executeStatement<T>(
  sql: SqlStorageLike,
  query: string,
  bindings: readonly unknown[],
): D1LikeResult<T> & { meta: DurableObjectD1Meta } {
  assertSqlIsolatesTenantTables(query);

  // Drain cursor synchronously before returning or awaiting anything:
  // DO SQLite cursors have no snapshot isolation across await boundaries,
  // and final rowsWritten / RETURNING rows require full consumption.
  const cursor = sql.exec(query, ...bindings);
  const results = cursor.toArray() as T[];
  const rowsRead = typeof cursor.rowsRead === "number" ? cursor.rowsRead : 0;
  const rowsWritten = typeof cursor.rowsWritten === "number" ? cursor.rowsWritten : 0;

  let changes = 0;
  if (rowsWritten > 0 && isDmlStatement(query)) {
    try {
      const changeRows = sql.exec("SELECT changes() AS changes").toArray();
      const rawChanges = changeRows[0]?.["changes"];
      if (typeof rawChanges === "number" && Number.isFinite(rawChanges) && rawChanges >= 0) {
        changes = rawChanges;
      } else {
        changes = rowsWritten;
      }
    } catch {
      changes = rowsWritten;
    }
  }

  return {
    success: true,
    results,
    meta: {
      changes,
      rows_read: rowsRead,
      rows_written: rowsWritten,
    },
  };
}

/**
 * Wraps a Cloudflare Durable Object SQLite storage object (`ctx.storage`) in a
 * `D1LikeDatabase` interface with synchronous cursor draining, `RETURNING`
 * preservation, D1-parity `meta.changes`, atomic `transactionSync()` batches,
 * and strict `ISOLATED_TENANT_TABLES` isolation.
 */
export function createDurableObjectAuthDb(storage: DurableObjectStorageLike): D1LikeDatabase {
  const statementStates = new WeakMap<D1LikePreparedStatement, PreparedStatementState>();

  function createStatement(
    query: string,
    bindings: readonly unknown[],
  ): D1LikePreparedStatement {
    const stmt: D1LikePreparedStatement = {
      bind(...values: unknown[]): D1LikePreparedStatement {
        return createStatement(query, normalizeBindings(values));
      },

      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        const res = executeStatement<Record<string, unknown>>(storage.sql, query, bindings);
        const row = res.results?.[0];
        if (row === undefined) {
          return null;
        }
        if (colName !== undefined) {
          if (!Object.prototype.hasOwnProperty.call(row, colName)) {
            throw new Error(`Column "${colName}" not found in query result`);
          }
          return row[colName] as T;
        }
        return row as T;
      },

      async run<T = Record<string, unknown>>(): Promise<D1LikeResult<T>> {
        return executeStatement<T>(storage.sql, query, bindings);
      },

      async all<T = Record<string, unknown>>(): Promise<D1LikeResult<T>> {
        return executeStatement<T>(storage.sql, query, bindings);
      },
    };

    statementStates.set(stmt, { query, bindings });
    return stmt;
  }

  return {
    prepare(query: string): D1LikePreparedStatement {
      if (typeof query !== "string" || query.trim().length === 0) {
        throw new TypeError("SQL query must be a non-empty string");
      }
      assertSqlIsolatesTenantTables(query);
      return createStatement(query, []);
    },

    async batch<T = unknown>(
      statements: D1LikePreparedStatement[],
    ): Promise<D1LikeResult<T>[]> {
      if (statements.length === 0) {
        return [];
      }

      const resolved: PreparedStatementState[] = [];
      for (const stmt of statements) {
        const state = statementStates.get(stmt);
        if (!state) {
          throw new TypeError(
            "All statements passed to batch() must be prepared by this database adapter",
          );
        }
        assertSqlIsolatesTenantTables(state.query);
        resolved.push(state);
      }

      return storage.transactionSync(() =>
        resolved.map((state) => executeStatement<T>(storage.sql, state.query, state.bindings)),
      );
    },
  };
}
