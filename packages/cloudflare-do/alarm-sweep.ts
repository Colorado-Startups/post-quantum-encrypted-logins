/**
 * Optional zero-cron Cloudflare Durable Object `alarm()` sweep helper for
 * pruning expired or consumed auth records via `pruneExpiredAuthRecords`.
 *
 * Strictly scoped to the 6 core/optional auth consumable tables and never
 * touches `founders_waitlist` or `email_suppressions`.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import {
  pruneExpiredAuthRecords,
  type PruneExpiredAuthRecordsResult,
} from "../cloudflare-d1/lifecycle.js";
import type { D1LikeDatabase } from "../cloudflare-d1/types.js";
import { createDurableObjectAuthDb, type DurableObjectStorageLike } from "./adapter.js";

/** Default alarm sweep cadence: 1 hour (3,600,000 ms). */
export const DEFAULT_AUTH_SWEEP_INTERVAL_MS = 60 * 60 * 1000;

/** Minimum allowed alarm sweep interval: 1 minute (guards against alarm storms). */
export const MIN_AUTH_SWEEP_INTERVAL_MS = 60 * 1000;

/** Maximum allowed alarm sweep interval: 30 days. */
export const MAX_AUTH_SWEEP_INTERVAL_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * The 6 consumable/ephemeral auth tables pruned by `pruneExpiredAuthRecords`.
 * Never includes `founders_waitlist` or `email_suppressions`.
 */
export const SWEEPABLE_AUTH_TABLES = [
  "member_sessions",
  "member_auth_tokens",
  "member_webauthn_challenges",
  "ai_oauth_auth_codes",
  "ai_pairing_codes",
  "federation_auth_codes",
] as const;

export interface DurableObjectAlarmStorageLike extends DurableObjectStorageLike {
  getAlarm(): Promise<number | null>;
  setAlarm(scheduledTime: number | Date): Promise<void>;
  deleteAlarm?(): Promise<void>;
}

export interface EnsureAuthSweepAlarmOptions {
  /** Interval in milliseconds before the alarm fires. Defaults to `DEFAULT_AUTH_SWEEP_INTERVAL_MS`. */
  intervalMs?: number | undefined;
  /** When `true`, overwrites any existing scheduled alarm. Defaults to `false`. */
  force?: boolean | undefined;
  /** Optional clock override (`Date` or factory) for deterministic scheduling. */
  now?: Date | (() => Date) | undefined;
}

export interface EnsureAuthSweepAlarmResult {
  /** `true` when `setAlarm` was called; `false` when an existing alarm was preserved. */
  scheduled: boolean;
  /** Epoch milliseconds of the active alarm. */
  alarmAt: number;
}

export interface AuthSweepAlarmOptions {
  /**
   * Optional external database (for example, `env.DB` in a singleton zero-cron
   * D1 sweeper DO). Defaults to wrapping `storage` with `createDurableObjectAuthDb`.
   */
  db?: D1LikeDatabase | undefined;
  /** Interval in milliseconds between sweeps. Defaults to `DEFAULT_AUTH_SWEEP_INTERVAL_MS`. */
  intervalMs?: number | undefined;
  /** When `false`, executes a single sweep without scheduling another alarm. Defaults to `true`. */
  reschedule?: boolean | undefined;
  /**
   * When `false`, checks whether any row remains in the 6 sweepable tables and
   * skips rescheduling when all are empty so idle per-tenant DOs incur zero
   * wakeups until the next write calls `ensureAuthSweepAlarm`. Defaults to `true`.
   */
  rescheduleWhenIdle?: boolean | undefined;
  /** Optional clock override (`Date` or factory) for deterministic sweeps. */
  now?: Date | (() => Date) | undefined;
  /** Optional observability hook invoked after pruning completes (errors are swallowed). */
  onSwept?: ((result: AuthSweepAlarmResult) => Promise<void> | void) | undefined;
}

export interface AuthSweepAlarmResult extends PruneExpiredAuthRecordsResult {
  /** Epoch milliseconds of the next scheduled alarm, or `null` when not rescheduled. */
  nextAlarmAt: number | null;
  /** Populated when `rescheduleWhenIdle` is `false`. */
  hasRemainingRecords?: boolean | undefined;
}

export interface DurableObjectAuthSweeper {
  ensureScheduled(overrides?: EnsureAuthSweepAlarmOptions): Promise<EnsureAuthSweepAlarmResult>;
  alarm(overrides?: AuthSweepAlarmOptions): Promise<AuthSweepAlarmResult>;
  cancel(): Promise<boolean>;
}

function resolveNow(nowOpt: Date | (() => Date) | undefined): Date {
  const resolved =
    typeof nowOpt === "function" ? nowOpt() : nowOpt instanceof Date ? nowOpt : new Date();
  if (!(resolved instanceof Date) || !Number.isFinite(resolved.getTime())) {
    throw new RangeError("now must be a valid Date");
  }
  return resolved;
}

function assertValidSweepIntervalMs(intervalMs: number): number {
  if (
    typeof intervalMs !== "number" ||
    !Number.isSafeInteger(intervalMs) ||
    intervalMs < MIN_AUTH_SWEEP_INTERVAL_MS ||
    intervalMs > MAX_AUTH_SWEEP_INTERVAL_MS
  ) {
    throw new RangeError(
      `intervalMs must be a safe integer between ${MIN_AUTH_SWEEP_INTERVAL_MS} and ${MAX_AUTH_SWEEP_INTERVAL_MS}`,
    );
  }
  return intervalMs;
}

/**
 * Ensures a Durable Object sweep alarm is scheduled without clobbering an
 * existing alarm unless `force: true` is passed.
 */
export async function ensureAuthSweepAlarm(
  storage: DurableObjectAlarmStorageLike,
  options?: EnsureAuthSweepAlarmOptions,
): Promise<EnsureAuthSweepAlarmResult> {
  const intervalMs = assertValidSweepIntervalMs(
    options?.intervalMs ?? DEFAULT_AUTH_SWEEP_INTERVAL_MS,
  );
  const now = resolveNow(options?.now);
  const existing = await storage.getAlarm();
  if (existing !== null && options?.force !== true) {
    return { scheduled: false, alarmAt: existing };
  }

  const alarmAt = now.getTime() + intervalMs;
  await storage.setAlarm(alarmAt);
  return { scheduled: true, alarmAt };
}

async function hasRemainingSweepableRows(db: D1LikeDatabase): Promise<boolean> {
  const placeholders = SWEEPABLE_AUTH_TABLES.map(() => "?").join(", ");
  const tableRes = await db
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${placeholders})`,
    )
    .bind(...SWEEPABLE_AUTH_TABLES)
    .all<{ name: string }>();

  const existing = (tableRes.results ?? [])
    .map((row) => row?.name)
    .filter((name): name is (typeof SWEEPABLE_AUTH_TABLES)[number] =>
      (SWEEPABLE_AUTH_TABLES as readonly string[]).includes(name),
    );
  if (existing.length === 0) {
    return false;
  }

  const probes = existing.map((table) => db.prepare(`SELECT 1 AS present FROM ${table} LIMIT 1`));
  const probeResults = await db.batch<{ present: number }>(probes);
  return probeResults.some((res) => (res.results?.length ?? 0) > 0);
}

/**
 * Runs a zero-cron auth cleanup sweep inside a Durable Object `alarm()` handler,
 * reusing `pruneExpiredAuthRecords` (6 tables; `founders_waitlist` and
 * `email_suppressions` untouched) and optionally rescheduling the next alarm.
 *
 * Database errors intentionally propagate so Cloudflare's Durable Object runtime
 * applies exponential backoff retries.
 */
export async function handleAuthSweepAlarm(
  storage: DurableObjectAlarmStorageLike,
  options?: AuthSweepAlarmOptions,
): Promise<AuthSweepAlarmResult> {
  const intervalMs = assertValidSweepIntervalMs(
    options?.intervalMs ?? DEFAULT_AUTH_SWEEP_INTERVAL_MS,
  );
  const now = resolveNow(options?.now);
  const db = options?.db ?? createDurableObjectAuthDb(storage);

  const pruneResult = await pruneExpiredAuthRecords(db, now);

  let nextAlarmAt: number | null = null;
  let hasRemainingRecords: boolean | undefined;

  if (options?.reschedule !== false) {
    if (options?.rescheduleWhenIdle === false) {
      hasRemainingRecords = await hasRemainingSweepableRows(db);
      if (hasRemainingRecords) {
        nextAlarmAt = now.getTime() + intervalMs;
        await storage.setAlarm(nextAlarmAt);
      }
    } else {
      nextAlarmAt = now.getTime() + intervalMs;
      await storage.setAlarm(nextAlarmAt);
    }
  }

  const sweepResult: AuthSweepAlarmResult = {
    ...pruneResult,
    nextAlarmAt,
    ...(hasRemainingRecords !== undefined ? { hasRemainingRecords } : {}),
  };

  if (options?.onSwept) {
    await Promise.resolve()
      .then(() => options.onSwept!(sweepResult))
      .catch(() => {});
  }

  return sweepResult;
}

/**
 * Creates a reusable Durable Object auth sweeper bound to `storage` with
 * optional default scheduling and observability options.
 */
export function createDurableObjectAuthSweeper(
  storage: DurableObjectAlarmStorageLike,
  defaultOptions?: AuthSweepAlarmOptions,
): DurableObjectAuthSweeper {
  return {
    ensureScheduled(
      overrides?: EnsureAuthSweepAlarmOptions,
    ): Promise<EnsureAuthSweepAlarmResult> {
      const intervalMs = overrides?.intervalMs ?? defaultOptions?.intervalMs;
      const now = overrides?.now ?? defaultOptions?.now;
      const force = overrides?.force;
      return ensureAuthSweepAlarm(storage, {
        ...(intervalMs !== undefined ? { intervalMs } : {}),
        ...(now !== undefined ? { now } : {}),
        ...(force !== undefined ? { force } : {}),
      });
    },

    alarm(overrides?: AuthSweepAlarmOptions): Promise<AuthSweepAlarmResult> {
      const db = overrides?.db ?? defaultOptions?.db;
      const intervalMs = overrides?.intervalMs ?? defaultOptions?.intervalMs;
      const reschedule = overrides?.reschedule ?? defaultOptions?.reschedule;
      const rescheduleWhenIdle =
        overrides?.rescheduleWhenIdle ?? defaultOptions?.rescheduleWhenIdle;
      const now = overrides?.now ?? defaultOptions?.now;
      const onSwept = overrides?.onSwept ?? defaultOptions?.onSwept;
      const merged: AuthSweepAlarmOptions = {
        ...(db !== undefined ? { db } : {}),
        ...(intervalMs !== undefined ? { intervalMs } : {}),
        ...(reschedule !== undefined ? { reschedule } : {}),
        ...(rescheduleWhenIdle !== undefined ? { rescheduleWhenIdle } : {}),
        ...(now !== undefined ? { now } : {}),
        ...(onSwept !== undefined ? { onSwept } : {}),
      };
      return handleAuthSweepAlarm(storage, merged);
    },

    async cancel(): Promise<boolean> {
      if (typeof storage.deleteAlarm !== "function") {
        return false;
      }
      await storage.deleteAlarm();
      return true;
    },
  };
}
