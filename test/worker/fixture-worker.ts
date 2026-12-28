import { DurableObject } from "cloudflare:workers";

import type { D1LikeDatabase } from "../../packages/cloudflare-d1/index.js";
import {
  applyAuthMigrations,
  createDurableObjectAuthDb,
  createDurableObjectAuthSweeper,
  type ApplyAuthMigrationsResult,
  type AuthSweepAlarmResult,
  type DurableObjectAlarmStorageLike,
  type DurableObjectAuthSweeper,
  type EnsureAuthSweepAlarmResult,
} from "../../packages/cloudflare-do/index.js";

interface SweepConfig {
  intervalMs?: number | undefined;
  reschedule?: boolean | undefined;
  rescheduleWhenIdle?: boolean | undefined;
  nowMs?: number | undefined;
}

export class TestAuthDurableObject extends DurableObject {
  readonly db: D1LikeDatabase;
  private readonly storageLike: DurableObjectAlarmStorageLike;
  private readonly sweeper: DurableObjectAuthSweeper;
  private migrationResult: ApplyAuthMigrationsResult = { applied: [], skipped: [] };
  private sweepConfig: SweepConfig = {};
  private lastSweepResult: AuthSweepAlarmResult | null = null;

  constructor(
    ctx: {
      storage: DurableObjectAlarmStorageLike;
      blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
    },
    env: unknown,
  ) {
    super(ctx, env);
    this.storageLike = ctx.storage;
    this.db = createDurableObjectAuthDb(ctx.storage);
    this.sweeper = createDurableObjectAuthSweeper(ctx.storage);
    void ctx.blockConcurrencyWhile(async () => {
      this.migrationResult = applyAuthMigrations(ctx.storage);
    });
  }

  getMigrationResult(): ApplyAuthMigrationsResult {
    return this.migrationResult;
  }

  reapplyMigrations(): ApplyAuthMigrationsResult {
    return applyAuthMigrations(this.storageLike);
  }

  ensureSweepAlarm(options?: {
    intervalMs?: number;
    force?: boolean;
    nowMs?: number;
  }): Promise<EnsureAuthSweepAlarmResult> {
    return this.sweeper.ensureScheduled({
      ...(options?.intervalMs !== undefined ? { intervalMs: options.intervalMs } : {}),
      ...(options?.force !== undefined ? { force: options.force } : {}),
      ...(options?.nowMs !== undefined ? { now: new Date(options.nowMs) } : {}),
    });
  }

  configureSweep(options: SweepConfig): void {
    this.sweepConfig = { ...options };
  }

  getSweepAlarm(): Promise<number | null> {
    return this.storageLike.getAlarm();
  }

  cancelSweepAlarm(): Promise<boolean> {
    return this.sweeper.cancel();
  }

  getLastSweepResult(): AuthSweepAlarmResult | null {
    return this.lastSweepResult;
  }

  async alarm(): Promise<void> {
    this.lastSweepResult = await this.sweeper.alarm({
      ...(this.sweepConfig.intervalMs !== undefined
        ? { intervalMs: this.sweepConfig.intervalMs }
        : {}),
      ...(this.sweepConfig.reschedule !== undefined
        ? { reschedule: this.sweepConfig.reschedule }
        : {}),
      ...(this.sweepConfig.rescheduleWhenIdle !== undefined
        ? { rescheduleWhenIdle: this.sweepConfig.rescheduleWhenIdle }
        : {}),
      ...(this.sweepConfig.nowMs !== undefined ? { now: new Date(this.sweepConfig.nowMs) } : {}),
    });
  }
}

export default {
  async fetch(): Promise<Response> {
    return new Response("ok", {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  },
};
