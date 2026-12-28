declare module "cloudflare:test" {
  export function applyD1Migrations(
    db: import("../../packages/cloudflare-d1/index.js").D1LikeDatabase,
    migrations: import("@cloudflare/vitest-plugin").D1Migration[],
    migrationsTableName?: string,
  ): Promise<void>;

  export function runInDurableObject<T, O>(
    stub: { readonly id: unknown },
    callback: (
      instance: O,
      state: { storage: import("../../packages/cloudflare-do/index.js").DurableObjectAlarmStorageLike },
    ) => T | Promise<T>,
  ): Promise<T>;

  export function runDurableObjectAlarm(stub: { readonly id: unknown }): Promise<boolean>;
}

declare module "cloudflare:workers" {
  export class DurableObject<Env = unknown> {
    protected readonly ctx: {
      readonly storage: import("../../packages/cloudflare-do/index.js").DurableObjectAlarmStorageLike;
      blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
    };
    protected readonly env: Env;
    constructor(
      ctx: {
        readonly storage: import("../../packages/cloudflare-do/index.js").DurableObjectAlarmStorageLike;
        blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
      },
      env: Env,
    );
  }

  export interface DurableObjectIdLike {
    toString(): string;
    equals(other: DurableObjectIdLike): boolean;
  }

  export interface DurableObjectStubLike {
    readonly id: DurableObjectIdLike;
    getMigrationResult(): Promise<
      import("../../packages/cloudflare-do/index.js").ApplyAuthMigrationsResult
    >;
    reapplyMigrations(): Promise<
      import("../../packages/cloudflare-do/index.js").ApplyAuthMigrationsResult
    >;
    ensureSweepAlarm(options?: {
      intervalMs?: number;
      force?: boolean;
      nowMs?: number;
    }): Promise<import("../../packages/cloudflare-do/index.js").EnsureAuthSweepAlarmResult>;
    configureSweep(options: {
      intervalMs?: number;
      reschedule?: boolean;
      rescheduleWhenIdle?: boolean;
      nowMs?: number;
    }): Promise<void>;
    getSweepAlarm(): Promise<number | null>;
    cancelSweepAlarm(): Promise<boolean>;
    getLastSweepResult(): Promise<
      import("../../packages/cloudflare-do/index.js").AuthSweepAlarmResult | null
    >;
  }

  export interface DurableObjectNamespaceLike {
    idFromName(name: string): DurableObjectIdLike;
    get(id: DurableObjectIdLike): DurableObjectStubLike;
    getByName(name: string): DurableObjectStubLike;
  }

  export const env: {
    DB: import("../../packages/cloudflare-d1/index.js").D1LikeDatabase;
    AUTH_DO: DurableObjectNamespaceLike;
    TEST_MIGRATIONS: import("@cloudflare/vitest-plugin").D1Migration[];
    PQ_BENCH_REPORT?: string;
  };
}
