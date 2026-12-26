import { DurableObject } from "cloudflare:workers";

import type { D1LikeDatabase } from "../../packages/cloudflare-d1/index.js";
import {
  applyAuthMigrations,
  createDurableObjectAuthDb,
  type ApplyAuthMigrationsResult,
  type DurableObjectStorageLike,
} from "../../packages/cloudflare-do/index.js";

export class TestAuthDurableObject extends DurableObject {
  readonly db: D1LikeDatabase;
  private readonly storageLike: DurableObjectStorageLike;
  private migrationResult: ApplyAuthMigrationsResult = { applied: [], skipped: [] };

  constructor(
    ctx: {
      storage: DurableObjectStorageLike;
      blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
    },
    env: unknown,
  ) {
    super(ctx, env);
    this.storageLike = ctx.storage;
    this.db = createDurableObjectAuthDb(ctx.storage);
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
