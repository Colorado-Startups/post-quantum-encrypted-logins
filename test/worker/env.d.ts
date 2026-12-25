declare module "cloudflare:test" {
  export function applyD1Migrations(
    db: import("../../packages/cloudflare-d1/index.js").D1LikeDatabase,
    migrations: import("@cloudflare/vitest-plugin").D1Migration[],
    migrationsTableName?: string,
  ): Promise<void>;
}

declare module "cloudflare:workers" {
  export const env: {
    DB: import("../../packages/cloudflare-d1/index.js").D1LikeDatabase;
    TEST_MIGRATIONS: import("@cloudflare/vitest-plugin").D1Migration[];
  };
}
