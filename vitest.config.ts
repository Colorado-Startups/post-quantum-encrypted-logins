import path from "node:path";

import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig(async ({ mode }) => {
  const migrations = await readD1Migrations(path.join(import.meta.dirname, "migrations"));

  return {
    resolve: {
      alias: [
        {
          find: /^@colorado-startups\/post-quantum-encrypted-logins\/(.+)$/,
          replacement: path.resolve(import.meta.dirname, "packages/$1/index.ts"),
        },
        {
          find: "@colorado-startups/post-quantum-encrypted-logins",
          replacement: path.resolve(import.meta.dirname, "packages/core/index.ts"),
        },
      ],
    },
    test: {
      projects: [
        {
          test: {
            name: "unit",
            environment: "node",
            include: ["test/unit/**/*.test.ts"],
          },
        },
        {
          plugins: [
            cloudflareTest({
              remoteBindings: false,
              wrangler: { configPath: "./wrangler.jsonc" },
              miniflare: {
                bindings: {
                  TEST_MIGRATIONS: migrations,
                  PQ_BENCH_REPORT:
                    mode === "pq-bench" || process.env["PQ_BENCH_REPORT"] === "1" ? "1" : "",
                },
              },
            }),
          ],
          test: {
            name: "worker",
            include: ["test/worker/**/*.test.ts"],
            setupFiles: ["./test/worker/apply-migrations.ts"],
          },
        },
      ],
    },
  };
});
