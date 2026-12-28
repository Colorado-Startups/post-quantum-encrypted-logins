# post-quantum-encrypted-logins

Instructions for every coding agent working in this repository. Claude Code reads this file through `CLAUDE.md`.

```mermaid
flowchart LR
  C["Board #53 Card / Issue"] --> B["Branch"] --> T["Targeted checks + DCO -s"] --> P["Draft PR -> Ready"] --> CI["CI + secret-scan"] --> R["Fresh review at head SHA"] --> M["Squash merge at SHA"]
```

| Topic | Rule |
| --- | --- |
| What this repo is | Standalone Apache-2.0 SDK (`@colorado-startups/post-quantum-encrypted-logins`) for post-quantum encrypted logins on Cloudflare Workers + D1 and native Mac, Windows, Linux, and iOS apps |
| Scope boundary | Reusable auth plumbing only. Zero product-specific branding, 3D assets, game code, or newsletter domain tables |
| D1 compatibility | Stay compatible with `community_members`, `member_sessions`, `member_auth_tokens`, `member_preferences`, `member_sources`, `email_suppressions`, `member_quests`, and `member_oauth_identities`. Keep `founders_waitlist` and standalone tenant hosts strictly isolated (`ISOLATED_TENANT_TABLES`) |
| Cryptography | Use native Cloudflare Workers WebCrypto (`compatibility_flags = ["webcrypto_modern_algorithms"]`) for `ML-DSA-65` and `ML-KEM-768`. Do not ship custom lattice math or WASM fallbacks where native primitives exist |
| Build and test | `npm run typecheck`, `npm run build`, `npm run test:unit`, `npm run test:worker`, and `npm run check:rust` (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`) |
| Shipping | Branch from `main`, commit with `-s` (DCO), push the branch, open a draft PR, mark ready, pass CI and `secret-scan`, get one fresh independent exact-SHA review, and squash-merge with `--match-head-commit <sha>`. Never push to `main` or force-push |
| Tracking | Roadmap cards live on [Board #53](https://github.com/orgs/Colorado-Startups/projects/53) (`Card: PVTI_...`). Bugs and small fixes live in GitHub Issues (`Closes #N`) |
| Public repo | Zero private names, local paths, Cloudflare account IDs, real D1 IDs, client IDs, or key names/values in any file, issue, or PR |
| Secrets | Never print, copy, store, or commit raw keys or tokens. Use `wrangler secret put` and runtime env bindings |
| Writing | Diagrams and tables first. Plain, direct sentences. No em dashes or spaced en dashes |

## Commands

| Check | Command |
| --- | --- |
| TypeScript strict check | `npm run typecheck` |
| Build ESM + `.d.ts` | `npm run build` |
| Node unit tests | `npm run test:unit` |
| Cloudflare `workerd` tests | `npm run test:worker` |
| Tarball subpath + TS smoke test | `npm run check:pack` |
| Rust fmt, clippy, tests | `npm run check:rust` |
| Secret scanner self-test | `GITLEAKS=<binary> bash tools/secret_scan.sh --self-test` |
