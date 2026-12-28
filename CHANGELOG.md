# Changelog

All notable changes to `@colorado-startups/post-quantum-encrypted-logins` and `pq-auth-native` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versioning Policy

- Pre-1.0 (`0.x.y`): minor bumps may introduce breaking changes; patch bumps are backwards-compatible fixes.
- Starting at `1.0.0`: follows [Semantic Versioning 2.0.0](https://semver.org/).
- Git release tags use the form `vX.Y.Z` and must match both `package.json` and `crates/pq-auth-native/Cargo.toml` `version`.

## [Unreleased]

## [0.2.0] - 2026-12-28

### Added

- **Native passkey & mobile browser bridges (`PQ-10`, [#62](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/62))**: Added `NativePasskeyProvider`, WebAuthn L3 DTOs (`COSE -49/-48/-50` ahead of `EdDSA`/`ES256`), `SystemBrowserAuth`, `LoopbackSystemBrowserAuth`, and `SessionManager::start_login_with_browser_auth` in `#![forbid(unsafe_code)]` `crates/pq-auth-native/src/passkey.rs`; added the Tauri Mobile Swift plugin (`crates/pq-auth-tauri/ios/`) and Rust adapter (`crates/pq-auth-tauri/src/ios_bridge.rs`) for `ASWebAuthenticationSession` and `ASAuthorizationController`; added the cfg-gated Windows Hello `webauthn.dll` bridge (`crates/pq-auth-tauri/src/windows_passkey.rs`) using `LOAD_LIBRARY_SEARCH_SYSTEM32` and isolated RAII FFI; added shared WebAuthn DTO contract fixtures (`test/shared/webauthn-dto-vectors.json`) verified in both Vitest and Rust tests; and documented entitlements, Universal Links AASA, Windows Hello prerequisites, and manual verification checklists in `docs/native-platforms.md`.

### Fixed

- Avoided double-decoding `user.id` during WebAuthn creation-options validation by returning decoded bytes directly from `validate_base64url_non_empty` in `crates/pq-auth-native/src/passkey.rs`.
- Clarified iOS `unsafe` isolation (`tauri::ios_plugin_binding!`, `ios_plugin_init`, and `pthread_main_np`), placed the `CFBundleURLTypes` snippet and `prefers_ephemeral_session` note directly under the custom URL scheme fallback section, and fixed capitalization in `docs/native-platforms.md`.
- Updated dev toolchain dependencies (`@cloudflare/vitest-plugin` `1.11.3`, `typescript` `7.0.2`, `wrangler` `4.173.1`) via [#2](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/2) and synced `examples/cloudflare-worker/package.json`.

### Security

- Scanned merge-commit conflict resolutions in `tools/secret_scan.sh` via `gitleaks git --log-opts="-m ..."` and added regression self-test cases for clean resolutions, secrets introduced in resolutions, and subsequently deleted conflict secrets (`#16`).

## [0.1.1] - 2026-12-28

First npmjs.org OIDC Trusted Publishing release of `@colorado-startups/post-quantum-encrypted-logins` (git tag `v0.1.0` and its GitHub Release remain immutable at `d814e098` for existing tarball consumers). Includes the TypeScript Cloudflare Workers + D1 SDK, Durable Object SQLite adapter, Rust native auth core, Tauri 2 IPC bridge, standalone Worker example, and trusted publishing workflow.

| Milestone | PRs | Summary |
| --- | --- | --- |
| `PQ-1` | [#1](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/1) | Repository architecture, threat model, `llms.txt`, strict TS/Rust/secret-scan CI |
| `PQ-2` | [#3](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/3) | `ML-DSA-65` (`v2` + `v1` dual-verify), `ML-KEM-768` + `AES-256-GCM` envelopes, `X25519MLKEM768` edge TLS check |
| `PQ-3` | [#5](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/5) | Cloudflare D1 core auth, host-only cookies, CSRF, rate limiting, append-only `email_suppressions` |
| `PQ-4` | [#6](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/6) | WebAuthn L3 Passkeys (`COSE -49/-48/-50`), `ML-KEM-768` encrypted TOTP MFA, recovery codes |
| `PQ-5` | [#8](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/8) | 15-provider OAuth 2.0/OIDC and OAuth 2.1 PKCE/DCR AI connector handlers |
| `PQ-6` | [#11](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/11) | Cross-origin `ML-DSA-65` verified-member assertions, JWKS rotation, minimal OIDC federation |
| `PQ-7` | [#44](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/44) | Pure-Rust `pq-auth-native` verifier, PKCE `S256`, RFC 8252 loopback listener, TS/Rust vectors |
| `PQ-8` | [#45](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/45) | Durable Object SQLite (`SqlStorage`) adapter with full D1 parity and `founders_waitlist` isolation |
| `PQ-9` | [#46](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/46) | `SecretStore` (`ZeroizeOnDrop`), OS keychain backends, `SessionManager`, zero-WebView Tauri 2 bridge |
| `PQ-15` | [#50](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/50) | Browser `GET /authorize` consent flows, SSRF-safe CIMD, resource normalization (`#19`, `#20`) |
| `PQ-11` | [#51](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/51) | TOTP HTTP handlers, passkey list/delete lockout guard, session-bound `X-CS-Step-Up` (`#18`, `#34`) |
| `PQ-12` | [#55](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/55) | Unified `createPqAuthRouter` / `createPqAuthWorker`, account lifecycle, scheduled pruning (`#17`) |
| `PQ-13` | [#57](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/57) | `tools/pq-keygen.mjs`, batched D1 envelope rotation, `tools/verify-edge-pq.mjs`, runbook (`#56`) |
| `#49` | [#58](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/58) | Adopted published `@colorado-startups/ai-application-connectors@^0.1.0` (23 AI clients), removed `.npmrc` |
| `PQ-14` | [#59](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/59) | Standalone `examples/cloudflare-worker/`, `npm run check:pack`, `release.yml`, `CHANGELOG.md`, install docs |
| `PQ-16` | [#60](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/60) | `workerd` `10 ms` Free CPU budget benchmark (`npm run bench:worker`), Free vs Paid docs, zero-cron DO `alarm()` sweep helper |

### Added

- **Post-quantum cryptography (`packages/core`)**: Native WebCrypto `ML-DSA-65` (FIPS 204) `v2` signing with `v1` HMAC-SHA256 dual-verify, `ML-KEM-768` (FIPS 203) + `HKDF-SHA-256` + `AES-256-GCM` (`pqe1`) envelopes with AAD context binding, and `X25519MLKEM768` edge TLS inspection/enforcement.
- **D1 & Durable Object SQLite adapters (`packages/cloudflare-d1`, `packages/cloudflare-do`)**: Join, magic-link, PBKDF2-SHA256 (`100,000` iter) + pepper auth, host-only cookies, CSRF checks, rate limiting, append-only `email_suppressions`, account delete/export lifecycle, 6-table cleanup, and `SqlStorage` parity with strict `founders_waitlist` isolation.
- **Passkeys, MFA & step-up auth (`packages/webauthn`, `packages/totp`)**: WebAuthn L3 `COSE -49/-48/-50` passkeys with `EdDSA`/`ES256` fallback, `ML-KEM-768` encrypted TOTP HTTP handlers, single-use recovery codes, session-bound `ML-DSA-65` `X-CS-Step-Up` proofs, and cursor-paginated `rotateTotpEnvelopesBatch`.
- **OAuth 2.0/OIDC, AI connectors & federation (`packages/oauth`, `packages/ai-connectors`, `packages/federation`)**: 15-provider OAuth 2.0/OIDC sign-in, 23-app OAuth 2.1 PKCE/DCR/CIMD AI connectors with `GET /authorize` consent and pairing codes, cross-origin `ML-DSA-65` assertions, JWKS rotation, and minimal OIDC federation.
- **Unified router & runnable example (`packages/router`, `examples/cloudflare-worker`)**: Single Web Standards `createPqAuthRouter` / `createPqAuthWorker` entrypoint, `handleScheduledCleanup`, and standalone Worker template with placeholder D1/rate-limit config, `webcrypto_modern_algorithms`, and observability enabled.
- **Native Rust crates (`crates/pq-auth-native`, `crates/pq-auth-tauri`)**: Pure-Rust `#![forbid(unsafe_code)]` FIPS 204 `ML-DSA-65` verifier, PKCE `S256` in `Zeroizing<String>`, RFC 8252 loopback server, `SecretStore` with feature-gated OS keychains, `SessionManager`, and zero-WebView Tauri 2 IPC bridge.
- **Operator tooling & release pipeline (`tools/`, `.github/workflows/release.yml`)**: `pq-keygen.mjs`, `verify-edge-pq.mjs`, `docs/key-rotation.md`, `check-pack.mjs` (`npm pack` subpath + `NodeNext`/`Bundler` TypeScript + example Worker smoke test), and tag-triggered CI + `secret-scan` + npm OIDC provenance publish + `cargo publish --dry-run --locked -p pq-auth-native`.
- **Zero-cron DO `alarm()` sweep & `workerd` CPU budget suite (`packages/cloudflare-do/alarm-sweep.ts`, `test/worker/cpu-budget.worker.test.ts`)**: `createDurableObjectAuthSweeper`, `ensureAuthSweepAlarm`, and `handleAuthSweepAlarm` reusing `pruneExpiredAuthRecords` with bounded intervals (`60s` to `30d`), `rescheduleWhenIdle: false` idle stop, optional external `db` override, and strict `founders_waitlist` isolation, plus `npm run bench:worker` and Free (`10 ms`) vs Paid (`30M CPU ms`/month) tables in `README.md` and `THREAT-MODEL.md`.

### Security

- Pre-verification session revocation and unverified-credential purge (`#35`), single-batch atomic token/reset consumption (`#36`), pre-consumption WebAuthn payload validation (`#21`), `rateLimitFailClosed` and `maxJsonBytes` enforcement (`#13`), atomic last-factor lockout protection (`#18`, `#34`), and SSRF-safe CIMD metadata fetch (`#50`).
- Removed `.npmrc` (`allow-remote=root`) after switching to published `@colorado-startups/ai-application-connectors@^0.1.0` (`#58`).
