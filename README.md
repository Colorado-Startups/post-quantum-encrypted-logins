# post-quantum-encrypted-logins

Open-source Apache-2.0 SDK (`@colorado-startups/post-quantum-encrypted-logins`) for post-quantum encrypted authentication on Cloudflare Workers + D1 and native Mac, Windows, Linux, and iOS apps.

```mermaid
flowchart TB
  C["Browser / AI Client / Native App"] -->|"Layer 1: X25519MLKEM768 hybrid TLS"| E["Cloudflare Edge Worker"]
  E -->|"Layer 2: ML-DSA-65 (FIPS 204) v2 tokens<br/>with v1 HMAC-SHA256 dual-verify"| S["Session & Federation Assertions"]
  E -->|"Layer 3: ML-KEM-768 (FIPS 203) + HKDF-SHA-256 + AES-256-GCM"| D[("Cloudflare D1 Auth Tables")]
  E -->|"Layer 4: WebAuthn L3 ML-DSA (-49/-48/-50) & TOTP"| M["Passkeys & MFA"]
  E -->|"Layer 5: 15 OAuth/OIDC IdPs + 23 AI MCP connectors"| O["External Identity & AI Clients"]
  N["crates/pq-auth-native (Mac / Win / Linux / iOS)"] -->|"RFC 8252 loopback PKCE + OS Keychain"| E
  D -. "strict isolation (no shared tables, host-only cookies)" .- T[("Isolated Tenant / Founders Guild")]
```

## Layers & Roadmap

Tracked publicly on [Board #53](https://github.com/orgs/Colorado-Startups/projects/53).

| Card | Package / Crate | Status | Scope |
| --- | --- | --- | --- |
| PQ-1 | Repo root, `.github/workflows/`, `crates/pq-auth-native/` | Done ([#1](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/1)) | Architecture, threat model, `llms.txt`, strict TS/Rust/secret-scan CI |
| PQ-2 | `packages/core/pq-crypto.ts` | Done ([#3](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/3)) | `ML-DSA-65` signing (`v2` + `v1` dual-verify), `ML-KEM-768` + `AES-256-GCM` envelope encryption, `X25519MLKEM768` edge TLS check |
| PQ-3 | `packages/cloudflare-d1/` | Done ([#5](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/5)) | Join, magic-link, PBKDF2-SHA256 (`100,000` iter) + pepper password auth, host-only cookies, CSRF, rate limiting, append-only suppression ledger |
| PQ-4 | `packages/webauthn/`, `packages/totp/` | Done ([#6](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/6)) | WebAuthn L3 Passkeys (`COSE -49/-48/-50` with `EdDSA`/`ES256` fallback), `ML-KEM-768` encrypted TOTP MFA & recovery codes (verified via Chrome DevTools virtual authenticator) |
| PQ-5 | `packages/oauth/`, `packages/ai-connectors/` | Done ([#8](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/8)) | Zero-dep WebCrypto OAuth 2.0/OIDC (15 providers) & OAuth 2.1 PKCE/DCR / pairing-code linking for 23 AI apps |
| PQ-6 | `packages/federation/` | Done ([#11](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/11)) | Cross-origin `ML-DSA-65` verified-member assertions (`v2` + `v1` dual-verify, `kid` rotation) & optional minimal OIDC federation |
| PQ-7 | `crates/pq-auth-native/` | Done ([#44](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/44)) | Pure-Rust auth core: `ML-DSA-65` `v2` & OIDC verifier, PKCE `S256` (`Zeroizing<String>`), RFC 8252 `127.0.0.1` loopback server, and cross-language TS/Rust test vectors |
| PQ-8 | `packages/cloudflare-do/` | Done ([#45](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/45)) | Cloudflare Durable Object SQLite (`SqlStorage`) adapter with full D1 parity, ordered migrations, and strict `founders_waitlist` isolation |
| PQ-9 | `crates/pq-auth-native/`, `crates/pq-auth-tauri/` | Done ([#46](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/46)) | `SecretStore` trait (`ZeroizeOnDrop`), mock + feature-gated OS keychain backends, `SessionManager`, and zero-WebView Tauri 2 IPC bridge (`pq_auth_*`) with allowlisted HTTPS proxy and zero tokens in JS |
| PQ-10 | `crates/pq-auth-native/`, `crates/pq-auth-tauri/` | Done ([#62](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/62)) | Native mobile and platform Passkey bridges (`ASWebAuthenticationSession`, `ASAuthorizationController`, Windows Hello) |
| PQ-11 | `packages/totp/`, `packages/webauthn/`, `packages/cloudflare-d1/` | Done ([#51](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/51)) | TOTP MFA, recovery codes, and session-bound `ML-DSA-65` step-up auth HTTP handlers plus passkey list/delete with atomic last-factor lockout protection (`#18`, `#34`) |
| PQ-12 | `packages/router/`, `packages/cloudflare-d1/` | Done ([#55](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/55)) | Unified Worker auth router, account lifecycle (delete/export), and scheduled cleanup |
| PQ-13 | `packages/totp/rotation.ts`, `tools/`, `docs/key-rotation.md` | Done ([#57](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/57)) | PQ key generation, batched D1 envelope rotation, edge diagnostics tooling, and key-rotation runbook (`#56`) |
| PQ-14 | `examples/cloudflare-worker/`, `.github/workflows/`, `tools/check-pack.mjs` | Done ([#59](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/59)) | Runnable Cloudflare Worker example, `npm pack` subpath/TS smoke test, `CHANGELOG.md`, and trusted npm/`crates.io` release pipeline |
| PQ-15 | `packages/ai-connectors/`, `packages/federation/` | Done ([#50](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/50)) | Browser-facing `GET /authorize`, interactive consent flow with RFC 8252 `302` callback redirects, SSRF-safe CIMD resolution, canonical resource URL normalization, and `refresh_scopes` preservation (`#19`, `#20`) |
| PQ-16 | `packages/cloudflare-do/`, `test/worker/cpu-budget.worker.test.ts` | Done ([#60](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/pull/60)) | `workerd` `10 ms` Free CPU budget benchmark (native PQ ops + auth routes) and zero-cron DO `alarm()` session/nonce sweep helper |

## Install

> Note: Git tag and GitHub Release `v0.1.0` already exist on `d814e098` (published before `.github/workflows/release.yml`), while npmjs.org and `crates.io` do not have a published package yet. npmjs.org requires a one-time authenticated bootstrap publish (for example `0.0.0-stage`) to create the package page and configure Trusted Publishing (`Colorado-Startups` / `post-quantum-encrypted-logins` / `release.yml`), after which the first automated npm/`crates.io` publish should bump the version (for example `0.1.1` or `0.2.0`, updating `examples/cloudflare-worker/package.json` to match) and cut a new matching tag rather than moving `v0.1.0`. Once published via `.github/workflows/release.yml`, install with the snippets below.

### TypeScript / Cloudflare Workers (npm)

Requires Node.js `>=26` (or Cloudflare Workers with `compatibility_flags = ["webcrypto_modern_algorithms"]`).

```bash
npm install @colorado-startups/post-quantum-encrypted-logins
```

| Subpath Export | Purpose |
| --- | --- |
| `@colorado-startups/post-quantum-encrypted-logins` / `./core` | `ML-DSA-65`, `ML-KEM-768`, `X25519MLKEM768` edge TLS check, constants |
| `./cloudflare-d1` | D1 auth store, HTTP handlers, account lifecycle, `requireStepUp` |
| `./cloudflare-do` | Durable Object SQLite (`SqlStorage`) adapter, ordered migrations, and zero-cron `alarm()` sweep (`createDurableObjectAuthSweeper`, `ensureAuthSweepAlarm`, `handleAuthSweepAlarm`) |
| `./webauthn` | WebAuthn L3 Passkeys (`COSE -49/-48/-50` with `EdDSA`/`ES256` fallback) |
| `./totp` | `ML-KEM-768` encrypted TOTP MFA, recovery codes, batched rotation |
| `./oauth` | Zero-dep WebCrypto OAuth 2.0/OIDC across 15 identity providers |
| `./ai-connectors` | OAuth 2.1 PKCE/DCR/CIMD AI connectors across 23 AI clients |
| `./federation` | Cross-origin `ML-DSA-65` assertions, JWKS rotation, minimal OIDC IdP |
| `./router` | Unified `createPqAuthRouter` / `createPqAuthWorker` + `handleScheduledCleanup` |

### Native Rust (Cargo)

```toml
[dependencies]
pq-auth-native = "0.1"
# Optional OS keychain backends (macOS/iOS Keychain, Windows Credential Manager, Linux Secret Service):
# pq-auth-native = { version = "0.1", features = ["os-keychain"] }
```

Before `v0.1.0` is published to `crates.io`, depend on the repository directly via Git:

```toml
[dependencies]
pq-auth-native = { git = "https://github.com/Colorado-Startups/post-quantum-encrypted-logins.git", package = "pq-auth-native" }
```

## Runnable Cloudflare Worker Example

A standalone starter Worker lives in [`examples/cloudflare-worker/`](examples/cloudflare-worker/README.md) with `wrangler.jsonc` (`webcrypto_modern_algorithms`, placeholder D1 and rate-limit bindings, observability enabled), `createPqAuthRouter`, and `handleScheduledCleanup`:

```ts
import { createPqAuthRouter } from "@colorado-startups/post-quantum-encrypted-logins/router";

const router = createPqAuthRouter({
  tls: { mode: "observe" },
  coreAuth: true,
  accountLifecycle: true,
  aiConnectors: { issuer: "https://auth.example.org", resource: "https://auth.example.org/mcp" },
});
```

```bash
cd examples/cloudflare-worker
npm install
npx wrangler d1 migrations apply DB --local
npx wrangler dev
```

## Cloudflare Workers + D1 Quickstart

Enable native post-quantum WebCrypto algorithms in `wrangler.jsonc` (no custom lattice math or WASM fallback required where `workerd` provides native primitives):

```jsonc
{
  "compatibility_date": "2026-08-15",
  "compatibility_flags": ["webcrypto_modern_algorithms"]
}
```

Manage signing and encapsulation keys exclusively as Worker secrets (never commit raw keys or place them in `wrangler.jsonc`):

```bash
wrangler secret put PQ_SIGNING_SEED_V2
wrangler secret put PQ_KEM_PRIVATE_SEED_V1
wrangler secret put PASSWORD_PEPPER
```

## Workers Free (`10 ms`) vs Paid (`30M CPU ms`) CPU Budget & Zero-Cron DO Alarm Sweep

Measured under local `workerd` (`@cloudflare/vitest-plugin` `1.11.2`, `compatibility_flags = ["webcrypto_modern_algorithms"]`, reproducible with `npm run bench:worker`). Because `workerd` quantizes `performance.now()` to `1 ms` ticks, fast native primitives are amortized over `20` to `100` operations per sample (`Samples x Ops`). Production Cloudflare Workers freeze timers between I/O for Spectre mitigation and run on varying edge CPUs, so confirm production **CPU time P99** in the Cloudflare Dashboard **Metrics** tab or via `wrangler dev` + Chrome DevTools CPU Profiler.

### Native `workerd` Cryptographic Primitives

| Operation | Algorithm | Samples x Ops | Local p50 (ms/op) | Local p95 (ms/op) | max (ms/op) | `10 ms` Free CPU Fit |
| --- | --- | --- | --- | --- | --- | --- |
| `ML-DSA-65` keygen | FIPS 204 | 5x20 | 0.050 | 0.050 | 0.050 | Under `10 ms` |
| `ML-DSA-65` seed import + pubkey | FIPS 204 | 5x20 | 0.050 | 0.050 | 0.050 | Under `10 ms` |
| `ML-DSA-65` token sign (`v2`) | FIPS 204 | 5x20 | 0.200 | 0.200 | 0.200 | Under `10 ms` |
| `ML-DSA-65` token verify (`v2`) | FIPS 204 | 5x50 | 0.100 | 0.140 | 0.140 | Under `10 ms` |
| `ML-KEM-768` keygen | FIPS 203 | 5x100 | 0.020 | 0.020 | 0.020 | Under `10 ms` |
| `ML-KEM-768` encapsulate | FIPS 203 | 5x100 | 0.010 | 0.010 | 0.010 | Under `10 ms` |
| `ML-KEM-768` decapsulate | FIPS 203 | 5x100 | 0.010 | 0.010 | 0.010 | Under `10 ms` |
| Envelope encrypt (`pqe1`) | `ML-KEM-768` + `HKDF` + `AES-256-GCM` | 5x50 | 0.040 | 0.040 | 0.040 | Under `10 ms` |
| Envelope decrypt (`pqe1`) | `ML-KEM-768` + `HKDF` + `AES-256-GCM` | 5x50 | 0.040 | 0.060 | 0.060 | Under `10 ms` |
| Envelope rotate (`pqe1`) | `ML-KEM-768` decaps + encaps | 5x25 | 0.080 | 0.080 | 0.080 | Under `10 ms` |
| Password hash | `PBKDF2-SHA256` (`100k`) + HMAC pepper | 5x1 | 6.000 | 6.000 | 6.000 | Headroom tight |
| Password verify | `PBKDF2-SHA256` (`100k`) + HMAC pepper | 5x1 | 6.000 | 7.000 | 7.000 | Headroom tight |

### Core Auth Routes & DO Alarm Sweep (`workerd` + D1/SQLite)

| Route / Operation | Crypto + Storage Work | Samples x Ops | Local p50 (ms/op) | Local p95 (ms/op) | Tier Guidance |
| --- | --- | --- | --- | --- | --- |
| `GET /api/auth/me` | SHA-256 session cookie + D1 read | 10x1 | 0.000 | 1.000 | Free OK |
| `POST /api/auth/join` (magic-link) | CSPRNG token + D1 batch write | 10x1 | 1.000 | 1.000 | Free OK |
| `POST /api/auth/join` (password) | `PBKDF2-SHA256` (`100k`) + D1 batch write | 5x1 | 7.000 | 8.000 | Prefer Paid or passwordless |
| `POST /api/auth/verify` | Atomic D1 token redeem + session create | 10x1 | 0.000 | 1.000 | Free OK |
| `POST /api/auth/login` (magic-link) | SHA-256 token + D1 write | 10x1 | 0.000 | 1.000 | Free OK |
| `POST /api/auth/login` (password) | `PBKDF2-SHA256` (`100k`) + D1 session write | 5x1 | 7.000 | 7.000 | Prefer Paid or passwordless |
| `POST /api/auth/totp/enroll` | `ML-KEM-768` `encryptEnvelope` + D1 write | 10x1 | 1.000 | 1.000 | Free OK |
| `POST /api/auth/totp/verify` | `ML-KEM-768` decrypt + TOTP + `ML-DSA-65` sign | 10x1 | 1.000 | 1.000 | Free OK |
| `POST /api/federation/assertion` | D1 session read + `ML-DSA-65` `v2` sign | 10x1 | 0.000 | 1.000 | Free OK |
| `verifyVerifiedSessionRequest` | `ML-DSA-65` `v2` assertion verify | 5x50 | 0.100 | 0.120 | Free OK |
| `GET /.well-known/jwks.json` | Public `AKP` JWKS JSON response | 10x1 | 0.000 | 1.000 | Free OK |
| `DELETE /api/auth/account` | Atomic D1 multi-table delete + suppression | 10x1 | 1.000 | 2.000 | Free OK |
| DO `alarm()` sweep (6 tables) | `pruneExpiredAuthRecords` + `setAlarm` | 10x1 | 1.000 | 1.000 | Zero Cron Triggers |

### Free vs Paid Guidance

| Plan | Limits | Recommendation |
| --- | --- | --- |
| **Workers Free (`$0/mo`)** | `10 ms` CPU/invocation, `5` Cron Triggers/account | Native `ML-DSA-65` and `ML-KEM-768` are sub-millisecond (`0.010` to `0.200 ms/op` locally) and are not the bottleneck. Passwordless flows (magic-link, WebAuthn L3 passkeys, OAuth 2.0/OIDC), `ML-DSA-65` assertions, `ML-KEM-768` TOTP, and DO sweeps fit comfortably inside `10 ms`. Cache imported `CryptoKey` objects at isolate/module scope instead of re-importing seeds per request. |
| **Workers Paid (`$5/mo`)** | `30M CPU ms`/month included, `30 s` default CPU cap (configurable up to `5 min`) | Recommended when enabling `100,000`-iteration `PBKDF2-SHA256` password login/signup at scale (`6` to `8 ms` locally, leaving narrow margin against `10 ms` on slower edge hardware). |
| **Zero-cron cleanup** | `0` Cron Triggers consumed | Use `createDurableObjectAuthSweeper` / `handleAuthSweepAlarm` (with `rescheduleWhenIdle: false` on per-tenant DOs) to prune the 6 consumable auth tables without touching `email_suppressions` or `founders_waitlist`. Pass `db: env.DB` when using a singleton DO to sweep D1. |

```ts
import { DurableObject } from "cloudflare:workers";
import {
  applyAuthMigrations,
  createDurableObjectAuthSweeper,
  type DurableObjectAlarmStorageLike,
  type DurableObjectAuthSweeper,
} from "@colorado-startups/post-quantum-encrypted-logins/cloudflare-do";

export class AuthTenantDO extends DurableObject {
  private readonly sweeper: DurableObjectAuthSweeper;

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env);
    this.sweeper = createDurableObjectAuthSweeper(ctx.storage as DurableObjectAlarmStorageLike, {
      intervalMs: 60 * 60 * 1000,
      rescheduleWhenIdle: false,
    });
    void ctx.blockConcurrencyWhile(async () => {
      applyAuthMigrations(ctx.storage);
    });
  }

  async ensureSweepScheduled(): Promise<void> {
    await this.sweeper.ensureScheduled();
  }

  async alarm(): Promise<void> {
    await this.sweeper.alarm();
  }
}
```

## D1 Auth Schema Compatibility & Tenant Isolation

Designed to stay drop-in compatible with the `Colorado-Startups/website` D1 community auth schema while enforcing strict multi-tenant and Founders Guild isolation:

| Boundary | Tables / Cookies | Rule |
| --- | --- | --- |
| Compatible core auth tables | `community_members`, `member_sessions`, `member_auth_tokens`, `member_preferences`, `member_sources`, `email_suppressions`, `member_quests`, `member_oauth_identities` | Exported as `COMPATIBLE_D1_AUTH_TABLES` in `packages/core` |
| Isolated tenant / Founders Guild | `founders_waitlist`, standalone tenant hosts | Excluded from core auth tables (`ISOLATED_TENANT_TABLES`); never coupled or queried by core auth |
| Session cookies | `cs_session` (`HttpOnly; Secure; SameSite=Lax; Path=/`), `cs_logged_in=1` presence hint | Host-only with no `Domain=` attribute so cookies never cross subdomains or tenants |

## Native Targets

`crates/pq-auth-native` provides the cross-platform Rust foundation for Mac, Windows, Linux, and iOS companion apps using RFC 8252 `127.0.0.1` loopback PKCE (desktop), `ASWebAuthenticationSession` / Universal Links (iOS), native OS Passkeys, and OS Keychain / Credential Manager storage so tokens never cross into WebView JavaScript.

## Local Development

Requires Node.js `>=26` and Rust `1.94.0` (with `clippy` and `rustfmt`).

```bash
npm ci
npm run typecheck
npm run build
npm run test:unit
npm run test:worker
npm run bench:worker
npm run check:pack
npm run check:rust
```

## Docs

- [`examples/cloudflare-worker/README.md`](examples/cloudflare-worker/README.md) for the standalone Cloudflare Worker starter template
- [`CHANGELOG.md`](CHANGELOG.md) for release history and versioning policy
- [`AGENTS.md`](AGENTS.md) for contributor and coding-agent rules
- [`docs/native-platforms.md`](docs/native-platforms.md) for macOS/iOS entitlements, Universal Links AASA, `ASWebAuthenticationSession` / `ASAuthorizationController`, and Windows Hello setup
- [`docs/key-rotation.md`](docs/key-rotation.md) for key generation, dual-verify rotation, rollback, and edge diagnostics
- [`THREAT-MODEL.md`](THREAT-MODEL.md) for trust boundaries, threats, and accepted risks
- [`SECURITY.md`](SECURITY.md) for private vulnerability reporting and key hygiene
- [`llms.txt`](llms.txt) for concise machine-readable AEO/SEO documentation

## License

[Apache-2.0](LICENSE)
