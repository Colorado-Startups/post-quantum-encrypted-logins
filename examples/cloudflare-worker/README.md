# Cloudflare Worker Example

Minimal standalone Cloudflare Worker demonstrating `createPqAuthRouter` and `handleScheduledCleanup` from `@colorado-startups/post-quantum-encrypted-logins` with D1, rate limiting, native post-quantum WebCrypto (`webcrypto_modern_algorithms`), and zero product branding.

## Prerequisites

- Node.js `>= 26`
- Cloudflare Wrangler (`devDependencies` includes `wrangler`)
- `compatibility_flags: ["webcrypto_modern_algorithms"]` in `wrangler.jsonc`

## Install & Run Locally

```bash
npm install
npx wrangler d1 migrations apply DB --local
npx wrangler dev
```

After editing bindings in `wrangler.jsonc`, regenerate binding types:

```bash
npx wrangler types
```

## Bindings & Secrets

Non-secret configuration lives in `wrangler.jsonc` `vars`. Never commit secrets or place real Cloudflare IDs or OAuth credentials in `wrangler.jsonc`.

| Binding | Type | Source | Purpose |
| --- | --- | --- | --- |
| `DB` | D1 database | `wrangler.jsonc` | Core auth, MFA, AI connector, and federation tables (replace the placeholder `database_id` before deploying) |
| `AUTH_RATE_LIMIT` | Rate limit | `wrangler.jsonc` | Per-IP, per-route request throttling (`60` requests / `60s`) |
| `AUTH_ISSUER` | Var | `wrangler.jsonc` | Issuer URL for OIDC federation and AI connector metadata |
| `AUTH_AUDIENCES` | Var | `wrangler.jsonc` | Comma-separated allowed federation audience URLs |
| `PQ_SIGNING_KID` | Var | `wrangler.jsonc` | Key ID for `ML-DSA-65` signing (`dsa-v2-primary`) |
| `PQ_KEM_KID` | Var | `wrangler.jsonc` | Key ID for `ML-KEM-768` envelope encryption (`kem-v1-primary`) |
| `PQ_TLS_MODE` | Var | `wrangler.jsonc` | `observe` (header only) or `enforce` (`426` without `X25519MLKEM768`) |
| `PASSWORD_PEPPER` | Secret | `wrangler secret put` | HMAC-SHA256 pre-hash pepper for PBKDF2 passwords and recovery codes |
| `PQ_SIGNING_SEED_V2` | Secret | `wrangler secret put` | 32-byte `ML-DSA-65` seed (enables step-up proofs and federation) |
| `PQ_KEM_PRIVATE_SEED_V1` | Secret | `wrangler secret put` | 64-byte `ML-KEM-768` seed (enables encrypted TOTP MFA) |

Generate and pipe keys straight into Wrangler without printing raw secrets (from the repository root):

```bash
node ../../tools/pq-keygen.mjs --type pepper --secret-name PASSWORD_PEPPER --wrangler --config wrangler.jsonc
node ../../tools/pq-keygen.mjs --type ml-dsa-65 --kid dsa-v2-primary --secret-name PQ_SIGNING_SEED_V2 --wrangler --config wrangler.jsonc
node ../../tools/pq-keygen.mjs --type ml-kem-768 --kid kem-v1-primary --secret-name PQ_KEM_PRIVATE_SEED_V1 --wrangler --config wrangler.jsonc
```

For local `wrangler dev`, place temporary test values in an untracked `.dev.vars` file (never commit `.dev.vars` or `.env`).

## Routes Mounted

| Route | Activation | Description |
| --- | --- | --- |
| `GET /healthz` | Always | Returns `{ ok: true, algorithms }` with `Cache-Control: no-store` |
| `POST /api/auth/{join,login,verify,logout,reset}`, `GET /api/auth/me` | Always | Core D1 auth with host-only cookies and CSRF checks |
| `DELETE /api/auth/account`, `GET /api/auth/account/export` | Always | Step-up-gated deletion (retaining SHA-256 suppressions) and sanitized export |
| `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`, `/api/ai-oauth/*` | Always | OAuth 2.1 PKCE/DCR/CIMD AI connector endpoints |
| `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/api/federation/*` | When `PQ_SIGNING_SEED_V2` is set | `ML-DSA-65` verified-member assertions and OIDC federation |
| `/api/auth/totp/*` | When `PQ_KEM_PRIVATE_SEED_V1` is set | `ML-KEM-768` envelope-encrypted TOTP MFA and recovery codes |
| Cron `0 * * * *` | Always | `handleScheduledCleanup` prunes expired/consumed rows across 6 tables |

## Smoke Test (`wrangler dev`)

```bash
curl -s http://127.0.0.1:8787/healthz | jq .
curl -s http://127.0.0.1:8787/.well-known/oauth-authorization-server | jq .
curl -s http://127.0.0.1:8787/.well-known/openid-configuration | jq .
curl -s http://127.0.0.1:8787/.well-known/jwks.json | jq .
```

## Security & Tenant Isolation

- All cookies are host-only (`HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain=` attribute).
- Replace `defaultOnSendAuthEmail` in `src/index.ts` with your transactional email provider; never log raw emails, tokens, or invite URLs.
- For browser-facing `GET /authorize` flows (AI connectors or OIDC federation), pass `loginPath` or mount a same-origin `/login` page that calls `POST /api/auth/login` and resumes only a validated local return path.
- Core auth migrations never touch tenant-isolated tables such as `founders_waitlist`.
- For key rotation, rollback, and live edge diagnostics, see [`../../docs/key-rotation.md`](../../docs/key-rotation.md).
