# Threat Model

**Scope:** `@colorado-startups/post-quantum-encrypted-logins` (TypeScript Cloudflare Workers + D1 packages and `crates/pq-auth-native`). Policy and reporting: [`SECURITY.md`](SECURITY.md).

## Trust Boundaries

```mermaid
flowchart LR
  U["Browser / AI Client"] -->|"TLS (X25519MLKEM768)"| W["Cloudflare Worker"]
  N["Native App (Mac/Win/Linux/iOS)"] -->|"RFC 8252 loopback PKCE / ASWebAuth"| W
  N --> K["OS Keychain / Credential Manager"]
  W -->|"Envelope-encrypted (ML-KEM-768)"| D[("D1 Auth Tables")]
  W -->|"Verified assertion (ML-DSA-65 v2)"| F["Companion App"]
  W --> O["External OAuth 2.0 / OIDC IdPs"]
  W -. "No shared tables, host-only cookies" .- T[("Isolated Tenant / Founders Guild")]
```

## Threats & Mitigations

| Surface | Threat | Mitigation | Location |
| --- | --- | --- | --- |
| Client-to-edge transport | Harvest-now-decrypt-later (HNDL) TLS interception | Inspect `request.cf.tlsClientKeyExchangeGroup` for `X25519MLKEM768`; support `observe` and `enforce` (`426 Upgrade Required`) modes with strict `cf === undefined` localhost bypass guard; document zone-level TLS policy for global enforcement | `packages/core/pq-crypto.ts` |
| Signed session & federation tokens | Forgery, quantum signature break, algorithm downgrade, key-id confusion | Versioned format `<ver>.<kid>.<payload>.<sig>`; `v2` checks only `ML-DSA-65` keys, `v1` checks only `HMAC-SHA256` keys when `allowV1 !== false`; version and `kid` bound in signed bytes; signature verified before JSON parsing; `maxTokenBytes` cap on sign and verify; strict `exp`, `iat`, `aud`, `iss`, `sub`, `emailVerified`, lifetime cap, and prototype-key rejection; `X-CS-Verified-Session` header middleware, `kid` rotation with capped HTTPS JWKS auto-refresh, and optional minimal OIDC federation (PKCE `S256`, atomic single-use `federation_auth_codes`, `ML-DSA-65`/`ES256` ID tokens, `founders_waitlist` isolated) | `packages/core/pq-crypto.ts`, `packages/federation/` (PQ-6) |
| D1 secrets at rest (TOTP seeds, recovery metadata) | Database dump or cross-row/cross-column ciphertext transplant | `ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM` (`pqe1` envelope); random 12-byte IV per encryption; `maxEnvelopeBytes` cap on encrypt, decrypt, and rotate; AAD cryptographically binds version, `kid`, KEM ciphertext, IV, and caller context (e.g. `member:<id>:totp_seed`) | `packages/core/pq-crypto.ts`, `packages/totp/` (PQ-4) |
| Key rotation & runtime exposure | Long-lived key compromise or accidental export | `kid`-indexed keyrings enable zero-downtime rotation (`rotateEnvelope`, dual-verify); imported private keys default to `extractable: false`; secrets injected via `wrangler secret put`, never committed to Git or `wrangler.jsonc` | `packages/core/pq-crypto.ts`, `SECURITY.md` |
| Passwords & credential stuffing | Brute force on D1 dump, unverified signup login | Exact `100,000`-iteration PBKDF2-SHA256 (matching `workerd` WebCrypto cap) over HMAC-SHA256 `PASSWORD_PEPPER` pre-hash + 16-byte random salt + constant-time compare; `email_verified_at IS NOT NULL` enforced before login with constant-time dummy PBKDF2 equalization (`#35`) | `packages/cloudflare-d1/` (PQ-3, #35) |
| WebAuthn L3 Passkeys & MFA | Credential cloning, cross-origin phishing, challenge replay, PQ downgrade | RFC 9964 `AKP` COSE keys (`-49`/`-48`/`-50` ahead of `EdDSA`/`ES256`), strict CBOR & DER ECDSA decoding, `rpIdHash`/origin/UP/UV checks, handler-level `requirePostQuantum` enforcement and `rp_id`/`expected_origin`-scoped atomic challenge consumption (`#32`), `residentKey: "required"` discoverable passkey registration in Worker handlers (`#39`), `member_id`-scoped registration challenges, `signCount` clone detection, atomic verified-TOTP preservation during unconfirmed re-enrollment (`#38`), and single-use peppered recovery codes | `packages/webauthn/`, `packages/totp/` (PQ-4, #32, #38, #39) |
| Mutating auth routes | Cross-Site Request Forgery (CSRF) | Enforce `Sec-Fetch-Site: same-origin` and/or matching `Origin` on mutating routes; reject cross-site requests | `packages/cloudflare-d1/` (PQ-3) |
| Sessions & magic-link / reset tokens | Session fixation, token replay, email enumeration, concurrent reset and sign-in races | Fresh CSPRNG tokens stored only as SHA-256 digests; `HttpOnly; Secure; SameSite=Lax; Path=/` host-only cookie (no `Domain=`); single atomic `db.batch` token redemption and password reset gating every mutation on the unconsumed, unexpired token with consumption last (`#36`); pre-verification session revocation and unverified-credential purge on `magic_login`/`confirmPasswordReset` (`#35`); `onSendAuthEmail` awaited when `ExecutionContext` is omitted or scheduled via `ctx.waitUntil` when supplied so isolate shutdown never drops auth emails (`#42`); neutral responses on magic-link and reset | `packages/cloudflare-d1/` (PQ-3, #35, #36, #42) |
| OAuth 2.0 / OIDC & AI connectors | Account pre-hijacking, `nOAuth`, token theft, redirect abuse, last-factor lockout | PKCE `S256` (12/15 providers; required for all OAuth 2.1 AI clients), compact HMAC-SHA256 host-only state/pending cookies, Apple `form_post` + ES256 client JWT + `Origin` check, Microsoft `nOAuth` (`tid`/`xms_edov`) check, GitHub `/user/emails` verification, pre-hijacking refusal on unverified accounts (including unverified callback re-login), leaving uncollected local terms/privacy consent columns `NULL` on first-time OAuth callback (`#41`), zero session issuance on unverified `handleComplete` signups with `503 unavailable` guard when `onSendAuthEmail` is omitted (`#35`) and awaiting `onSendAuthEmail` when `ExecutionContext` is omitted (`#42`), zero persisted third-party OAuth access/refresh tokens in D1, RFC 7591 DCR with LRU caps, RFC 8252 loopback redirect matching, SHA-256-hashed 1-time pairing codes and Bearer tokens, split-auth `/mcp` guard with RFC 9728 `WWW-Authenticate`, per-app 1-click revoke, and atomic SQL lockout guards | `packages/oauth/`, `packages/ai-connectors/` (PQ-5, #35, #41, #42) |
| Multi-tenant / Founders Guild boundary | Cross-boundary privilege escalation | Core auth tables (`COMPATIBLE_D1_AUTH_TABLES`) strictly exclude `founders_waitlist` and tenant-specific tables (`ISOLATED_TENANT_TABLES`); host-only cookies prevent subdomain bleed | `packages/core/types.ts` |
| Native desktop & mobile apps | WebView XSS stealing session tokens; redirect interception | Pure-Rust `#![forbid(unsafe_code)]` core with FIPS 204 `ML-DSA-65` `v2`/OIDC sig-before-JSON verification, RFC 7636 PKCE `S256` / `state` / `nonce` in `Zeroizing<String>`, RFC 8252 `127.0.0.1:0` single-request loopback listener with constant-time `state` check and zero-reflection CSP HTML; `ASWebAuthenticationSession` / Universal Links (iOS) and OS Keychain / Credential Manager storage (PQ-9/PQ-10) | `crates/pq-auth-native/` (PQ-7) |
| Logs & error messages | Accidental PII, key, or token leakage | Verification returns structured error codes with zero token/secret material; callers must never log raw emails, passwords, tokens, cookies, or invite URLs | All packages |

## Accepted Risks

| Risk | Rationale & Compensating Control |
| --- | --- |
| `request.cf.tlsClientKeyExchangeGroup` only observes the client-to-Cloudflare edge leg | Workers execute after TLS termination and cannot upgrade a negotiated handshake in code. Pair Worker checks with zone TLS settings and origin PQ TLS monitoring |
| `v1` HMAC-SHA256 dual-verify exists during migration | Required for zero-downtime rollout from existing classical tokens. Adopters disable `v1` with `allowV1: false` once clients rotate to `v2` (`ML-DSA-65`) |
| `workerd` caps PBKDF2-SHA256 at `100,000` iterations | Compensated by mandatory HMAC-SHA256 `PASSWORD_PEPPER` pre-hash, per-route rate limits, Passkeys (PQ-4), and TOTP MFA (PQ-4) |
| Classical `ES256`/`EdDSA` fallback in WebAuthn L3 (PQ-4) | Required while browsers and hardware authenticators complete `ML-DSA` (`COSE -49/-48/-50`) rollouts. `ML-DSA` algorithms are advertised first |
| Deleted rows remain in D1 Time Travel restore windows | Platform backup behavior (up to 30 days on D1). Mitigated by `ML-KEM-768` envelope encryption, hashed tokens, and append-only `email_suppressions` |
| Timing differences on neutral auth routes (D1 writes and omitted `ExecutionContext` email awaits) | Neutral join, magic-link, and password-reset routes skip D1 writes when no token is issued (avoiding unauthenticated write amplification against D1 quotas), and await `onSendAuthEmail` when `ExecutionContext` is omitted so isolates do not drop auth emails (`#42`). Compensated by per-IP/route rate limiting, network jitter, and passing `ExecutionContext` (`ctx.waitUntil`) in production Workers to keep email delivery off the response critical path |

## Out of Scope

- Custom lattice cryptography implementations or side-channel hardening of `workerd` BoringSSL internals (delegated to native platform WebCrypto).
- Host-site UI copy, marketing newsletters, domain tables, or billing workflows.
- Deployment secrets rotation schedules owned by adopting operators.

## Changes

| Date | Card / PR | Summary |
| --- | --- | --- |
| 2026-12-25 | PQ-1 (#1) | Initial threat model for `@colorado-startups/post-quantum-encrypted-logins` and `crates/pq-auth-native` |
| 2026-12-25 | PQ-2 (#3) | Shipped native `ML-DSA-65` `v2`/`v1` dual-verify, `ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM` (`pqe1`) envelope encryption with AAD binding and size limits, and `X25519MLKEM768` edge TLS inspection/enforcement (`packages/core/pq-crypto.ts`) |
| 2026-12-25 | PQ-3 (#5) | Shipped Cloudflare D1 join, magic-link, exact `100,000`-iter PBKDF2-SHA256 + `PASSWORD_PEPPER` auth, host-only cookies, CSRF checks, rate limiting, append-only `email_suppressions`, and `founders_waitlist` isolation (`packages/cloudflare-d1/`) |
| 2026-12-25 | PQ-4 (#6) | Shipped WebAuthn L3 Passkeys (`COSE -49/-48/-50` RFC 9964 `AKP` with `EdDSA`/`ES256` fallback, clone detection, atomic challenge consumption), `ML-KEM-768` envelope-encrypted TOTP MFA with `member:<id>:totp_seed` AAD binding, and single-use peppered recovery codes (`packages/webauthn/`, `packages/totp/`) |
| 2026-12-25 | PQ-5 (#8) | Shipped zero-dep WebCrypto OAuth 2.0/OIDC for 15 providers (`packages/oauth/`: PKCE `S256`, Apple `form_post` + ES256 client JWT, Microsoft `tid`/`xms_edov` `nOAuth` guard, pre-hijacking defense, unverified-email deferral, zero persisted third-party tokens, atomic lockout-safe unlink) and OAuth 2.1 PKCE/DCR + 1-time pairing-code linking across 20 AI apps (`packages/ai-connectors/`: RFC 7591 DCR with LRU caps, RFC 8414, RFC 9728 PRM, split-auth `/mcp` guard, per-app 1-click revoke, `founders_waitlist` isolated) |
| 2026-12-25 | PQ-6 (#11) | Shipped cross-origin `ML-DSA-65` `v2` verified-member assertions (`X-CS-Verified-Session`) with `v1` HMAC-SHA256 dual-verify compatibility, strict `iss`/`aud`/`exp`/`sub`/`emailVerified` enforcement, `kid` rotation, capped HTTPS JWKS auto-refresh, and optional minimal OIDC federation (Discovery, JWKS, atomic single-use PKCE `S256` `federation_auth_codes`, `ML-DSA-65`/`ES256` ID tokens, scope-filtered `/userinfo`, `founders_waitlist` isolated) (`packages/federation/`) |
| 2026-12-25 | P0 Hardening (#32, #35, #36) | Enforced WebAuthn handler `requirePostQuantum`/`rp_id`/`expected_origin` policy (#29), blocked unverified password and OAuth logins while revoking pre-verification sessions and purging unverified credentials (#28), and made `confirmPasswordReset` and `verifyAuthTokenAndCreateSession` single-batch atomic to close concurrent reset and email sign-in races (#27) |
| 2026-12-25 | PQ-7 (#44) | Shipped pure-Rust `#![forbid(unsafe_code)]` native auth core (`crates/pq-auth-native/`): FIPS 204 `ML-DSA-65` `v2` assertion and OIDC ID token verifier (sig-before-JSON, canonical base64url, strict claims/JWKS caps), RFC 7636 PKCE `S256` / `state` / `nonce` in `Zeroizing<String>`, RFC 8252 `127.0.0.1:0` single-request loopback listener with zero-reflection CSP HTML, and checked-in TS/Rust cross-language test vectors |
| 2026-12-25 | P1 Fixes (#38-#42) | Preserved active verified TOTP factors during unconfirmed re-enrollment (#26/#38), required discoverable credentials in WebAuthn Worker registration (#25/#39), shipped `migrations/` in npm files and exported `MFA_SCHEMA_STATEMENTS` (#23/#40), stopped recording uncollected terms/privacy consent on first-time OAuth callbacks (#22/#41), awaited `onSendAuthEmail` when `ExecutionContext` is omitted (#24/#42), and documented neutral-route timing trade-offs (#15) |
