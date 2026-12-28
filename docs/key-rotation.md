# Key Generation, Rotation & Edge Diagnostics

Operational runbook for zero-downtime key rotation and live edge verification in `@colorado-startups/post-quantum-encrypted-logins`. Never print, log, pass in CLI flags, or commit raw seeds, private keys, or peppers.

```mermaid
flowchart LR
  G["1. pq-keygen.mjs<br/>pipe to wrangler secret put"] --> D["2. Deploy dual-verify<br/>(v1+v2 or kid1+kid2)"]
  D --> V["3. verify-edge-pq.mjs<br/>check JWKS, headers, TLS"]
  V --> S["4. Switch active signer /<br/>run rotateTotpEnvelopesBatch"]
  S --> R["5. Confirm zero old-kid traffic<br/>then retire old key"]
```

## Secret Inventory

| Secret Binding | Algorithm | Raw Size | Tooling | Purpose |
| --- | --- | --- | --- | --- |
| `PQ_SIGNING_SEED_V2` | `ML-DSA-65` (FIPS 204) | 32-byte `raw-seed` | `tools/pq-keygen.mjs --type ml-dsa-65` | `v2` assertions, step-up proofs, and OIDC ID tokens |
| `PQ_KEM_PRIVATE_SEED_V1` | `ML-KEM-768` (FIPS 203) | 64-byte `raw-seed` | `tools/pq-keygen.mjs --type ml-kem-768` | `pqe1` envelope encryption for `member_totp_factors` |
| `PASSWORD_PEPPER` | HMAC-SHA256 pre-hash | 32 random bytes | `tools/pq-keygen.mjs --type pepper` | Password PBKDF2 pre-hash and recovery-code hashing |
| Legacy `v1` HMAC secret | `HMAC-SHA256` | 32+ random bytes | Existing deployment secret | Transitional `v1` verification only (`allowV1: true`) |

`founders_waitlist` and standalone tenant tables stay strictly isolated from key rotation queries. `rotateTotpEnvelopesBatch` reads and updates only `member_totp_factors`.

## Generate Keys Safely

Requires Node.js `>= 26` for native `ML-DSA-65` and `ML-KEM-768` WebCrypto.

```bash
# Preview public JWK and command without creating secrets
node tools/pq-keygen.mjs --type ml-dsa-65 --kid dsa-v2 --dry-run

# Generate and pipe seed straight into Wrangler stdin (never hits stdout or shell history)
node tools/pq-keygen.mjs --type ml-dsa-65 --kid dsa-v2 --secret-name PQ_SIGNING_SEED_V2 --wrangler
node tools/pq-keygen.mjs --type ml-kem-768 --kid kem-v2 --secret-name PQ_KEM_PRIVATE_SEED_V1 --wrangler

# Optional air-gapped 0600 file (refuses overwrite and symlinks)
node tools/pq-keygen.mjs --type pepper --out-file ./pepper.secret
```

Run `node tools/pq-keygen.mjs --self-test` to validate WebCrypto seed round-trips and output redaction locally.

## Signing Key Rotation (`v1 -> v2` and `kid1 -> kid2`)

| Phase | Active Signer | Verification Keyring | `allowV1` | Exit Condition |
| --- | --- | --- | --- | --- |
| 1. Prepare | `v1` or `kid1` | `[kid1, kid2]` (+ `v1` during migration) | `true` | `verify-edge-pq.mjs` confirms both `kid1` and `kid2` in JWKS |
| 2. Cut over | `kid2` (`v2`) | `[kid2, kid1]` (+ `v1` during migration) | `true` | New tokens carry `v2.kid2.*`; relying parties auto-refresh JWKS |
| 3. Observe | `kid2` (`v2`) | `[kid2, kid1]` | `true` | Wait at least `max(tokenTTL, jwksCacheMaxAge) * 2` |
| 4. Retire | `kid2` (`v2`) | `[kid2]` | `false` | Old `kid1` and `v1` secrets removed from Worker bindings |

Verify the live edge after phases 1, 2, and 4:

```bash
node tools/verify-edge-pq.mjs https://auth.example.org --require-pq-tls
```

For path-based federation issuers (for example `https://auth.example.org/tenant`), pass the full issuer base URL. The script validates:

- `/.well-known/openid-configuration` advertises `ML-DSA-65` and `S256` with `Cache-Control`.
- `/.well-known/jwks.json` publishes public-only `AKP` (`ML-DSA-65`) JWKs that import cleanly via WebCrypto, with zero private fields (`priv`, `d`, `p`, `q`, `dp`, `dq`, `qi`).
- `/.well-known/oauth-protected-resource` returns valid RFC 9728 metadata (pass `--skip-protected-resource` if AI connectors are disabled).
- `X-PQ-TLS-Status: pq:X25519MLKEM768` when `--require-pq-tls` or `--tls-endpoint <path>` is set.

## Batched D1 Envelope Rotation (`ML-KEM-768` `kid1 -> kid2`)

Re-wrap `member_totp_factors.encrypted_secret` without downtime using `rotateTotpEnvelopesBatch` from `@colorado-startups/post-quantum-encrypted-logins/totp`.

| Step | Action | Runtime Keyring |
| --- | --- | --- |
| 1. Provision | Upload `PQ_KEM_PRIVATE_SEED_V2` via `pq-keygen.mjs --wrangler` | `[kem-v1]` |
| 2. Dual-read | Configure new enrollments to encrypt with `kem-v2`; verify with both keys | `[kem-v2, kem-v1]` |
| 3. Re-wrap | Run `rotateTotpEnvelopesBatch` in cursor-paginated batches until `done: true` | `[kem-v2, kem-v1]` |
| 4. Confirm | Re-run with `keyring = []` or inspect `{ rotated: 0, failed: 0 }` | `[kem-v2, kem-v1]` |
| 5. Retire | Remove `kem-v1` from runtime keyring and delete old Worker secret | `[kem-v2]` |

```ts
import { rotateTotpEnvelopesBatch } from "@colorado-startups/post-quantum-encrypted-logins/totp";

// On Workers Free (50 D1 queries/invocation), run one page per request/alarm
// and resume using `page.nextCursor`. Each page uses 1 SELECT + <= 1 UPDATE per row.
const page = await rotateTotpEnvelopesBatch(env.DB, [kemV2Private, kemV1Private], {
  newRecipient: { kid: "kem-v2", publicKey: kemV2Public },
  fromKids: ["kem-v1"],
  batchSize: 25,
  maxBatches: 1,
  cursor,
});
// Safe to log: contains only counters, cursor, and structured failure reasons.
console.log({
  scanned: page.scanned,
  rotated: page.rotated,
  skipped: page.skipped,
  failed: page.failed,
  nextCursor: page.nextCursor,
  done: page.done,
});
```

Each row is re-wrapped with `member:<memberId>:totp_seed` AAD binding and an optimistic `WHERE encrypted_secret = ?` check. Corrupted or unknown-`kid` rows are isolated in `failures` (`MALFORMED_ENVELOPE`, `UNKNOWN_KID`, `ROTATION_FAILED`) without exposing ciphertext or decrypted seeds.

## Rollback

| Scenario | Rollback Steps |
| --- | --- |
| Signing key issue before retiring `kid1` | Switch active signer back to `kid1`, keep `[kid1, kid2]` in verify keyring and JWKS until all `kid2` tokens expire, then investigate. |
| Envelope rotation issue before retiring `kem-v1` | Keep `[kem-v2, kem-v1]` in runtime decryption keyring so both old and rotated rows verify normally. Switch new enrollments back to `kem-v1` only if `kem-v2` encryption fails. |
| Edge TLS `426` blocking legitimate clients | Change router `tls.mode` from `"enforce"` to `"observe"` while diagnosing client TLS groups. |

## Incident Revocation

| Compromised Asset | Immediate Response |
| --- | --- |
| Active `ML-DSA-65` signing seed | 1. Generate a replacement seed (`kid3`) with `pq-keygen.mjs --wrangler`. 2. Immediately remove the compromised `kid` from JWKS and `mlDsa65Keys` (do not keep it for dual-verify). 3. Verify with `verify-edge-pq.mjs`. 4. Short-lived assertions and step-up proofs signed by the compromised `kid` fail verification right away. |
| Active `ML-KEM-768` private seed | 1. Generate `kem-new` with `pq-keygen.mjs --wrangler`. 2. Switch new enrollments to `kem-new` and run `rotateTotpEnvelopesBatch` to re-wrap every row. 3. Remove the compromised `kem` seed. 4. Rotate `PASSWORD_PEPPER` and prompt affected members to re-enroll TOTP if a D1 backup dump could also have been exposed. |
| `PASSWORD_PEPPER` | Re-hash on next successful login during a dual-pepper window, or trigger password resets and recovery-code rotation for affected members. |
