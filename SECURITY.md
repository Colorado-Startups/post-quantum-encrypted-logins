# Security

## Report a Vulnerability

| Channel | Use for |
| --- | --- |
| [Report a vulnerability](https://github.com/Colorado-Startups/post-quantum-encrypted-logins/security/advisories/new) (GitHub private advisory) | Any vulnerability in `@colorado-startups/post-quantum-encrypted-logins` or `crates/pq-auth-native` |

Do not open a public issue for a security vulnerability. A maintainer will respond privately.

```mermaid
flowchart LR
  R["Reporter"] -->|"private advisory"| M["Maintainer"] --> F["Fix in private fork"] --> P["Release + advisory"]
```

## Supported Cryptographic Primitives

| Layer | Standard / Primitive | Notes |
| --- | --- | --- |
| Edge TLS key exchange | `X25519MLKEM768` (hybrid PQ) | Read via `request.cf.tlsClientKeyExchangeGroup`; zone TLS settings enforce globally |
| Token signatures (`v2`) | `ML-DSA-65` (FIPS 204) | Native Workers WebCrypto (`webcrypto_modern_algorithms`), dual-verified with `v1` HMAC-SHA256 during migration |
| Envelope encryption | `ML-KEM-768` (FIPS 203) + `HKDF-SHA-256` + `AES-256-GCM` | Protects D1 secrets at rest with AAD binding |
| Passwords | PBKDF2-SHA256 (`100,000` iter) + HMAC-SHA256 pepper | Matches the `workerd` WebCrypto PBKDF2 iteration ceiling |
| Native tokens | OS Keychain / Credential Manager | Never exposed to WebView JavaScript |

## Repository Safety Controls

| Control | Where |
| --- | --- |
| Fork PR isolation | `pull_request` trigger only (never `pull_request_target` with fork checkout); no secrets exposed to forks |
| Secret scanning | GitHub secret scanning + push protection and CI `secret-scan` (`gitleaks` pinned by version + SHA-256) |
| Key hygiene | Raw private keys, peppers, client IDs, and account IDs never enter Git or `wrangler.jsonc`. Inject secrets via `wrangler secret put` |
| DCO & exact-SHA review | Every commit carries `Signed-off-by:` (DCO), and PRs merge at the exact reviewed head SHA |
