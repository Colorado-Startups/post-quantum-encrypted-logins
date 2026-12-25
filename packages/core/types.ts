/**
 * Core constants and schema boundary contracts for
 * `@colorado-startups/post-quantum-encrypted-logins`.
 *
 * Compatible with Cloudflare D1 community auth schemas while keeping tenant
 * tables (such as `founders_waitlist`) strictly isolated.
 */

export const PQ_ALGORITHMS = {
  signing: "ML-DSA-65",
  kem: "ML-KEM-768",
  tlsKeyExchangeGroup: "X25519MLKEM768",
  aead: "AES-256-GCM",
  kdf: "HKDF-SHA-256",
  legacyMac: "HMAC-SHA256",
} as const;

export type PqAlgorithm = (typeof PQ_ALGORITHMS)[keyof typeof PQ_ALGORITHMS];

/**
 * Cloudflare D1 authentication tables supported by this SDK.
 * Matches the community auth schema without coupling any product or tenant tables.
 */
export const COMPATIBLE_D1_AUTH_TABLES = [
  "community_members",
  "member_sessions",
  "member_auth_tokens",
  "member_preferences",
  "member_sources",
  "email_suppressions",
  "member_quests",
  "member_oauth_identities",
] as const;

export type CompatibleD1AuthTable = (typeof COMPATIBLE_D1_AUTH_TABLES)[number];

/**
 * Isolated tenant / Founders Guild tables that must never be joined, queried,
 * or coupled by the core authentication SDK.
 */
export const ISOLATED_TENANT_TABLES = ["founders_waitlist"] as const;

export type IsolatedTenantTable = (typeof ISOLATED_TENANT_TABLES)[number];

/**
 * Host-only cookie names (must never include a `Domain=` attribute).
 */
export const HOST_ONLY_COOKIES = {
  session: "cs_session",
  loggedInHint: "cs_logged_in",
} as const;

export const REQUIRED_WRANGLER_COMPATIBILITY_FLAG = "webcrypto_modern_algorithms" as const;
