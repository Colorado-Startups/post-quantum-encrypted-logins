import { describe, expect, it } from "vitest";

import {
  COMPATIBLE_D1_AUTH_TABLES,
  HOST_ONLY_COOKIES,
  ISOLATED_TENANT_TABLES,
  PQ_ALGORITHMS,
  REQUIRED_WRANGLER_COMPATIBILITY_FLAG,
} from "../../packages/core/index.js";

describe("architecture contracts", () => {
  it("exports the expected post-quantum algorithm identifiers", () => {
    expect(PQ_ALGORITHMS).toEqual({
      signing: "ML-DSA-65",
      kem: "ML-KEM-768",
      tlsKeyExchangeGroup: "X25519MLKEM768",
      aead: "AES-256-GCM",
      kdf: "HKDF-SHA-256",
      legacyMac: "HMAC-SHA256",
    });
    expect(REQUIRED_WRANGLER_COMPATIBILITY_FLAG).toBe("webcrypto_modern_algorithms");
  });

  it("keeps compatible D1 auth tables strictly isolated from founders_waitlist", () => {
    expect(COMPATIBLE_D1_AUTH_TABLES).toEqual([
      "community_members",
      "member_sessions",
      "member_auth_tokens",
      "member_preferences",
      "member_sources",
      "email_suppressions",
      "member_quests",
      "member_oauth_identities",
    ]);

    for (const isolated of ISOLATED_TENANT_TABLES) {
      expect(COMPATIBLE_D1_AUTH_TABLES).not.toContain(isolated);
    }
    expect(ISOLATED_TENANT_TABLES).toContain("founders_waitlist");
  });

  it("declares host-only session cookie names", () => {
    expect(HOST_ONLY_COOKIES.session).toBe("cs_session");
    expect(HOST_ONLY_COOKIES.loggedInHint).toBe("cs_logged_in");
  });
});
