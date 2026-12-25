import { describe, expect, it } from "vitest";

import {
  PBKDF2_ITERATIONS,
  assertCompatibleAuthTable,
  buildClearSessionCookieHeaders,
  buildRateLimitKey,
  buildSessionCookieHeaders,
  checkSameOriginCsrf,
  createMemoryRateLimiter,
  hashPassword,
  isIsolatedTenantTable,
  isRateLimited,
  isValidEmail,
  normalizeEmail,
  readCookie,
  readJsonBodyCapped,
  verifyPassword,
} from "../../packages/cloudflare-d1/index.js";

describe("PQ-3 cloudflare-d1 unit security primitives", () => {
  const testPepper = "unit-test-pepper-value-only";

  it("hashes and verifies passwords with exact 100,000-iteration PBKDF2-SHA256 + pepper", async () => {
    const hash = await hashPassword("correct horse battery staple", testPepper);
    expect(hash.startsWith(`v1$pbkdf2-sha256$${PBKDF2_ITERATIONS}$`)).toBe(true);
    expect(await verifyPassword("correct horse battery staple", hash, testPepper)).toBe(true);
    expect(await verifyPassword("wrong password value", hash, testPepper)).toBe(false);
    expect(await verifyPassword("correct horse battery staple", hash, "other-pepper")).toBe(false);

    // Reject altered iteration counts or invalid formats.
    const downgraded = hash.replace(`$${PBKDF2_ITERATIONS}$`, "$50000$");
    expect(await verifyPassword("correct horse battery staple", downgraded, testPepper)).toBe(false);
    await expect(hashPassword("correct horse battery staple", testPepper, 50_000)).rejects.toThrow();
    await expect(hashPassword("correct horse battery staple", "")).rejects.toThrow();
  });

  it("builds strictly host-only session cookies with no Domain attribute", () => {
    const setHeaders = buildSessionCookieHeaders("tok_example_value_1234567890");
    expect(setHeaders).toHaveLength(2);
    for (const header of setHeaders) {
      expect(header).not.toMatch(/\bDomain=/i);
      expect(header).toContain("Path=/");
      expect(header).toContain("Secure");
      expect(header).toContain("SameSite=Lax");
    }
    expect(setHeaders[0]).toContain("cs_session=tok_example_value_1234567890");
    expect(setHeaders[0]).toContain("HttpOnly");
    expect(setHeaders[1]).toContain("cs_logged_in=1");
    expect(setHeaders[1]).not.toContain("HttpOnly");

    const clearHeaders = buildClearSessionCookieHeaders();
    expect(clearHeaders).toHaveLength(2);
    for (const header of clearHeaders) {
      expect(header).not.toMatch(/\bDomain=/i);
      expect(header).toContain("Max-Age=0");
    }

    const req = new Request("https://example.org/api/auth/me", {
      headers: { Cookie: "other=1; cs_session=abc123; cs_logged_in=1" },
    });
    expect(readCookie(req, "cs_session")).toBe("abc123");
    expect(readCookie(req, "missing")).toBeNull();
  });

  it("enforces same-origin CSRF checks across Origin and Sec-Fetch-Site", () => {
    const sameOriginBoth = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
      headers: {
        Origin: "https://auth.example.org",
        "Sec-Fetch-Site": "same-origin",
      },
    });
    expect(checkSameOriginCsrf(sameOriginBoth)).toBe(true);

    const sameOriginSecFetchOnly = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
      headers: { "Sec-Fetch-Site": "same-origin" },
    });
    expect(checkSameOriginCsrf(sameOriginSecFetchOnly)).toBe(true);

    const sameOriginHeaderOnly = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
      headers: { Origin: "https://auth.example.org" },
    });
    expect(checkSameOriginCsrf(sameOriginHeaderOnly)).toBe(true);

    const crossSite = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
      headers: {
        Origin: "https://evil.example.net",
        "Sec-Fetch-Site": "cross-site",
      },
    });
    expect(checkSameOriginCsrf(crossSite)).toBe(false);

    const sameSiteOtherSubdomain = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
      headers: {
        Origin: "https://sub.example.org",
        "Sec-Fetch-Site": "same-site",
      },
    });
    expect(checkSameOriginCsrf(sameSiteOtherSubdomain)).toBe(false);

    const malformedOrigin = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
      headers: { Origin: "not-a-url" },
    });
    expect(checkSameOriginCsrf(malformedOrigin)).toBe(false);

    const missingBoth = new Request("https://auth.example.org/api/auth/login", {
      method: "POST",
    });
    expect(checkSameOriginCsrf(missingBoth)).toBe(false);
  });

  it("rate limits per key and supports fail-open / fail-closed error policies", async () => {
    let clock = 1000;
    const limiter = createMemoryRateLimiter({ limit: 2, windowMs: 10_000, now: () => clock });
    const req = new Request("https://auth.example.org/api/auth/login", {
      headers: { "CF-Connecting-IP": "198.51.100.7" },
    });
    const key = buildRateLimitKey(req, "/api/auth/login");
    expect(key).toBe("198.51.100.7:/api/auth/login");

    expect(await isRateLimited(limiter, key)).toBe(false);
    expect(await isRateLimited(limiter, key)).toBe(false);
    expect(await isRateLimited(limiter, key)).toBe(true);

    clock += 10_000;
    expect(await isRateLimited(limiter, key)).toBe(false);

    const throwingLimiter = {
      async limit() {
        throw new Error("boom");
      },
    };
    expect(await isRateLimited(throwingLimiter, key)).toBe(false);
    expect(await isRateLimited(throwingLimiter, key, { failClosed: true })).toBe(true);
  });

  it("caps JSON bodies and rejects prototype-polluting keys", async () => {
    const okReq = new Request("https://auth.example.org/api/auth/join", {
      method: "POST",
      body: JSON.stringify({ email: "member@example.org" }),
    });
    const ok = await readJsonBodyCapped(okReq, 256);
    expect(ok).toEqual({ ok: true, data: { email: "member@example.org" } });

    const tooLargeReq = new Request("https://auth.example.org/api/auth/join", {
      method: "POST",
      body: JSON.stringify({ pad: "x".repeat(512) }),
    });
    expect(await readJsonBodyCapped(tooLargeReq, 128)).toEqual({ ok: false });

    const protoReq = new Request("https://auth.example.org/api/auth/join", {
      method: "POST",
      body: '{"__proto__":{"admin":true}}',
    });
    expect(await readJsonBodyCapped(protoReq, 256)).toEqual({ ok: false });
  });

  it("normalizes emails and isolates founders_waitlist from core auth tables", () => {
    expect(normalizeEmail("  Alice@Example.ORG  ")).toBe("alice@example.org");
    expect(isValidEmail("alice@example.org")).toBe(true);
    expect(isValidEmail("not-an-email")).toBe(false);
    expect(isValidEmail("bad\nemail@example.org")).toBe(false);

    expect(isIsolatedTenantTable("founders_waitlist")).toBe(true);
    expect(isIsolatedTenantTable("FOUNDERS_WAITLIST")).toBe(true);
    expect(isIsolatedTenantTable("community_members")).toBe(false);
    expect(() => assertCompatibleAuthTable("founders_waitlist")).toThrow(/strictly isolated/i);
    expect(() => assertCompatibleAuthTable("unknown_table")).toThrow(/unsupported/i);
    expect(assertCompatibleAuthTable("community_members")).toBe("community_members");
    expect(assertCompatibleAuthTable("email_suppressions")).toBe("email_suppressions");
  });
});
