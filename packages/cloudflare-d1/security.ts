/**
 * HTTP security primitives for Cloudflare D1 authentication routes:
 * host-only session cookies, same-origin CSRF checks, rate limiting,
 * capped JSON parsing, normalization, and SHA-256 token hashing.
 */

import { bytesToBase64Url } from "../core/pq-crypto.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import type { RateLimitBinding } from "./types.js";

export const SESSION_TTL_SECONDS = 2_592_000; // 30 days
export const AUTH_TOKEN_TTL_SECONDS = 3_600; // 1 hour
export const MAX_AUTH_JSON_BYTES = 16 * 1024;
export const DEFAULT_CONSENT_VERSION = "2026-12-25";

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const COOKIE_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const EMAIL_PATTERN = /^[^\s@<>(),;:\\"[\]]+@[^\s@<>(),;:\\"[\]]+\.[^\s@<>(),;:\\"[\]]{2,}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface CookieOptions {
  sessionCookieName?: string | undefined;
  loggedInCookieName?: string | undefined;
  maxAgeSeconds?: number | undefined;
  secure?: boolean | undefined;
}

export function singleLine(raw: string): string {
  return raw.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
}

export function normalizeEmail(raw: string): string {
  return singleLine(raw).toLowerCase();
}

export function isValidEmail(email: string): boolean {
  if (email.length === 0 || email.length > 254) return false;
  if (/[\s\u0000-\u001f\u007f]/.test(email)) return false;
  return EMAIL_PATTERN.test(email);
}

/** Validates an http/https URL string as text only. Never fetches it. */
export function isSafeHttpUrl(raw: string): boolean {
  if (!raw || raw.length > 300 || /[\s\u0000-\u001f\u007f]/.test(raw)) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(text));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function generateOpaqueToken(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 128) {
    throw new Error("Token byteLength must be an integer between 16 and 128");
  }
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

function hasDangerousKeys(root: unknown): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== "object") continue;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
      continue;
    }
    for (const key of Object.keys(current as Record<string, unknown>)) {
      if (DANGEROUS_KEYS.has(key)) return true;
      stack.push((current as Record<string, unknown>)[key]);
    }
  }
  return false;
}

export async function readBodyCapped(
  request: Request,
  maxBytes: number = MAX_AUTH_JSON_BYTES,
): Promise<Uint8Array<ArrayBuffer> | null> {
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) return null;
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) return null;
  }
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/**
 * Reads and parses a JSON request body with a hard byte ceiling and
 * prototype-pollution key rejection.
 */
export async function readJsonBodyCapped(
  request: Request,
  maxBytes: number = MAX_AUTH_JSON_BYTES,
): Promise<{ ok: true; data: unknown } | { ok: false }> {
  const bytes = await readBodyCapped(request, maxBytes);
  if (!bytes) return { ok: false };
  try {
    const data: unknown = JSON.parse(textDecoder.decode(bytes));
    if (hasDangerousKeys(data)) return { ok: false };
    return { ok: true, data };
  } catch {
    return { ok: false };
  }
}

/**
 * Enforces same-origin CSRF protection using `Sec-Fetch-Site` and `Origin`.
 * Rejects cross-site, same-site-other-origin, malformed Origin, or missing
 * both headers.
 */
export function checkSameOriginCsrf(request: Request): boolean {
  let reqOrigin: string;
  try {
    reqOrigin = new URL(request.url).origin;
  } catch {
    return false;
  }

  const secFetchSite = request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase();
  if (secFetchSite && secFetchSite !== "same-origin") {
    return false;
  }

  const origin = request.headers.get("Origin")?.trim();
  if (origin) {
    try {
      return new URL(origin).origin === reqOrigin;
    } catch {
      return false;
    }
  }

  return secFetchSite === "same-origin";
}

function assertSafeCookieName(name: string): string {
  if (!COOKIE_NAME_PATTERN.test(name)) {
    throw new Error("Invalid cookie name");
  }
  return name;
}

/**
 * Builds host-only `Set-Cookie` headers (`cs_session` HttpOnly + `cs_logged_in=1`
 * hint). Never sets a `Domain=` attribute so cookies cannot bleed across
 * subdomains or isolated tenants.
 */
export function buildSessionCookieHeaders(token: string, options?: CookieOptions): string[] {
  if (!token || /[\s;\u0000-\u001f\u007f]/.test(token)) {
    throw new Error("Invalid session cookie token");
  }
  const sessionName = assertSafeCookieName(options?.sessionCookieName ?? HOST_ONLY_COOKIES.session);
  const hintName = assertSafeCookieName(options?.loggedInCookieName ?? HOST_ONLY_COOKIES.loggedInHint);
  const maxAge = options?.maxAgeSeconds ?? SESSION_TTL_SECONDS;
  if (!Number.isInteger(maxAge) || maxAge < 0) {
    throw new Error("maxAgeSeconds must be a non-negative integer");
  }
  const secureFlag = options?.secure === false ? "" : "; Secure";
  return [
    `${sessionName}=${token}; Path=/; HttpOnly${secureFlag}; SameSite=Lax; Max-Age=${maxAge}`,
    `${hintName}=1; Path=/${secureFlag}; SameSite=Lax; Max-Age=${maxAge}`,
  ];
}

/**
 * Clears both host-only session cookies with `Max-Age=0` and no `Domain=`.
 */
export function buildClearSessionCookieHeaders(options?: CookieOptions): string[] {
  const sessionName = assertSafeCookieName(options?.sessionCookieName ?? HOST_ONLY_COOKIES.session);
  const hintName = assertSafeCookieName(options?.loggedInCookieName ?? HOST_ONLY_COOKIES.loggedInHint);
  const secureFlag = options?.secure === false ? "" : "; Secure";
  return [
    `${sessionName}=; Path=/; HttpOnly${secureFlag}; SameSite=Lax; Max-Age=0`,
    `${hintName}=; Path=/${secureFlag}; SameSite=Lax; Max-Age=0`,
  ];
}

export function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) {
      const value = part.slice(eq + 1).trim();
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

export function jsonResponse(body: unknown, status: number, extra?: HeadersInit): Response {
  const headers = new Headers(extra);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(body), { status, headers });
}

export function jsonWithCookies(
  body: unknown,
  status: number,
  cookies: readonly string[],
  extra?: HeadersInit,
): Response {
  const headers = new Headers(extra);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  for (const cookie of cookies) {
    headers.append("Set-Cookie", cookie);
  }
  return new Response(JSON.stringify(body), { status, headers });
}

/**
 * Builds a per-IP, per-route rate limit key. The IP is used transiently as a
 * limiter key and is never persisted to D1.
 */
export function buildRateLimitKey(request: Request, routePath: string): string {
  const ip = request.headers.get("CF-Connecting-IP")?.trim() || "unknown";
  return `${ip}:${routePath}`;
}

export async function isRateLimited(
  limiter: RateLimitBinding | undefined,
  key: string,
  options?: { failClosed?: boolean | undefined },
): Promise<boolean> {
  if (!limiter) return false;
  try {
    const { success } = await limiter.limit({ key });
    return !success;
  } catch {
    return options?.failClosed === true;
  }
}

/**
 * Fixed-window in-memory rate limiter for local development and unit tests.
 */
export function createMemoryRateLimiter(options: {
  limit: number;
  windowMs: number;
  now?: (() => number) | undefined;
}): RateLimitBinding {
  const now = options.now ?? (() => Date.now());
  const buckets = new Map<string, { count: number; resetAt: number }>();
  return {
    async limit({ key }: { key: string }): Promise<{ success: boolean }> {
      const ts = now();
      const existing = buckets.get(key);
      if (!existing || ts >= existing.resetAt) {
        buckets.set(key, { count: 1, resetAt: ts + options.windowMs });
        return { success: options.limit >= 1 };
      }
      if (existing.count >= options.limit) {
        return { success: false };
      }
      existing.count += 1;
      return { success: true };
    },
  };
}
