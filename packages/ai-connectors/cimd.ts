/**
 * SSRF-safe Client ID Metadata Document (CIMD) validation, fetching, and
 * canonical resource URL matching helpers for OAuth 2.1 MCP authorization.
 */

import { singleLine } from "../cloudflare-d1/index.js";
import { isValidOAuth21RedirectUri, parseScopeString, validateRequestedScopes } from "./metadata.js";
import { DEFAULT_AI_CONNECTOR_SCOPES } from "./registry.js";

export const MAX_CIMD_URL_LENGTH = 512;
export const MAX_CIMD_BODY_BYTES = 16_384;
export const CIMD_FETCH_TIMEOUT_MS = 5_000;
export const DEFAULT_CIMD_CACHE_TTL_SECONDS = 300;
export const MAX_CIMD_REDIRECT_URIS = 10;
export const CIMD_USER_AGENT =
  "post-quantum-encrypted-logins (+https://github.com/Colorado-Startups/post-quantum-encrypted-logins)";

const BLOCKED_HOST_EXACT = new Set(["localhost", "metadata.google.internal"]);
const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".localdomain",
  ".arpa",
] as const;

export interface CimdClientMetadata {
  clientId: string;
  clientName: string;
  clientHost: string;
  clientUri: string | null;
  redirectUris: string[];
  allowedScopes: string[];
  tokenEndpointAuthMethod: "none";
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return value.slice(0, end);
}

function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (!host || host.endsWith(".")) return true;
  if (host.startsWith("[") || host.includes(":")) return true;
  if (BLOCKED_HOST_EXACT.has(host)) return true;
  if (BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) return true;

  const labels = host.split(".");
  if (labels.length < 2) return true;
  if (labels.some((label) => label.length === 0)) return true;

  // Real public TLDs are strictly alphabetic (or punycode xn--...).
  // Rejecting numeric/hex/octal final labels blocks dotted-quad, integer,
  // shortened, hex, and octal IPv4 literals without relying on fragile regexes.
  const tld = labels[labels.length - 1]!;
  if (!/^(?:[a-z]{2,}|xn--[a-z0-9-]+)$/.test(tld)) return true;

  return false;
}

/**
 * Validates that a URL string is a safe public HTTPS URL (standard port 443,
 * no credentials, no fragment, no control/whitespace chars, non-IP public host).
 */
export function isSafePublicHttpsUrl(raw: string): URL | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_CIMD_URL_LENGTH) {
    return null;
  }
  if (/[\s\u0000-\u001f\u007f\\]/.test(raw)) return null;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.hash !== "") return null;
  if (parsed.port !== "") return null;
  if (isBlockedHostname(parsed.hostname)) return null;

  return parsed;
}

/**
 * Validates an MCP OAuth 2.1 Client ID Metadata Document URL:
 * must be a safe public HTTPS URL with a non-root path and no dot-segments.
 */
export function isCimdClientId(raw: string): boolean {
  const parsed = isSafePublicHttpsUrl(raw);
  if (!parsed) return false;
  if (parsed.pathname.length <= 1) return false;

  // Inspect raw path before URL normalization so /./, /../, or encoded %2e
  // dot-segments cannot slip past parsed.pathname.
  const afterScheme = raw.slice("https://".length);
  const pathStart = afterScheme.indexOf("/");
  if (pathStart === -1) return false;
  const queryStart = afterScheme.indexOf("?", pathStart);
  const rawPath =
    queryStart === -1 ? afterScheme.slice(pathStart) : afterScheme.slice(pathStart, queryStart);
  if (/%2e/i.test(rawPath)) return false;
  const rawSegments = rawPath.split("/");
  if (rawSegments.some((seg) => seg === "." || seg === "..")) return false;

  return true;
}

function isJsonContentType(header: string | null): boolean {
  if (!header) return false;
  const mediaType = header.split(";")[0]?.trim().toLowerCase() ?? "";
  return mediaType === "application/json";
}

async function readResponseBytesCapped(
  response: Response,
  maxBytes: number,
): Promise<Uint8Array | null> {
  const contentLength = response.headers.get("Content-Length");
  if (contentLength) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      return null;
    }
  }
  if (!response.body) return null;

  const reader = response.body.getReader();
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
    await reader.cancel().catch(() => {});
    return null;
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Fetches and strictly validates a Client ID Metadata Document over HTTPS.
 * Never follows redirects, enforces a 16 KiB body cap and 5s timeout, and
 * rejects any document whose `client_id` does not exactly match the URL.
 */
export async function fetchCimdClientMetadata(
  clientId: string,
  opts?: {
    fetchFn?: typeof fetch | undefined;
    allowedScopes?: readonly string[] | undefined;
    timeoutMs?: number | undefined;
    userAgent?: string | undefined;
  },
): Promise<
  | { ok: true; metadata: CimdClientMetadata }
  | { ok: false; code: "invalid_client_metadata" | "cimd_fetch_failed" }
> {
  const parsedUrl = isSafePublicHttpsUrl(clientId);
  if (!parsedUrl || !isCimdClientId(clientId)) {
    return { ok: false, code: "invalid_client_metadata" };
  }

  const fetchImpl = opts?.fetchFn ?? fetch;
  const timeoutMs = opts?.timeoutMs ?? CIMD_FETCH_TIMEOUT_MS;
  const allowedScopes = opts?.allowedScopes ?? DEFAULT_AI_CONNECTOR_SCOPES;
  const userAgent = opts?.userAgent ?? CIMD_USER_AGENT;

  let res: Response;
  try {
    res = await fetchImpl(clientId, {
      method: "GET",
      redirect: "manual",
      credentials: "omit",
      headers: {
        Accept: "application/json",
        "User-Agent": userAgent,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return { ok: false, code: "cimd_fetch_failed" };
  }

  if (res.status !== 200) {
    await res.body?.cancel().catch(() => {});
    return { ok: false, code: "cimd_fetch_failed" };
  }

  if (!isJsonContentType(res.headers.get("Content-Type"))) {
    await res.body?.cancel().catch(() => {});
    return { ok: false, code: "invalid_client_metadata" };
  }

  const bytes = await readResponseBytesCapped(res, MAX_CIMD_BODY_BYTES);
  if (!bytes) {
    return { ok: false, code: "invalid_client_metadata" };
  }

  let doc: unknown;
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    doc = JSON.parse(text);
  } catch {
    return { ok: false, code: "invalid_client_metadata" };
  }

  if (!isPlainObject(doc)) {
    return { ok: false, code: "invalid_client_metadata" };
  }

  if (doc["client_id"] !== clientId) {
    return { ok: false, code: "invalid_client_metadata" };
  }

  const authMethod = doc["token_endpoint_auth_method"];
  if (authMethod !== undefined && authMethod !== "none") {
    return { ok: false, code: "invalid_client_metadata" };
  }

  const rawGrantTypes = doc["grant_types"];
  if (rawGrantTypes !== undefined) {
    if (!Array.isArray(rawGrantTypes) || !rawGrantTypes.includes("authorization_code")) {
      return { ok: false, code: "invalid_client_metadata" };
    }
  }

  const rawResponseTypes = doc["response_types"];
  if (rawResponseTypes !== undefined) {
    if (!Array.isArray(rawResponseTypes) || !rawResponseTypes.includes("code")) {
      return { ok: false, code: "invalid_client_metadata" };
    }
  }

  const rawRedirects = doc["redirect_uris"];
  if (
    !Array.isArray(rawRedirects) ||
    rawRedirects.length === 0 ||
    rawRedirects.length > MAX_CIMD_REDIRECT_URIS
  ) {
    return { ok: false, code: "invalid_client_metadata" };
  }
  const uniqueRedirects: string[] = [];
  for (const uri of rawRedirects) {
    if (typeof uri !== "string" || !isValidOAuth21RedirectUri(uri)) {
      return { ok: false, code: "invalid_client_metadata" };
    }
    if (!uniqueRedirects.includes(uri)) {
      uniqueRedirects.push(uri);
    }
  }

  let clientName = parsedUrl.hostname;
  if (doc["client_name"] !== undefined) {
    if (typeof doc["client_name"] !== "string") {
      return { ok: false, code: "invalid_client_metadata" };
    }
    const cleaned = singleLine(doc["client_name"]).slice(0, 120);
    if (cleaned.length > 0) clientName = cleaned;
  }

  let clientUri: string | null = null;
  if (doc["client_uri"] !== undefined) {
    if (typeof doc["client_uri"] !== "string") {
      return { ok: false, code: "invalid_client_metadata" };
    }
    const validUri = isSafePublicHttpsUrl(doc["client_uri"]);
    if (!validUri) {
      return { ok: false, code: "invalid_client_metadata" };
    }
    clientUri = validUri.toString();
  }

  let resolvedScopes: string[];
  if (doc["scope"] !== undefined) {
    if (typeof doc["scope"] !== "string") {
      return { ok: false, code: "invalid_client_metadata" };
    }
    const requested = parseScopeString(doc["scope"]);
    const allowedSet = new Set(allowedScopes);
    const intersected = requested.filter((s) => allowedSet.has(s));
    if (intersected.length === 0) {
      return { ok: false, code: "invalid_client_metadata" };
    }
    resolvedScopes = intersected;
  } else {
    const defaultSet = validateRequestedScopes(
      ["mcp:read", "mcp:tools"].filter((s) => allowedScopes.includes(s)),
      allowedScopes,
    );
    resolvedScopes = defaultSet.ok ? defaultSet.scopes : [...allowedScopes];
  }

  return {
    ok: true,
    metadata: {
      clientId,
      clientName,
      clientHost: parsedUrl.hostname.toLowerCase(),
      clientUri,
      redirectUris: uniqueRedirects,
      allowedScopes: resolvedScopes,
      tokenEndpointAuthMethod: "none",
    },
  };
}

/**
 * Canonicalizes an HTTP(S) OAuth resource URL: normalizes scheme and host
 * casing, strips default ports (`:443` on `https:`, `:80` on `http:`), and
 * drops the redundant root slash when no query string is present. Preserves
 * distinct paths and query strings; rejects credentials, fragments, whitespace,
 * control characters, and lengths above 512 characters.
 */
export function normalizeResourceUrl(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") return null;
  const cleaned = raw.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_CIMD_URL_LENGTH) return null;
  if (/[\s\u0000-\u001f\u007f]/.test(cleaned)) return null;

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.hash !== "") return null;

  const canonical =
    parsed.pathname === "/" && parsed.search === ""
      ? parsed.origin
      : `${parsed.origin}${parsed.pathname}${parsed.search}`;
  if (canonical.length > MAX_CIMD_URL_LENGTH) return null;
  return canonical;
}

/**
 * Checks whether a token's granted `resource` covers `requestedResource`.
 * Canonicalizes both URLs (normalizing scheme/host case and stripping default
 * ports), allows exact canonical matches, and allows a root `<origin>/mcp`
 * grant to cover `<origin>/mcp/<subpath>` on the exact same origin. Rejects
 * cross-origin, distinct-path, sibling-subpath, query, and fragment mismatches.
 */
export function resourceMatches(grantedResource: string, requestedResource: string): boolean {
  const normGranted = normalizeResourceUrl(grantedResource);
  const normRequested = normalizeResourceUrl(requestedResource);
  if (!normGranted || !normRequested) return false;
  if (normGranted === normRequested) return true;

  let granted: URL;
  let requested: URL;
  try {
    granted = new URL(normGranted);
    requested = new URL(normRequested);
  } catch {
    return false;
  }
  if (granted.origin !== requested.origin) return false;
  if (granted.search !== "" || requested.search !== "") return false;

  const gPath = trimTrailingSlashes(granted.pathname);
  const rPath = trimTrailingSlashes(requested.pathname);
  if (gPath === rPath) return true;
  if (gPath === "/mcp" && rPath.startsWith("/mcp/")) return true;
  return false;
}
