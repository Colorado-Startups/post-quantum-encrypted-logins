/**
 * RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata,
 * RFC 8252 redirect URI validation, scope validation, and 1-time pairing-code
 * helpers for `@colorado-startups/post-quantum-encrypted-logins/ai-connectors`.
 */

import { sha256Hex } from "../cloudflare-d1/index.js";

const PAIRING_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"; // 31 unambiguous chars
const PAIRING_RAW_LENGTH = 12; // ~59.4 bits entropy
const BANNED_REDIRECT_SCHEMES = new Set([
  "javascript:",
  "data:",
  "file:",
  "vbscript:",
  "blob:",
  "about:",
]);
const CUSTOM_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]{1,31}:$/;
const SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9:._-]{1,64}$/;

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  scopes_supported: string[];
  bearer_methods_supported: ["header"];
  resource_name?: string;
  resource_documentation?: string;
}

export interface AuthorizationServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint: string;
  revocation_endpoint: string;
  response_types_supported: ["code"];
  grant_types_supported: ["authorization_code", "refresh_token"];
  code_challenge_methods_supported: ["S256"];
  token_endpoint_auth_methods_supported: ["none"];
  client_id_metadata_document_supported: true;
  scopes_supported: string[];
}

export function buildProtectedResourceMetadata(opts: {
  resource: string;
  authorizationServers: readonly string[];
  scopesSupported: readonly string[];
  resourceName?: string | undefined;
  resourceDocumentation?: string | undefined;
}): ProtectedResourceMetadata {
  const doc: ProtectedResourceMetadata = {
    resource: opts.resource,
    authorization_servers: [...opts.authorizationServers],
    scopes_supported: [...opts.scopesSupported],
    bearer_methods_supported: ["header"],
  };
  if (opts.resourceName) doc.resource_name = opts.resourceName;
  if (opts.resourceDocumentation) doc.resource_documentation = opts.resourceDocumentation;
  return doc;
}

export function buildAuthorizationServerMetadata(opts: {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint: string;
  revocationEndpoint: string;
  scopesSupported: readonly string[];
}): AuthorizationServerMetadata {
  return {
    issuer: opts.issuer,
    authorization_endpoint: opts.authorizationEndpoint,
    token_endpoint: opts.tokenEndpoint,
    registration_endpoint: opts.registrationEndpoint,
    revocation_endpoint: opts.revocationEndpoint,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    client_id_metadata_document_supported: true,
    scopes_supported: [...opts.scopesSupported],
  };
}

function escapeHeaderQuotedValue(raw: string): string {
  return raw
    .replace(/[\r\n\u0000-\u001f\u007f]+/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .trim();
}

/**
 * Formats an RFC 9728 `WWW-Authenticate: Bearer ...` challenge header with
 * strict quote/backslash escaping and CR/LF stripping.
 */
export function buildWwwAuthenticateHeader(opts: {
  resourceMetadataUrl: string;
  error?: string | undefined;
  errorDescription?: string | undefined;
  scope?: string | undefined;
}): string {
  const parts: string[] = [`resource_metadata="${escapeHeaderQuotedValue(opts.resourceMetadataUrl)}"`];
  if (opts.error) parts.push(`error="${escapeHeaderQuotedValue(opts.error)}"`);
  if (opts.errorDescription) {
    parts.push(`error_description="${escapeHeaderQuotedValue(opts.errorDescription)}"`);
  }
  if (opts.scope) parts.push(`scope="${escapeHeaderQuotedValue(opts.scope)}"`);
  return `Bearer ${parts.join(", ")}`;
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "localhost";
}

/**
 * Validates an OAuth 2.1 redirect URI: allows HTTPS URLs, RFC 8252 loopback
 * `http://127.0.0.1`, `http://[::1]`, or `http://localhost`, and private-use
 * desktop custom schemes. Rejects fragments, credentials, wildcards, control
 * chars, whitespace, and dangerous schemes.
 */
export function isValidOAuth21RedirectUri(raw: string): boolean {
  if (!raw || raw.length > 512) return false;
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) return false;
  if (raw.includes("#") || raw.includes("*")) return false;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }

  if (parsed.username !== "" || parsed.password !== "") return false;
  const scheme = parsed.protocol.toLowerCase();
  if (BANNED_REDIRECT_SCHEMES.has(scheme)) return false;

  if (scheme === "https:") {
    return parsed.hostname.length > 0;
  }
  if (scheme === "http:") {
    return isLoopbackHost(parsed.hostname.toLowerCase());
  }
  if (CUSTOM_SCHEME_PATTERN.test(scheme)) {
    return parsed.hostname.length > 0 || parsed.pathname.length > 0;
  }
  return false;
}

/**
 * Checks whether `candidate` matches a registered redirect URI either by exact
 * string match or RFC 8252 §7.3 loopback ephemeral-port matching (`127.0.0.1`
 * or `[::1]` with matching `pathname` and `search`).
 */
export function matchesRegisteredRedirectUri(
  candidate: string,
  registeredList: readonly string[],
): boolean {
  if (!isValidOAuth21RedirectUri(candidate)) return false;
  if (registeredList.includes(candidate)) return true;

  let candUrl: URL;
  try {
    candUrl = new URL(candidate);
  } catch {
    return false;
  }
  if (
    candUrl.protocol !== "http:" ||
    (candUrl.hostname !== "127.0.0.1" && candUrl.hostname !== "[::1]")
  ) {
    return false;
  }

  for (const reg of registeredList) {
    let regUrl: URL;
    try {
      regUrl = new URL(reg);
    } catch {
      continue;
    }
    if (
      regUrl.protocol === "http:" &&
      regUrl.hostname === candUrl.hostname &&
      regUrl.pathname === candUrl.pathname &&
      regUrl.search === candUrl.search
    ) {
      return true;
    }
  }
  return false;
}

export function parseScopeString(raw: string | null | undefined): string[] {
  if (!raw || typeof raw !== "string") return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.trim().split(/\s+/)) {
    if (!part || !SCOPE_TOKEN_PATTERN.test(part)) continue;
    if (!seen.has(part)) {
      seen.add(part);
      out.push(part);
    }
  }
  return out;
}

export function validateRequestedScopes(
  requested: readonly string[],
  allowed: readonly string[],
): { ok: true; scopes: string[] } | { ok: false; invalid: string[] } {
  const allowedSet = new Set(allowed);
  const seen = new Set<string>();
  const valid: string[] = [];
  const invalid: string[] = [];

  for (const raw of requested) {
    const scope = raw.trim();
    if (!scope || !SCOPE_TOKEN_PATTERN.test(scope) || !allowedSet.has(scope)) {
      invalid.push(raw);
      continue;
    }
    if (!seen.has(scope)) {
      seen.add(scope);
      valid.push(scope);
    }
  }

  if (invalid.length > 0 || valid.length === 0) {
    return { ok: false, invalid };
  }
  return { ok: true, scopes: valid };
}

export function hasRequiredScopes(
  granted: readonly string[],
  required: readonly string[],
): boolean {
  if (required.length === 0) return true;
  const grantedSet = new Set(granted);
  return required.every((scope) => grantedSet.has(scope));
}

function randomPairingChar(): string {
  const maxByte = Math.floor(256 / PAIRING_ALPHABET.length) * PAIRING_ALPHABET.length;
  const buf = new Uint8Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const val = buf[0]!;
    if (val < maxByte) {
      return PAIRING_ALPHABET[val % PAIRING_ALPHABET.length]!;
    }
  }
}

/**
 * Generates a single-use human-readable pairing code formatted `XXXX-XXXX-XXXX`
 * using rejection sampling over an unambiguous 31-character alphabet (~59 bits).
 */
export function generatePairingCode(): string {
  let raw = "";
  for (let i = 0; i < PAIRING_RAW_LENGTH; i++) {
    raw += randomPairingChar();
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

export function normalizePairingCode(raw: string): string {
  return raw.replace(/[\s-]+/g, "").toUpperCase();
}

export async function hashPairingCode(raw: string, pepper?: string | undefined): Promise<string> {
  const normalized = normalizePairingCode(raw);
  if (normalized.length < 8 || normalized.length > 32) {
    throw new Error("Invalid pairing code length");
  }
  const input = pepper ? `${pepper}:${normalized}` : normalized;
  return await sha256Hex(input);
}
