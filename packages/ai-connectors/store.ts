/**
 * Cloudflare D1 persistence for OAuth 2.1 DCR clients, PKCE `S256`
 * authorization codes, 1-time pairing codes, and scoped AI-app grants.
 *
 * Local access tokens, refresh tokens, authorization codes, and pairing codes
 * are stored exclusively as SHA-256 digests. Never touches `founders_waitlist`.
 */

import {
  generateOpaqueToken,
  sha256Hex,
  singleLine,
  type D1LikeDatabase,
} from "../cloudflare-d1/index.js";
import { verifyPkceS256 } from "../oauth/crypto.js";
import {
  DEFAULT_CIMD_CACHE_TTL_SECONDS,
  fetchCimdClientMetadata,
  isCimdClientId,
  MAX_CIMD_URL_LENGTH,
  normalizeResourceUrl,
  resourceMatches,
  type CimdClientMetadata,
} from "./cimd.js";
import {
  generatePairingCode,
  hashPairingCode,
  isValidOAuth21RedirectUri,
  matchesRegisteredRedirectUri,
  validateRequestedScopes,
} from "./metadata.js";
import {
  AI_CLIENTS,
  DEFAULT_AI_CONNECTOR_SCOPES,
  resolveAiClientId,
  type AiClientId,
} from "./registry.js";

export const AI_CONNECTOR_D1_TABLES = [
  "ai_oauth_clients",
  "ai_oauth_auth_codes",
  "ai_pairing_codes",
  "ai_client_grants",
] as const;

export type AiConnectorD1Table = (typeof AI_CONNECTOR_D1_TABLES)[number];

export const AI_CONNECTOR_INITIAL_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS ai_oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    ai_client_id TEXT,
    redirect_uris TEXT NOT NULL,
    allowed_scopes TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none' CHECK (token_endpoint_auth_method = 'none'),
    created_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_oauth_clients_last_used ON ai_oauth_clients(last_used_at)`,
  `CREATE TABLE IF NOT EXISTS ai_oauth_auth_codes (
    code_hash TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES ai_oauth_clients(client_id) ON DELETE CASCADE,
    ai_client_id TEXT,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_oauth_auth_codes_expires_at ON ai_oauth_auth_codes(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_ai_oauth_auth_codes_member_id ON ai_oauth_auth_codes(member_id)`,
  `CREATE TABLE IF NOT EXISTS ai_pairing_codes (
    code_hash TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    ai_client_id TEXT NOT NULL,
    label TEXT,
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_pairing_codes_member_id ON ai_pairing_codes(member_id)`,
  `CREATE INDEX IF NOT EXISTS idx_ai_pairing_codes_expires_at ON ai_pairing_codes(expires_at)`,
  `CREATE TABLE IF NOT EXISTS ai_client_grants (
    id TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    client_id TEXT REFERENCES ai_oauth_clients(client_id) ON DELETE SET NULL,
    ai_client_id TEXT,
    label TEXT,
    link_method TEXT NOT NULL CHECK (link_method IN ('oauth21_dcr', 'pairing_code')),
    scopes TEXT NOT NULL,
    resource TEXT,
    access_token_hash TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT UNIQUE,
    access_expires_at TEXT NOT NULL,
    refresh_expires_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_client_grants_member_id ON ai_client_grants(member_id)`,
  `CREATE INDEX IF NOT EXISTS idx_ai_client_grants_member_client ON ai_client_grants(member_id, ai_client_id)`,
];

export const AI_GRANT_REFRESH_SCOPES_MIGRATION_STATEMENTS: readonly string[] = [
  `ALTER TABLE ai_client_grants ADD COLUMN refresh_scopes TEXT`,
  `UPDATE ai_client_grants SET refresh_scopes = scopes WHERE refresh_scopes IS NULL`,
];

export const AI_CONNECTOR_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS ai_oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    ai_client_id TEXT,
    redirect_uris TEXT NOT NULL,
    allowed_scopes TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none' CHECK (token_endpoint_auth_method = 'none'),
    created_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_oauth_clients_last_used ON ai_oauth_clients(last_used_at)`,
  `CREATE TABLE IF NOT EXISTS ai_oauth_auth_codes (
    code_hash TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES ai_oauth_clients(client_id) ON DELETE CASCADE,
    ai_client_id TEXT,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_oauth_auth_codes_expires_at ON ai_oauth_auth_codes(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_ai_oauth_auth_codes_member_id ON ai_oauth_auth_codes(member_id)`,
  `CREATE TABLE IF NOT EXISTS ai_pairing_codes (
    code_hash TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    ai_client_id TEXT NOT NULL,
    label TEXT,
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_pairing_codes_member_id ON ai_pairing_codes(member_id)`,
  `CREATE INDEX IF NOT EXISTS idx_ai_pairing_codes_expires_at ON ai_pairing_codes(expires_at)`,
  `CREATE TABLE IF NOT EXISTS ai_client_grants (
    id TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
    client_id TEXT REFERENCES ai_oauth_clients(client_id) ON DELETE SET NULL,
    ai_client_id TEXT,
    label TEXT,
    link_method TEXT NOT NULL CHECK (link_method IN ('oauth21_dcr', 'pairing_code')),
    scopes TEXT NOT NULL,
    refresh_scopes TEXT,
    resource TEXT,
    access_token_hash TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT UNIQUE,
    access_expires_at TEXT NOT NULL,
    refresh_expires_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ai_client_grants_member_id ON ai_client_grants(member_id)`,
  `CREATE INDEX IF NOT EXISTS idx_ai_client_grants_member_client ON ai_client_grants(member_id, ai_client_id)`,
];

export const DEFAULT_MAX_DCR_CLIENTS = 500;
export const DEFAULT_MAX_REDIRECT_URIS = 10;
export const DEFAULT_AUTH_CODE_TTL_SECONDS = 300;
export const DEFAULT_PAIRING_CODE_TTL_SECONDS = 600;
export const MIN_PAIRING_CODE_TTL_SECONDS = 60;
export const MAX_PAIRING_CODE_TTL_SECONDS = 900;
export const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 3_600;
export const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 2_592_000; // 30 days

const PKCE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;

interface DcrClientRow {
  client_id: string;
  client_name: string;
  ai_client_id: string | null;
  redirect_uris: string;
  allowed_scopes: string;
  token_endpoint_auth_method: "none";
  created_at: string;
  last_used_at: string;
}

export interface DcrClientRecord {
  clientId: string;
  clientName: string;
  aiClientId: AiClientId | null;
  redirectUris: string[];
  allowedScopes: string[];
  tokenEndpointAuthMethod: "none";
  createdAt: string;
  lastUsedAt: string;
}

interface AuthCodeRow {
  code_hash: string;
  member_id: string;
  client_id: string;
  ai_client_id: string | null;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: "S256";
  scopes: string;
  resource: string | null;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface PairingCodeRow {
  code_hash: string;
  member_id: string;
  ai_client_id: string;
  label: string | null;
  scopes: string;
  resource: string | null;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface AiGrantRow {
  id: string;
  member_id: string;
  client_id: string | null;
  ai_client_id: string | null;
  label: string | null;
  link_method: "oauth21_dcr" | "pairing_code";
  scopes: string;
  refresh_scopes: string | null;
  resource: string | null;
  access_token_hash: string;
  refresh_token_hash: string | null;
  access_expires_at: string;
  refresh_expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
}

type SafeAiGrantRow = Omit<AiGrantRow, "access_token_hash" | "refresh_token_hash" | "refresh_scopes">;

export interface SafeAiClientGrant {
  id: string;
  ai_client_id: string | null;
  client_id: string | null;
  label: string | null;
  link_method: "oauth21_dcr" | "pairing_code";
  scopes: string[];
  resource: string | null;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
  access_expires_at: string;
  revoked_at: string | null;
}

function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

function mapDcrClientRow(row: DcrClientRow): DcrClientRecord {
  const aiClientId = resolveAiClientId(row.ai_client_id);
  return {
    clientId: row.client_id,
    clientName: row.client_name,
    aiClientId,
    redirectUris: parseJsonStringArray(row.redirect_uris),
    allowedScopes: parseJsonStringArray(row.allowed_scopes),
    tokenEndpointAuthMethod: "none",
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
  };
}

function mapGrantRowSafe(row: SafeAiGrantRow): SafeAiClientGrant {
  return {
    id: row.id,
    ai_client_id: row.ai_client_id,
    client_id: row.client_id,
    label: row.label,
    link_method: row.link_method,
    scopes: parseJsonStringArray(row.scopes),
    resource: row.resource,
    created_at: row.created_at,
    updated_at: row.updated_at,
    last_used_at: row.last_used_at,
    access_expires_at: row.access_expires_at,
    revoked_at: row.revoked_at,
  };
}

function sanitizeOptionalLabel(raw: string | null | undefined, maxLen = 80): string | null {
  if (!raw) return null;
  const cleaned = singleLine(raw).slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function sanitizeOptionalResource(raw: string | null | undefined): string | null {
  return normalizeResourceUrl(raw);
}

async function ensureOAuthClientCapacity(
  db: D1LikeDatabase,
  pool: "dcr" | "cimd",
  maxClients: number,
  nowIso: string,
): Promise<boolean> {
  const poolPredicate =
    pool === "cimd" ? "client_id LIKE 'https://%'" : "client_id NOT LIKE 'https://%'";
  const aliasPredicate =
    pool === "cimd" ? "c.client_id LIKE 'https://%'" : "c.client_id NOT LIKE 'https://%'";

  // Keep CIMD metadata cache entries in a separate quota/eviction pool from
  // durable DCR registrations so unapproved CIMD previews never evict DCR apps.
  const countRow = await db
    .prepare(`SELECT COUNT(*) AS cnt FROM ai_oauth_clients WHERE ${poolPredicate}`)
    .first<{ cnt: number }>();
  let currentCount = countRow?.cnt ?? 0;
  if (currentCount < maxClients) return true;

  const excess = currentCount - maxClients + 1;
  const evictedIdle = await db
    .prepare(
      `DELETE FROM ai_oauth_clients
       WHERE client_id IN (
         SELECT c.client_id
         FROM ai_oauth_clients c
         WHERE ${aliasPredicate}
         AND NOT EXISTS (
           SELECT 1 FROM ai_client_grants g
           WHERE g.client_id = c.client_id
             AND g.revoked_at IS NULL
             AND (
               g.access_expires_at > ?
               OR (g.refresh_expires_at IS NOT NULL AND g.refresh_expires_at > ?)
             )
         )
         AND NOT EXISTS (
           SELECT 1 FROM ai_oauth_auth_codes a
           WHERE a.client_id = c.client_id
             AND a.consumed_at IS NULL
             AND a.expires_at > ?
         )
         ORDER BY c.last_used_at ASC, c.created_at ASC
         LIMIT ?
       )`,
    )
    .bind(nowIso, nowIso, nowIso, excess)
    .run();
  currentCount -= evictedIdle.meta.changes ?? 0;
  return currentCount < maxClients;
}

export async function registerDcrClient(
  db: D1LikeDatabase,
  input: {
    clientName?: string | undefined;
    redirectUris: readonly string[];
    aiClientId?: string | null | undefined;
    scopes?: readonly string[] | undefined;
  },
  opts?: {
    maxClients?: number | undefined;
    allowedScopes?: readonly string[] | undefined;
    now?: Date | undefined;
  },
): Promise<
  | { ok: true; client: DcrClientRecord }
  | {
      ok: false;
      code:
        | "invalid_client_name"
        | "invalid_redirect_uri"
        | "invalid_ai_client"
        | "invalid_scope"
        | "client_capacity_exceeded";
    }
> {
  if (
    !Array.isArray(input.redirectUris) ||
    input.redirectUris.length === 0 ||
    input.redirectUris.length > DEFAULT_MAX_REDIRECT_URIS
  ) {
    return { ok: false, code: "invalid_redirect_uri" };
  }
  const uniqueRedirects: string[] = [];
  for (const uri of input.redirectUris) {
    if (typeof uri !== "string" || !isValidOAuth21RedirectUri(uri)) {
      return { ok: false, code: "invalid_redirect_uri" };
    }
    if (!uniqueRedirects.includes(uri)) {
      uniqueRedirects.push(uri);
    }
  }

  let resolvedAiClientId: AiClientId | null = null;
  if (input.aiClientId !== undefined && input.aiClientId !== null && input.aiClientId.trim() !== "") {
    resolvedAiClientId = resolveAiClientId(input.aiClientId);
    if (!resolvedAiClientId) {
      return { ok: false, code: "invalid_ai_client" };
    }
  }

  let clientName: string;
  if (input.clientName === undefined) {
    clientName = resolvedAiClientId ? AI_CLIENTS[resolvedAiClientId].name : "MCP Client";
  } else {
    clientName = singleLine(input.clientName).slice(0, 120);
    if (!clientName) {
      return { ok: false, code: "invalid_client_name" };
    }
  }

  const supportedScopes = opts?.allowedScopes ?? DEFAULT_AI_CONNECTOR_SCOPES;
  const requestedScopes =
    input.scopes && input.scopes.length > 0 ? input.scopes : supportedScopes;
  const scopeCheck = validateRequestedScopes(requestedScopes, supportedScopes);
  if (!scopeCheck.ok) {
    return { ok: false, code: "invalid_scope" };
  }

  const maxClients = Math.max(1, opts?.maxClients ?? DEFAULT_MAX_DCR_CLIENTS);
  const nowIso = (opts?.now ?? new Date()).toISOString();
  const hasCapacity = await ensureOAuthClientCapacity(db, "dcr", maxClients, nowIso);
  if (!hasCapacity) {
    return { ok: false, code: "client_capacity_exceeded" };
  }

  const clientId = `pqai_${generateOpaqueToken(16)}`;
  await db
    .prepare(
      `INSERT INTO ai_oauth_clients
         (client_id, client_name, ai_client_id, redirect_uris, allowed_scopes, token_endpoint_auth_method, created_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, 'none', ?, ?)`,
    )
    .bind(
      clientId,
      clientName,
      resolvedAiClientId,
      JSON.stringify(uniqueRedirects),
      JSON.stringify(scopeCheck.scopes),
      nowIso,
      nowIso,
    )
    .run();

  return {
    ok: true,
    client: {
      clientId,
      clientName,
      aiClientId: resolvedAiClientId,
      redirectUris: uniqueRedirects,
      allowedScopes: scopeCheck.scopes,
      tokenEndpointAuthMethod: "none",
      createdAt: nowIso,
      lastUsedAt: nowIso,
    },
  };
}

export async function getDcrClient(
  db: D1LikeDatabase,
  clientId: string,
): Promise<DcrClientRecord | null> {
  if (!clientId || clientId.length > MAX_CIMD_URL_LENGTH) return null;
  const row = await db
    .prepare("SELECT * FROM ai_oauth_clients WHERE client_id = ?")
    .bind(clientId)
    .first<DcrClientRow>();
  return row ? mapDcrClientRow(row) : null;
}

const MAX_CIMD_URI_CACHE_ENTRIES = 500;
const cimdClientUriCache = new Map<string, string | null>();

function rememberCimdClientUri(clientId: string, clientUri: string | null): void {
  if (cimdClientUriCache.has(clientId)) {
    cimdClientUriCache.delete(clientId);
  }
  cimdClientUriCache.set(clientId, clientUri);
  if (cimdClientUriCache.size > MAX_CIMD_URI_CACHE_ENTRIES) {
    const oldestKey = cimdClientUriCache.keys().next().value;
    if (oldestKey !== undefined) cimdClientUriCache.delete(oldestKey);
  }
}

export async function upsertCimdClient(
  db: D1LikeDatabase,
  metadata: CimdClientMetadata,
  opts?: {
    maxClients?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | { ok: true; client: DcrClientRecord }
  | { ok: false; code: "client_capacity_exceeded" }
> {
  const maxClients = Math.max(1, opts?.maxClients ?? DEFAULT_MAX_DCR_CLIENTS);
  const nowIso = (opts?.now ?? new Date()).toISOString();

  const existing = await getDcrClient(db, metadata.clientId);
  if (!existing) {
    const hasCapacity = await ensureOAuthClientCapacity(db, "cimd", maxClients, nowIso);
    if (!hasCapacity) {
      return { ok: false, code: "client_capacity_exceeded" };
    }
  }

  await db
    .prepare(
      `INSERT INTO ai_oauth_clients
         (client_id, client_name, ai_client_id, redirect_uris, allowed_scopes, token_endpoint_auth_method, created_at, last_used_at)
       VALUES (?, ?, NULL, ?, ?, 'none', ?, ?)
       ON CONFLICT(client_id) DO UPDATE SET
         client_name = excluded.client_name,
         redirect_uris = excluded.redirect_uris,
         allowed_scopes = excluded.allowed_scopes,
         created_at = excluded.created_at,
         last_used_at = excluded.last_used_at`,
    )
    .bind(
      metadata.clientId,
      metadata.clientName,
      JSON.stringify(metadata.redirectUris),
      JSON.stringify(metadata.allowedScopes),
      nowIso,
      nowIso,
    )
    .run();

  rememberCimdClientUri(metadata.clientId, metadata.clientUri);

  return {
    ok: true,
    client: {
      clientId: metadata.clientId,
      clientName: metadata.clientName,
      aiClientId: existing?.aiClientId ?? null,
      redirectUris: [...metadata.redirectUris],
      allowedScopes: [...metadata.allowedScopes],
      tokenEndpointAuthMethod: "none",
      createdAt: nowIso,
      lastUsedAt: nowIso,
    },
  };
}

export async function resolveOAuthClient(
  db: D1LikeDatabase,
  clientId: string,
  opts?: {
    allowedScopes?: readonly string[] | undefined;
    maxClients?: number | undefined;
    cacheTtlSeconds?: number | undefined;
    fetchFn?: typeof fetch | undefined;
    userAgent?: string | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      ok: true;
      client: DcrClientRecord;
      isCimd: boolean;
      clientHost: string | null;
      clientUri: string | null;
    }
  | {
      ok: false;
      code:
        | "invalid_client"
        | "invalid_client_metadata"
        | "cimd_fetch_failed"
        | "client_capacity_exceeded";
    }
> {
  if (!clientId || clientId.length > MAX_CIMD_URL_LENGTH) {
    return { ok: false, code: "invalid_client" };
  }

  if (!isCimdClientId(clientId)) {
    const dcr = await getDcrClient(db, clientId);
    if (!dcr) return { ok: false, code: "invalid_client" };
    return { ok: true, client: dcr, isCimd: false, clientHost: null, clientUri: null };
  }

  const parsed = new URL(clientId);
  const clientHost = parsed.hostname.toLowerCase();
  const now = opts?.now ?? new Date();
  const cacheTtlMs = (opts?.cacheTtlSeconds ?? DEFAULT_CIMD_CACHE_TTL_SECONDS) * 1000;

  const existing = await getDcrClient(db, clientId);
  if (existing) {
    const ageMs = now.getTime() - Date.parse(existing.createdAt);
    if (Number.isFinite(ageMs) && ageMs >= 0 && ageMs < cacheTtlMs) {
      return {
        ok: true,
        client: existing,
        isCimd: true,
        clientHost,
        clientUri: cimdClientUriCache.get(clientId) ?? null,
      };
    }
  }

  const fetched = await fetchCimdClientMetadata(clientId, {
    fetchFn: opts?.fetchFn,
    allowedScopes: opts?.allowedScopes,
    userAgent: opts?.userAgent,
  });
  if (!fetched.ok) return fetched;

  const upserted = await upsertCimdClient(db, fetched.metadata, {
    maxClients: opts?.maxClients,
    now,
  });
  if (!upserted.ok) return upserted;

  return {
    ok: true,
    client: upserted.client,
    isCimd: true,
    clientHost: fetched.metadata.clientHost,
    clientUri: fetched.metadata.clientUri,
  };
}

export async function createAuthorizationCode(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    scopes: readonly string[];
    resource?: string | null | undefined;
    aiClientId?: string | null | undefined;
    ttlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | { ok: true; code: string; expiresAt: string; scopes: string[]; client: DcrClientRecord }
  | {
      ok: false;
      code:
        | "invalid_client"
        | "invalid_redirect_uri"
        | "invalid_pkce"
        | "invalid_scope"
        | "invalid_resource"
        | "invalid_ai_client";
    }
> {
  const client = await getDcrClient(db, input.clientId);
  if (!client) {
    return { ok: false, code: "invalid_client" };
  }
  if (!matchesRegisteredRedirectUri(input.redirectUri, client.redirectUris)) {
    return { ok: false, code: "invalid_redirect_uri" };
  }
  if (
    input.codeChallengeMethod !== "S256" ||
    !PKCE_CHALLENGE_PATTERN.test(input.codeChallenge)
  ) {
    return { ok: false, code: "invalid_pkce" };
  }

  const scopeCheck = validateRequestedScopes(input.scopes, client.allowedScopes);
  if (!scopeCheck.ok) {
    return { ok: false, code: "invalid_scope" };
  }

  let resource: string | null = null;
  if (input.resource !== undefined && input.resource !== null && input.resource.trim() !== "") {
    resource = sanitizeOptionalResource(input.resource);
    if (!resource) {
      return { ok: false, code: "invalid_resource" };
    }
  }

  let resolvedAiClient: AiClientId | null = client.aiClientId;
  if (input.aiClientId !== undefined && input.aiClientId !== null && input.aiClientId.trim() !== "") {
    const parsedClient = resolveAiClientId(input.aiClientId);
    if (!parsedClient) {
      return { ok: false, code: "invalid_ai_client" };
    }
    resolvedAiClient = parsedClient;
  }

  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const ttl = input.ttlSeconds ?? DEFAULT_AUTH_CODE_TTL_SECONDS;
  const expiresAt = new Date(now.getTime() + ttl * 1000).toISOString();
  const rawCode = `pqac_${generateOpaqueToken(32)}`;
  const codeHash = await sha256Hex(rawCode);

  await db
    .prepare(
      `INSERT INTO ai_oauth_auth_codes
         (code_hash, member_id, client_id, ai_client_id, redirect_uri, code_challenge, code_challenge_method, scopes, resource, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?)`,
    )
    .bind(
      codeHash,
      input.memberId,
      client.clientId,
      resolvedAiClient,
      input.redirectUri,
      input.codeChallenge,
      JSON.stringify(scopeCheck.scopes),
      resource,
      expiresAt,
      nowIso,
    )
    .run();

  return { ok: true, code: rawCode, expiresAt, scopes: scopeCheck.scopes, client };
}

export async function exchangeAuthorizationCode(
  db: D1LikeDatabase,
  input: {
    code: string;
    clientId: string;
    redirectUri: string;
    codeVerifier: string;
    resource?: string | null | undefined;
    accessTokenTtlSeconds?: number | undefined;
    refreshTokenTtlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      ok: true;
      grantId: string;
      memberId: string;
      aiClientId: string | null;
      scopes: string[];
      resource: string | null;
      accessToken: string;
      refreshToken: string;
      expiresIn: number;
    }
  | { ok: false; code: "invalid_grant" }
> {
  if (
    !input.code ||
    input.code.length < 16 ||
    input.code.length > 256 ||
    !input.clientId ||
    input.clientId.length > MAX_CIMD_URL_LENGTH
  ) {
    return { ok: false, code: "invalid_grant" };
  }
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const codeHash = await sha256Hex(input.code);

  // Atomically consume before validating PKCE so a wrong verifier burns the code.
  const row = await db
    .prepare(
      `UPDATE ai_oauth_auth_codes
       SET consumed_at = ?
       WHERE code_hash = ? AND client_id = ? AND consumed_at IS NULL AND expires_at > ?
       RETURNING *`,
    )
    .bind(nowIso, codeHash, input.clientId, nowIso)
    .first<AuthCodeRow>();
  if (!row) {
    return { ok: false, code: "invalid_grant" };
  }

  if (row.redirect_uri !== input.redirectUri) {
    return { ok: false, code: "invalid_grant" };
  }
  if (input.resource !== undefined && input.resource !== null && input.resource.trim() !== "") {
    const normalizedInput = normalizeResourceUrl(input.resource);
    if (!normalizedInput) {
      return { ok: false, code: "invalid_grant" };
    }
    if (row.resource) {
      const normalizedStored = normalizeResourceUrl(row.resource);
      if (!normalizedStored || normalizedInput !== normalizedStored) {
        return { ok: false, code: "invalid_grant" };
      }
    }
  }
  const pkceOk = await verifyPkceS256(input.codeVerifier, row.code_challenge);
  if (!pkceOk) {
    return { ok: false, code: "invalid_grant" };
  }

  const accessTtl = input.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
  const refreshTtl = input.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  const accessToken = `pqat_${generateOpaqueToken(32)}`;
  const refreshToken = `pqrt_${generateOpaqueToken(32)}`;
  const [accessHash, refreshHash] = await Promise.all([
    sha256Hex(accessToken),
    sha256Hex(refreshToken),
  ]);
  const accessExpiresAt = new Date(now.getTime() + accessTtl * 1000).toISOString();
  const refreshExpiresAt = new Date(now.getTime() + refreshTtl * 1000).toISOString();
  const grantId = crypto.randomUUID();
  const scopes = parseJsonStringArray(row.scopes);

  await db.batch([
    db
      .prepare(
        `INSERT INTO ai_client_grants
           (id, member_id, client_id, ai_client_id, label, link_method, scopes, refresh_scopes, resource,
            access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at,
            created_at, updated_at, last_used_at)
         VALUES (?, ?, ?, ?, NULL, 'oauth21_dcr', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        grantId,
        row.member_id,
        row.client_id,
        row.ai_client_id,
        row.scopes,
        row.scopes,
        row.resource,
        accessHash,
        refreshHash,
        accessExpiresAt,
        refreshExpiresAt,
        nowIso,
        nowIso,
        nowIso,
      ),
    db
      .prepare("UPDATE ai_oauth_clients SET last_used_at = ? WHERE client_id = ?")
      .bind(nowIso, row.client_id),
  ]);

  return {
    ok: true,
    grantId,
    memberId: row.member_id,
    aiClientId: row.ai_client_id,
    scopes,
    resource: row.resource,
    accessToken,
    refreshToken,
    expiresIn: accessTtl,
  };
}

export async function refreshAiClientGrant(
  db: D1LikeDatabase,
  input: {
    refreshToken: string;
    clientId?: string | null | undefined;
    scopes?: readonly string[] | undefined;
    accessTokenTtlSeconds?: number | undefined;
    refreshTokenTtlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      ok: true;
      grantId: string;
      memberId: string;
      aiClientId: string | null;
      scopes: string[];
      resource: string | null;
      accessToken: string;
      refreshToken: string;
      expiresIn: number;
    }
  | { ok: false; code: "invalid_grant" | "invalid_scope" }
> {
  if (!input.refreshToken || input.refreshToken.length < 16 || input.refreshToken.length > 256) {
    return { ok: false, code: "invalid_grant" };
  }
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const oldRefreshHash = await sha256Hex(input.refreshToken);

  const existing = await db
    .prepare(
      `SELECT * FROM ai_client_grants
       WHERE refresh_token_hash = ? AND revoked_at IS NULL AND refresh_expires_at > ?`,
    )
    .bind(oldRefreshHash, nowIso)
    .first<AiGrantRow>();
  if (!existing) {
    return { ok: false, code: "invalid_grant" };
  }
  if (existing.client_id !== null && input.clientId !== existing.client_id) {
    return { ok: false, code: "invalid_grant" };
  }
  if (existing.client_id === null && input.clientId) {
    return { ok: false, code: "invalid_grant" };
  }

  const approvedScopes = parseJsonStringArray(existing.refresh_scopes ?? existing.scopes);
  let nextScopes = approvedScopes;
  if (input.scopes && input.scopes.length > 0) {
    const narrowed = validateRequestedScopes(input.scopes, approvedScopes);
    if (!narrowed.ok) {
      return { ok: false, code: "invalid_scope" };
    }
    nextScopes = narrowed.scopes;
  }

  const accessTtl = input.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
  const refreshTtl = input.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  const newAccessToken = `pqat_${generateOpaqueToken(32)}`;
  const newRefreshToken = `pqrt_${generateOpaqueToken(32)}`;
  const [newAccessHash, newRefreshHash] = await Promise.all([
    sha256Hex(newAccessToken),
    sha256Hex(newRefreshToken),
  ]);
  const accessExpiresAt = new Date(now.getTime() + accessTtl * 1000).toISOString();
  const refreshExpiresAt = new Date(now.getTime() + refreshTtl * 1000).toISOString();

  // Atomic rotation keyed on the previous refresh_token_hash prevents replay races.
  const rotated = await db
    .prepare(
      `UPDATE ai_client_grants
       SET access_token_hash = ?,
           refresh_token_hash = ?,
           access_expires_at = ?,
           refresh_expires_at = ?,
           scopes = ?,
           refresh_scopes = COALESCE(refresh_scopes, ?),
           updated_at = ?,
           last_used_at = ?
       WHERE id = ? AND refresh_token_hash = ? AND revoked_at IS NULL AND refresh_expires_at > ?
       RETURNING id, member_id, ai_client_id, resource`,
    )
    .bind(
      newAccessHash,
      newRefreshHash,
      accessExpiresAt,
      refreshExpiresAt,
      JSON.stringify(nextScopes),
      JSON.stringify(approvedScopes),
      nowIso,
      nowIso,
      existing.id,
      oldRefreshHash,
      nowIso,
    )
    .first<{ id: string; member_id: string; ai_client_id: string | null; resource: string | null }>();
  if (!rotated) {
    return { ok: false, code: "invalid_grant" };
  }

  if (existing.client_id) {
    await db
      .prepare("UPDATE ai_oauth_clients SET last_used_at = ? WHERE client_id = ?")
      .bind(nowIso, existing.client_id)
      .run();
  }

  return {
    ok: true,
    grantId: rotated.id,
    memberId: rotated.member_id,
    aiClientId: rotated.ai_client_id,
    scopes: nextScopes,
    resource: rotated.resource,
    accessToken: newAccessToken,
    refreshToken: newRefreshToken,
    expiresIn: accessTtl,
  };
}

export async function createPairingCode(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    aiClientId: string;
    label?: string | null | undefined;
    scopes?: readonly string[] | undefined;
    resource?: string | null | undefined;
    ttlSeconds?: number | undefined;
    pepper?: string | undefined;
    allowedScopes?: readonly string[] | undefined;
    now?: Date | undefined;
  },
): Promise<
  | { ok: true; pairingCode: string; aiClientId: AiClientId; scopes: string[]; expiresAt: string }
  | { ok: false; code: "invalid_ai_client" | "invalid_scope" | "invalid_resource" }
> {
  const aiClientId = resolveAiClientId(input.aiClientId);
  if (!aiClientId) {
    return { ok: false, code: "invalid_ai_client" };
  }

  const supportedScopes = input.allowedScopes ?? DEFAULT_AI_CONNECTOR_SCOPES;
  const supportedSet = new Set(supportedScopes);
  const requested =
    input.scopes && input.scopes.length > 0
      ? input.scopes
      : AI_CLIENTS[aiClientId].defaultScopes.filter((s) => supportedSet.has(s));
  const scopeCheck = validateRequestedScopes(requested, supportedScopes);
  if (!scopeCheck.ok) {
    return { ok: false, code: "invalid_scope" };
  }

  let resource: string | null = null;
  if (input.resource !== undefined && input.resource !== null && input.resource.trim() !== "") {
    resource = sanitizeOptionalResource(input.resource);
    if (!resource) {
      return { ok: false, code: "invalid_resource" };
    }
  }

  const rawTtl =
    typeof input.ttlSeconds === "number" && Number.isFinite(input.ttlSeconds)
      ? input.ttlSeconds
      : DEFAULT_PAIRING_CODE_TTL_SECONDS;
  const ttlSeconds = Math.min(
    MAX_PAIRING_CODE_TTL_SECONDS,
    Math.max(MIN_PAIRING_CODE_TTL_SECONDS, Math.floor(rawTtl)),
  );
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  const pairingCode = generatePairingCode();
  const codeHash = await hashPairingCode(pairingCode, input.pepper);
  const label = sanitizeOptionalLabel(input.label);

  await db
    .prepare(
      `INSERT INTO ai_pairing_codes
         (code_hash, member_id, ai_client_id, label, scopes, resource, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      codeHash,
      input.memberId,
      aiClientId,
      label,
      JSON.stringify(scopeCheck.scopes),
      resource,
      expiresAt,
      nowIso,
    )
    .run();

  return {
    ok: true,
    pairingCode,
    aiClientId,
    scopes: scopeCheck.scopes,
    expiresAt,
  };
}

export async function redeemPairingCode(
  db: D1LikeDatabase,
  input: {
    pairingCode: string;
    aiClientId?: string | null | undefined;
    label?: string | null | undefined;
    pepper?: string | undefined;
    accessTokenTtlSeconds?: number | undefined;
    refreshTokenTtlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      ok: true;
      grantId: string;
      memberId: string;
      aiClientId: string;
      scopes: string[];
      resource: string | null;
      accessToken: string;
      refreshToken: string;
      expiresIn: number;
    }
  | { ok: false; code: "invalid_pairing_code" | "invalid_ai_client" }
> {
  if (!input.pairingCode || typeof input.pairingCode !== "string") {
    return { ok: false, code: "invalid_pairing_code" };
  }

  let expectedAiClient: AiClientId | null = null;
  if (input.aiClientId !== undefined && input.aiClientId !== null && input.aiClientId.trim() !== "") {
    expectedAiClient = resolveAiClientId(input.aiClientId);
    if (!expectedAiClient) {
      return { ok: false, code: "invalid_ai_client" };
    }
  }

  let codeHash: string;
  try {
    codeHash = await hashPairingCode(input.pairingCode, input.pepper);
  } catch {
    return { ok: false, code: "invalid_pairing_code" };
  }

  const now = input.now ?? new Date();
  const nowIso = now.toISOString();

  const row = await db
    .prepare(
      `UPDATE ai_pairing_codes
       SET consumed_at = ?
       WHERE code_hash = ?
         AND consumed_at IS NULL
         AND expires_at > ?
         AND (? IS NULL OR ai_client_id = ?)
       RETURNING *`,
    )
    .bind(nowIso, codeHash, nowIso, expectedAiClient, expectedAiClient)
    .first<PairingCodeRow>();
  if (!row) {
    return { ok: false, code: "invalid_pairing_code" };
  }

  const accessTtl = input.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
  const refreshTtl = input.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  const accessToken = `pqat_${generateOpaqueToken(32)}`;
  const refreshToken = `pqrt_${generateOpaqueToken(32)}`;
  const [accessHash, refreshHash] = await Promise.all([
    sha256Hex(accessToken),
    sha256Hex(refreshToken),
  ]);
  const accessExpiresAt = new Date(now.getTime() + accessTtl * 1000).toISOString();
  const refreshExpiresAt = new Date(now.getTime() + refreshTtl * 1000).toISOString();
  const grantId = crypto.randomUUID();
  const label = sanitizeOptionalLabel(input.label) ?? row.label;

  await db
    .prepare(
      `INSERT INTO ai_client_grants
         (id, member_id, client_id, ai_client_id, label, link_method, scopes, refresh_scopes, resource,
          access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at,
          created_at, updated_at, last_used_at)
       VALUES (?, ?, NULL, ?, ?, 'pairing_code', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      grantId,
      row.member_id,
      row.ai_client_id,
      label,
      row.scopes,
      row.scopes,
      row.resource,
      accessHash,
      refreshHash,
      accessExpiresAt,
      refreshExpiresAt,
      nowIso,
      nowIso,
      nowIso,
    )
    .run();

  return {
    ok: true,
    grantId,
    memberId: row.member_id,
    aiClientId: row.ai_client_id,
    scopes: parseJsonStringArray(row.scopes),
    resource: row.resource,
    accessToken,
    refreshToken,
    expiresIn: accessTtl,
  };
}

export async function verifyAiConnectorAccessToken(
  db: D1LikeDatabase,
  rawToken: string,
  opts?: {
    expectedResource?: string | undefined;
    requiredScopes?: readonly string[] | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      ok: true;
      grantId: string;
      memberId: string;
      clientId: string | null;
      aiClientId: string | null;
      scopes: string[];
      resource: string | null;
    }
  | { ok: false; code: "invalid_token" | "insufficient_scope"; required?: readonly string[] }
> {
  if (!rawToken || rawToken.length < 16 || rawToken.length > 256) {
    return { ok: false, code: "invalid_token" };
  }
  const now = opts?.now ?? new Date();
  const nowIso = now.toISOString();
  const tokenHash = await sha256Hex(rawToken);

  const row = await db
    .prepare(
      `SELECT id, member_id, client_id, ai_client_id, scopes, resource
       FROM ai_client_grants
       WHERE access_token_hash = ? AND revoked_at IS NULL AND access_expires_at > ?`,
    )
    .bind(tokenHash, nowIso)
    .first<{
      id: string;
      member_id: string;
      client_id: string | null;
      ai_client_id: string | null;
      scopes: string;
      resource: string | null;
    }>();
  if (!row) {
    return { ok: false, code: "invalid_token" };
  }

  if (
    opts?.expectedResource &&
    row.resource &&
    !resourceMatches(row.resource, opts.expectedResource)
  ) {
    return { ok: false, code: "invalid_token" };
  }

  const scopes = parseJsonStringArray(row.scopes);
  const required = opts?.requiredScopes ?? [];
  if (required.length > 0) {
    const scopeSet = new Set(scopes);
    if (!required.every((s) => scopeSet.has(s))) {
      return { ok: false, code: "insufficient_scope", required };
    }
  }

  await db
    .prepare("UPDATE ai_client_grants SET last_used_at = ? WHERE id = ?")
    .bind(nowIso, row.id)
    .run();

  return {
    ok: true,
    grantId: row.id,
    memberId: row.member_id,
    clientId: row.client_id,
    aiClientId: row.ai_client_id,
    scopes,
    resource: row.resource,
  };
}

export async function listMemberAiGrants(
  db: D1LikeDatabase,
  memberId: string,
  opts?: {
    includeRevoked?: boolean | undefined;
    includeExpired?: boolean | undefined;
    now?: Date | undefined;
  },
): Promise<SafeAiClientGrant[]> {
  const cols = `id, member_id, client_id, ai_client_id, label, link_method, scopes, resource,
                access_expires_at, refresh_expires_at, revoked_at, created_at, updated_at, last_used_at`;
  const conditions: string[] = ["member_id = ?"];
  const bindings: unknown[] = [memberId];
  if (!opts?.includeRevoked) {
    conditions.push("revoked_at IS NULL");
  }
  if (!opts?.includeExpired) {
    const nowIso = (opts?.now ?? new Date()).toISOString();
    conditions.push(
      "(access_expires_at > ? OR (refresh_expires_at IS NOT NULL AND refresh_expires_at > ?))",
    );
    bindings.push(nowIso, nowIso);
  }
  const query = `SELECT ${cols} FROM ai_client_grants WHERE ${conditions.join(" AND ")} ORDER BY created_at DESC`;
  const res = await db.prepare(query).bind(...bindings).all<SafeAiGrantRow>();
  return (res.results ?? []).map(mapGrantRowSafe);
}

export type RevokeGrantSelector =
  | { grantId: string }
  | { aiClientId: string }
  | { revokeAll: true };

export async function revokeMemberAiGrant(
  db: D1LikeDatabase,
  memberId: string,
  selector: RevokeGrantSelector,
  now: Date = new Date(),
): Promise<number> {
  const nowIso = now.toISOString();
  if ("revokeAll" in selector) {
    const res = await db
      .prepare(
        `UPDATE ai_client_grants
         SET revoked_at = ?, updated_at = ?
         WHERE member_id = ? AND revoked_at IS NULL`,
      )
      .bind(nowIso, nowIso, memberId)
      .run();
    return res.meta.changes ?? 0;
  }
  if ("grantId" in selector) {
    const res = await db
      .prepare(
        `UPDATE ai_client_grants
         SET revoked_at = ?, updated_at = ?
         WHERE member_id = ? AND id = ? AND revoked_at IS NULL`,
      )
      .bind(nowIso, nowIso, memberId, selector.grantId)
      .run();
    return res.meta.changes ?? 0;
  }
  const canonical = resolveAiClientId(selector.aiClientId);
  if (!canonical) return 0;
  const familyIds = [canonical, ...AI_CLIENTS[canonical].aliases];
  const placeholders = familyIds.map(() => "?").join(", ");
  const res = await db
    .prepare(
      `UPDATE ai_client_grants
       SET revoked_at = ?, updated_at = ?
       WHERE member_id = ? AND ai_client_id IN (${placeholders}) AND revoked_at IS NULL`,
    )
    .bind(nowIso, nowIso, memberId, ...familyIds)
    .run();
  return res.meta.changes ?? 0;
}

/**
 * RFC 7009 token revocation by raw access or refresh token value.
 */
export async function revokeTokenByValue(
  db: D1LikeDatabase,
  rawToken: string,
  opts?: { clientId?: string | undefined; now?: Date | undefined },
): Promise<number> {
  if (!rawToken || rawToken.length < 16 || rawToken.length > 256) return 0;
  const tokenHash = await sha256Hex(rawToken);
  const nowIso = (opts?.now ?? new Date()).toISOString();
  const stmt = opts?.clientId
    ? db
        .prepare(
          `UPDATE ai_client_grants
           SET revoked_at = ?, updated_at = ?
           WHERE (access_token_hash = ? OR refresh_token_hash = ?)
             AND client_id = ?
             AND revoked_at IS NULL`,
        )
        .bind(nowIso, nowIso, tokenHash, tokenHash, opts.clientId)
    : db
        .prepare(
          `UPDATE ai_client_grants
           SET revoked_at = ?, updated_at = ?
           WHERE (access_token_hash = ? OR refresh_token_hash = ?)
             AND revoked_at IS NULL`,
        )
        .bind(nowIso, nowIso, tokenHash, tokenHash);
  const res = await stmt.run();
  return res.meta.changes ?? 0;
}
