/**
 * Account lifecycle management (suppression-preserving atomic deletion,
 * sanitized data-portability export) and scheduled cleanup of expired or
 * consumed auth records.
 *
 * Strictly scoped to core/optional auth tables. Never queries, joins, or
 * modifies isolated tenant tables (such as `founders_waitlist`).
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import type { DualVerifyKeyring } from "../core/pq-crypto.js";
import { HOST_ONLY_COOKIES } from "../core/types.js";
import {
  buildClearSessionCookieHeaders,
  buildRateLimitKey,
  checkSameOriginCsrf,
  isRateLimited,
  jsonResponse,
  jsonWithCookies,
  singleLine,
} from "./security.js";
import {
  DEFAULT_STEP_UP_MAX_AGE_SECONDS,
  requireStepUp,
  type StepUpMethod,
} from "./step-up.js";
import { readSessionMember } from "./store.js";
import { hashEmailForSuppression } from "./suppression.js";
import type { D1AuthEnv, D1LikeDatabase, SafeMember } from "./types.js";

const LIFECYCLE_OPTIONAL_TABLES = [
  "community_members",
  "member_passkeys",
  "member_webauthn_challenges",
  "member_totp_factors",
  "member_recovery_codes",
  "ai_oauth_auth_codes",
  "ai_pairing_codes",
  "ai_client_grants",
  "federation_auth_codes",
] as const;

const PQ_COSE_ALGS: ReadonlySet<number> = new Set([-49, -48, -50]);
const CONTROL_OR_WS_PATTERN = /[\s\u0000-\u001f\u007f]/;
const NO_STORE_HEADERS: HeadersInit = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

function isValidMemberId(memberId: unknown): memberId is string {
  return (
    typeof memberId === "string" &&
    memberId.length > 0 &&
    memberId.length <= 128 &&
    !CONTROL_OR_WS_PATTERN.test(memberId)
  );
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

/**
 * Introspects which core and optional auth tables exist so databases that
 * only applied `0001_core_auth.sql` work cleanly without failing on missing
 * optional tables. Never references `founders_waitlist`.
 */
async function getExistingLifecycleTables(db: D1LikeDatabase): Promise<Set<string>> {
  const tableSet = new Set<string>();
  try {
    const placeholders = LIFECYCLE_OPTIONAL_TABLES.map(() => "?").join(", ");
    const res = await db
      .prepare(
        `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${placeholders})`,
      )
      .bind(...LIFECYCLE_OPTIONAL_TABLES)
      .all<{ name: string }>();
    for (const row of res.results ?? []) {
      if (typeof row?.name === "string") {
        tableSet.add(row.name);
      }
    }
  } catch {
    return new Set<string>();
  }
  if (!tableSet.has("community_members")) {
    return new Set<string>();
  }
  return tableSet;
}

export interface DeleteMemberAccountOptions {
  /** Suppression reason stored with the SHA-256 email hash. Defaults to `"account_deleted"`. */
  reason?: string | undefined;
  /** Timestamp override for deterministic tests. */
  now?: Date | undefined;
}

export interface DeleteMemberAccountResult {
  deleted: boolean;
  suppressed: boolean;
  sessionsRevoked: number;
  aiGrantsRevoked: number;
}

/**
 * Atomically deletes a member account while preserving the SHA-256 email
 * suppression hash in the append-only `email_suppressions` ledger, revoking
 * all active AI client grants and sessions, and cleaning up every existing
 * child auth table without ever touching `founders_waitlist`.
 */
export async function deleteMemberAccount(
  db: D1LikeDatabase,
  memberId: string,
  options?: DeleteMemberAccountOptions,
): Promise<DeleteMemberAccountResult> {
  if (!isValidMemberId(memberId)) {
    return { deleted: false, suppressed: false, sessionsRevoked: 0, aiGrantsRevoked: 0 };
  }

  const member = await db
    .prepare("SELECT email FROM community_members WHERE id = ?")
    .bind(memberId)
    .first<{ email: string }>();
  if (!member) {
    return { deleted: false, suppressed: false, sessionsRevoked: 0, aiGrantsRevoked: 0 };
  }

  const existingTables = await getExistingLifecycleTables(db);
  const emailHash = await hashEmailForSuppression(member.email);
  const safeReason =
    singleLine(options?.reason ?? "account_deleted").slice(0, 64) || "account_deleted";
  const nowIso = (options?.now ?? new Date()).toISOString();

  const statements = [];

  // 1. Insert suppression only while the member still exists so concurrent
  // deletes never record a suppression if another request already deleted it.
  statements.push(
    db
      .prepare(
        `INSERT OR IGNORE INTO email_suppressions (email_sha256, reason, created_at)
         SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM community_members WHERE id = ?)`,
      )
      .bind(emailHash, safeReason, nowIso, memberId),
  );

  // 2. Revoke and delete AI client grants if the table exists.
  let aiGrantsRevokedIdx = -1;
  if (existingTables.has("ai_client_grants")) {
    aiGrantsRevokedIdx = statements.length;
    statements.push(
      db
        .prepare(
          `UPDATE ai_client_grants
           SET revoked_at = ?, updated_at = ?
           WHERE member_id = ? AND revoked_at IS NULL`,
        )
        .bind(nowIso, nowIso, memberId),
    );
    statements.push(
      db.prepare("DELETE FROM ai_client_grants WHERE member_id = ?").bind(memberId),
    );
  }

  // 3. Delete from every other existing optional child table so zero orphans
  // remain even on connections with PRAGMA foreign_keys = OFF.
  const optionalDeleteTables = [
    "ai_oauth_auth_codes",
    "ai_pairing_codes",
    "federation_auth_codes",
    "member_recovery_codes",
    "member_totp_factors",
    "member_webauthn_challenges",
    "member_passkeys",
  ] as const;
  for (const table of optionalDeleteTables) {
    if (existingTables.has(table)) {
      statements.push(db.prepare(`DELETE FROM ${table} WHERE member_id = ?`).bind(memberId));
    }
  }

  // 4. Core child tables.
  const sessionsDeletedIdx = statements.length;
  statements.push(db.prepare("DELETE FROM member_sessions WHERE member_id = ?").bind(memberId));
  statements.push(
    db.prepare("DELETE FROM member_auth_tokens WHERE member_id = ?").bind(memberId),
  );
  statements.push(
    db.prepare("DELETE FROM member_preferences WHERE member_id = ?").bind(memberId),
  );
  statements.push(db.prepare("DELETE FROM member_sources WHERE member_id = ?").bind(memberId));
  statements.push(db.prepare("DELETE FROM member_quests WHERE member_id = ?").bind(memberId));
  statements.push(
    db.prepare("DELETE FROM member_oauth_identities WHERE member_id = ?").bind(memberId),
  );

  // 5. Delete parent member row last.
  const memberDeletedIdx = statements.length;
  statements.push(db.prepare("DELETE FROM community_members WHERE id = ?").bind(memberId));

  const results = await db.batch(statements);
  const deleted = (results[memberDeletedIdx]?.meta.changes ?? 0) > 0;
  const sessionsRevoked = deleted ? (results[sessionsDeletedIdx]?.meta.changes ?? 0) : 0;
  const aiGrantsRevoked =
    deleted && aiGrantsRevokedIdx >= 0
      ? (results[aiGrantsRevokedIdx]?.meta.changes ?? 0)
      : 0;

  return {
    deleted,
    suppressed: deleted,
    sessionsRevoked,
    aiGrantsRevoked,
  };
}

export interface ExportMemberDataOptions {
  /** Timestamp override for deterministic tests and active-grant cutoffs. */
  now?: Date | undefined;
}

export interface MemberDataExport {
  schema_version: "1";
  exported_at: string;
  member: SafeMember & {
    consent_terms_at: string | null;
    consent_privacy_at: string | null;
    consent_version: string | null;
  };
  preferences: {
    newsletter_opt_in: boolean;
    product_updates_opt_in: boolean;
    events_opt_in: boolean;
    profile_visibility: string;
    reopted_in_at: string | null;
    updated_at: string;
  } | null;
  sources: Array<{
    source_channel: string;
    source_detail: string | null;
    recorded_at: string;
  }>;
  quests: Array<{
    quest_id: string;
    completed_at: string;
  }>;
  mfa: {
    totp_enabled: boolean;
    totp_algorithm: string | null;
    totp_digits: number | null;
    totp_period: number | null;
    totp_verified_at: string | null;
    remaining_recovery_codes: number;
  };
  oauth_identities: Array<{
    id: string;
    provider: string;
    provider_subject: string;
    provider_username: string | null;
    provider_email: string | null;
    email_verified: boolean;
    ai_client_id: string | null;
    created_at: string;
    updated_at: string;
    last_used_at: string | null;
  }>;
  passkeys: Array<{
    credential_id: string;
    cose_alg: number;
    post_quantum: boolean;
    aaguid: string | null;
    transports: string[];
    backup_eligible: boolean;
    backup_state: boolean;
    nickname: string | null;
    created_at: string;
    updated_at: string;
    last_used_at: string | null;
  }>;
  ai_client_grants: Array<{
    id: string;
    client_id: string | null;
    ai_client_id: string | null;
    label: string | null;
    link_method: string;
    scopes: string[];
    resource: string | null;
    access_expires_at: string;
    refresh_expires_at: string | null;
    created_at: string;
    updated_at: string;
    last_used_at: string | null;
  }>;
  active_session_count: number;
}

interface ExportMemberRow {
  id: string;
  email: string;
  display_name: string | null;
  company: string | null;
  role: string | null;
  region: string | null;
  bio: string | null;
  website_url: string | null;
  linkedin_url: string | null;
  email_verified_at: string | null;
  has_password: number;
  consent_terms_at: string | null;
  consent_privacy_at: string | null;
  consent_version: string | null;
  created_at: string;
  last_login_at: string | null;
}

interface ExportPreferencesRow {
  newsletter_opt_in: number;
  product_updates_opt_in: number;
  events_opt_in: number;
  profile_visibility: string;
  reopted_in_at: string | null;
  updated_at: string;
}

interface ExportSourceRow {
  source_channel: string;
  source_detail: string | null;
  recorded_at: string;
}

interface ExportQuestRow {
  quest_id: string;
  completed_at: string;
}

interface ExportOAuthRow {
  id: string;
  provider: string;
  provider_subject: string;
  provider_username: string | null;
  provider_email: string | null;
  email_verified: number;
  ai_client_id: string | null;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
}

interface ExportTotpRow {
  algorithm: string;
  digits: number;
  period: number;
  verified_at: string;
}

interface ExportPasskeyRow {
  credential_id: string;
  cose_alg: number;
  aaguid: string | null;
  transports: string | null;
  backup_eligible: number;
  backup_state: number;
  nickname: string | null;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
}

interface ExportAiGrantRow {
  id: string;
  client_id: string | null;
  ai_client_id: string | null;
  label: string | null;
  link_method: string;
  scopes: string;
  resource: string | null;
  access_expires_at: string;
  refresh_expires_at: string | null;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
}

/**
 * Returns a sanitized, portable JSON export of a member's account data using
 * a single atomic `db.batch` snapshot. Explicitly excludes all password hashes,
 * session token hashes, TOTP encrypted seeds, recovery code hashes, passkey
 * COSE public keys, and AI client access/refresh token hashes.
 */
export async function exportMemberData(
  db: D1LikeDatabase,
  memberId: string,
  options?: ExportMemberDataOptions,
): Promise<MemberDataExport | null> {
  if (!isValidMemberId(memberId)) {
    return null;
  }

  const nowIso = (options?.now ?? new Date()).toISOString();
  const existingTables = await getExistingLifecycleTables(db);

  const statements = [
    db
      .prepare(
        `SELECT id, email, display_name, company, role, region, bio, website_url, linkedin_url,
                email_verified_at, (password_hash IS NOT NULL) AS has_password,
                consent_terms_at, consent_privacy_at, consent_version, created_at, last_login_at
         FROM community_members WHERE id = ?`,
      )
      .bind(memberId),
    db
      .prepare(
        `SELECT newsletter_opt_in, product_updates_opt_in, events_opt_in,
                profile_visibility, reopted_in_at, updated_at
         FROM member_preferences WHERE member_id = ?`,
      )
      .bind(memberId),
    db
      .prepare(
        `SELECT source_channel, source_detail, recorded_at
         FROM member_sources WHERE member_id = ? ORDER BY recorded_at ASC`,
      )
      .bind(memberId),
    db
      .prepare(
        `SELECT quest_id, completed_at
         FROM member_quests WHERE member_id = ? ORDER BY completed_at ASC`,
      )
      .bind(memberId),
    db
      .prepare(
        `SELECT id, provider, provider_subject, provider_username, provider_email,
                email_verified, ai_client_id, created_at, updated_at, last_used_at
         FROM member_oauth_identities WHERE member_id = ? ORDER BY created_at ASC`,
      )
      .bind(memberId),
    db
      .prepare(
        `SELECT COUNT(*) AS count FROM member_sessions WHERE member_id = ? AND expires_at > ?`,
      )
      .bind(memberId, nowIso),
  ];

  let totpIdx = -1;
  if (existingTables.has("member_totp_factors")) {
    totpIdx = statements.length;
    statements.push(
      db
        .prepare(
          `SELECT algorithm, digits, period, verified_at
           FROM member_totp_factors WHERE member_id = ? AND verified_at IS NOT NULL`,
        )
        .bind(memberId),
    );
  }

  let recoveryCountIdx = -1;
  if (existingTables.has("member_recovery_codes")) {
    recoveryCountIdx = statements.length;
    statements.push(
      db
        .prepare(
          `SELECT COUNT(*) AS count FROM member_recovery_codes WHERE member_id = ? AND consumed_at IS NULL`,
        )
        .bind(memberId),
    );
  }

  let passkeysIdx = -1;
  if (existingTables.has("member_passkeys")) {
    passkeysIdx = statements.length;
    statements.push(
      db
        .prepare(
          `SELECT credential_id, cose_alg, aaguid, transports, backup_eligible, backup_state,
                  nickname, created_at, updated_at, last_used_at
           FROM member_passkeys WHERE member_id = ? ORDER BY created_at ASC`,
        )
        .bind(memberId),
    );
  }

  let aiGrantsIdx = -1;
  if (existingTables.has("ai_client_grants")) {
    aiGrantsIdx = statements.length;
    statements.push(
      db
        .prepare(
          `SELECT id, client_id, ai_client_id, label, link_method, scopes, resource,
                  access_expires_at, refresh_expires_at, created_at, updated_at, last_used_at
           FROM ai_client_grants
           WHERE member_id = ?
             AND revoked_at IS NULL
             AND (access_expires_at > ? OR (refresh_expires_at IS NOT NULL AND refresh_expires_at > ?))
           ORDER BY created_at ASC`,
        )
        .bind(memberId, nowIso, nowIso),
    );
  }

  const results = await db.batch(statements);
  const memberRow = (results[0]?.results?.[0] as ExportMemberRow | undefined) ?? null;
  if (!memberRow) {
    return null;
  }

  const prefRow = (results[1]?.results?.[0] as ExportPreferencesRow | undefined) ?? null;
  const sourceRows = (results[2]?.results ?? []) as ExportSourceRow[];
  const questRows = (results[3]?.results ?? []) as ExportQuestRow[];
  const oauthRows = (results[4]?.results ?? []) as ExportOAuthRow[];
  const sessionCountRow = (results[5]?.results?.[0] as { count: number } | undefined) ?? null;
  const totpRow =
    totpIdx >= 0 ? ((results[totpIdx]?.results?.[0] as ExportTotpRow | undefined) ?? null) : null;
  const recoveryCountRow =
    recoveryCountIdx >= 0
      ? ((results[recoveryCountIdx]?.results?.[0] as { count: number } | undefined) ?? null)
      : null;
  const passkeyRows =
    passkeysIdx >= 0 ? ((results[passkeysIdx]?.results ?? []) as ExportPasskeyRow[]) : [];
  const aiGrantRows =
    aiGrantsIdx >= 0 ? ((results[aiGrantsIdx]?.results ?? []) as ExportAiGrantRow[]) : [];

  return {
    schema_version: "1",
    exported_at: nowIso,
    member: {
      id: memberRow.id,
      email: memberRow.email,
      display_name: memberRow.display_name,
      company: memberRow.company,
      role: memberRow.role,
      region: memberRow.region,
      bio: memberRow.bio,
      website_url: memberRow.website_url,
      linkedin_url: memberRow.linkedin_url,
      email_verified: memberRow.email_verified_at !== null,
      email_verified_at: memberRow.email_verified_at,
      has_password: Number(memberRow.has_password) === 1,
      consent_terms_at: memberRow.consent_terms_at,
      consent_privacy_at: memberRow.consent_privacy_at,
      consent_version: memberRow.consent_version,
      created_at: memberRow.created_at,
      last_login_at: memberRow.last_login_at,
    },
    preferences: prefRow
      ? {
          newsletter_opt_in: prefRow.newsletter_opt_in === 1,
          product_updates_opt_in: prefRow.product_updates_opt_in === 1,
          events_opt_in: prefRow.events_opt_in === 1,
          profile_visibility: prefRow.profile_visibility,
          reopted_in_at: prefRow.reopted_in_at,
          updated_at: prefRow.updated_at,
        }
      : null,
    sources: sourceRows.map((row) => ({
      source_channel: row.source_channel,
      source_detail: row.source_detail,
      recorded_at: row.recorded_at,
    })),
    quests: questRows.map((row) => ({
      quest_id: row.quest_id,
      completed_at: row.completed_at,
    })),
    mfa: {
      totp_enabled: totpRow !== null,
      totp_algorithm: totpRow?.algorithm ?? null,
      totp_digits: totpRow?.digits ?? null,
      totp_period: totpRow?.period ?? null,
      totp_verified_at: totpRow?.verified_at ?? null,
      remaining_recovery_codes: Number(recoveryCountRow?.count ?? 0),
    },
    oauth_identities: oauthRows.map((row) => ({
      id: row.id,
      provider: row.provider,
      provider_subject: row.provider_subject,
      provider_username: row.provider_username,
      provider_email: row.provider_email,
      email_verified: row.email_verified === 1,
      ai_client_id: row.ai_client_id,
      created_at: row.created_at,
      updated_at: row.updated_at,
      last_used_at: row.last_used_at,
    })),
    passkeys: passkeyRows.map((row) => ({
      credential_id: row.credential_id,
      cose_alg: row.cose_alg,
      post_quantum: PQ_COSE_ALGS.has(row.cose_alg),
      aaguid: row.aaguid,
      transports: parseJsonStringArray(row.transports),
      backup_eligible: row.backup_eligible === 1,
      backup_state: row.backup_state === 1,
      nickname: row.nickname,
      created_at: row.created_at,
      updated_at: row.updated_at,
      last_used_at: row.last_used_at,
    })),
    ai_client_grants: aiGrantRows.map((row) => ({
      id: row.id,
      client_id: row.client_id,
      ai_client_id: row.ai_client_id,
      label: row.label,
      link_method: row.link_method,
      scopes: parseJsonStringArray(row.scopes),
      resource: row.resource,
      access_expires_at: row.access_expires_at,
      refresh_expires_at: row.refresh_expires_at,
      created_at: row.created_at,
      updated_at: row.updated_at,
      last_used_at: row.last_used_at,
    })),
    active_session_count: Number(sessionCountRow?.count ?? 0),
  };
}

export interface PruneExpiredAuthRecordsCounts {
  member_sessions: number;
  member_auth_tokens: number;
  member_webauthn_challenges: number;
  ai_oauth_auth_codes: number;
  ai_pairing_codes: number;
  federation_auth_codes: number;
}

export interface PruneExpiredAuthRecordsResult {
  prunedAt: string;
  totalDeleted: number;
  counts: PruneExpiredAuthRecordsCounts;
}

/**
 * Deletes expired and consumed rows across session, token, WebAuthn challenge,
 * AI OAuth/pairing code, and federation code tables while leaving all active
 * records and `email_suppressions` untouched.
 */
export async function pruneExpiredAuthRecords(
  db: D1LikeDatabase,
  now: Date = new Date(),
): Promise<PruneExpiredAuthRecordsResult> {
  const nowIso = now.toISOString();
  const existingTables = await getExistingLifecycleTables(db);
  const counts: PruneExpiredAuthRecordsCounts = {
    member_sessions: 0,
    member_auth_tokens: 0,
    member_webauthn_challenges: 0,
    ai_oauth_auth_codes: 0,
    ai_pairing_codes: 0,
    federation_auth_codes: 0,
  };

  const tracked: Array<{
    key: keyof PruneExpiredAuthRecordsCounts;
    stmt: ReturnType<D1LikeDatabase["prepare"]>;
  }> = [
    {
      key: "member_sessions",
      stmt: db.prepare("DELETE FROM member_sessions WHERE expires_at <= ?").bind(nowIso),
    },
    {
      key: "member_auth_tokens",
      stmt: db
        .prepare("DELETE FROM member_auth_tokens WHERE expires_at <= ? OR consumed_at IS NOT NULL")
        .bind(nowIso),
    },
  ];

  const optionalConsumableTables = [
    "member_webauthn_challenges",
    "ai_oauth_auth_codes",
    "ai_pairing_codes",
    "federation_auth_codes",
  ] as const;

  for (const table of optionalConsumableTables) {
    if (existingTables.has(table)) {
      tracked.push({
        key: table,
        stmt: db
          .prepare(`DELETE FROM ${table} WHERE expires_at <= ? OR consumed_at IS NOT NULL`)
          .bind(nowIso),
      });
    }
  }

  const results = await db.batch(tracked.map((entry) => entry.stmt));
  let totalDeleted = 0;
  for (let i = 0; i < tracked.length; i += 1) {
    const entry = tracked[i]!;
    const deleted = results[i]?.meta.changes ?? 0;
    counts[entry.key] = deleted;
    totalDeleted += deleted;
  }

  return {
    prunedAt: nowIso,
    totalDeleted,
    counts,
  };
}

export interface AccountLifecycleHandlerOptions {
  /** Base path used in rate-limit keys. Defaults to `"/api/auth"`. */
  routePrefix?: string | undefined;
  /** Host-only session cookie name. Defaults to `HOST_ONLY_COOKIES.session`. */
  sessionCookieName?: string | undefined;
  /** Host-only logged-in hint cookie name. Defaults to `HOST_ONLY_COOKIES.loggedInHint`. */
  loggedInCookieName?: string | undefined;
  /** Whether cleared cookies set `Secure`. Defaults to `true`. */
  secureCookies?: boolean | undefined;
  /** Set `true` to fail closed if the rate limiter throws. Defaults to `false`. */
  rateLimitFailClosed?: boolean | undefined;
  /** Verification keyring for `X-CS-Step-Up` `ML-DSA-65` proofs. */
  stepUpVerifyKeyring?: DualVerifyKeyring | undefined;
  /** Maximum age for step-up authentication. Defaults to `300` seconds. */
  stepUpMaxAgeSeconds?: number | undefined;
  /** Allow recently created sessions to satisfy step-up when no header token is sent. */
  allowFreshSessionForStepUp?: boolean | undefined;
  /** Optional allowlist of step-up methods accepted for account deletion. */
  allowedStepUpMethods?: readonly StepUpMethod[] | undefined;
  /** Require step-up auth for account data export. Defaults to `false`. */
  requireStepUpForExport?: boolean | undefined;
  /** Reason stored alongside the SHA-256 email hash in `email_suppressions`. */
  deletionSuppressionReason?: string | undefined;
  /** Time provider for deterministic tests. */
  now?: (() => Date) | undefined;
}

/**
 * Creates ready-to-mount HTTP handlers for step-up-gated account deletion
 * (`DELETE /api/auth/account`) and sanitized data export
 * (`GET /api/auth/account/export`).
 */
export function createAccountLifecycleHandlers(options: AccountLifecycleHandlerOptions = {}) {
  const prefix = (options.routePrefix ?? "/api/auth").replace(/\/+$/, "");
  const sessionCookieName = options.sessionCookieName ?? HOST_ONLY_COOKIES.session;
  const loggedInCookieName = options.loggedInCookieName ?? HOST_ONLY_COOKIES.loggedInHint;
  const secureCookies = options.secureCookies ?? true;
  const rateLimitFailClosed = options.rateLimitFailClosed ?? false;
  const stepUpMaxAgeSeconds = options.stepUpMaxAgeSeconds ?? DEFAULT_STEP_UP_MAX_AGE_SECONDS;
  const deletionSuppressionReason = options.deletionSuppressionReason ?? "account_deleted";
  const getNow = options.now ?? (() => new Date());

  const clearCookieOpts = {
    sessionCookieName,
    loggedInCookieName,
    secure: secureCookies,
  };

  async function handleDeleteAccount(request: Request, env: D1AuthEnv): Promise<Response> {
    if (!checkSameOriginCsrf(request)) {
      return jsonResponse({ error: "forbidden" }, 403, NO_STORE_HEADERS);
    }
    if (
      await isRateLimited(env.AUTH_RATE_LIMIT, buildRateLimitKey(request, `${prefix}/account`), {
        failClosed: rateLimitFailClosed,
      })
    ) {
      return jsonResponse({ error: "rate-limit" }, 429, {
        ...NO_STORE_HEADERS,
        "Retry-After": "60",
      });
    }

    const now = getNow();
    const stepUp = await requireStepUp(request, env, {
      keyring: options.stepUpVerifyKeyring,
      maxAgeSeconds: stepUpMaxAgeSeconds,
      allowedMethods: options.allowedStepUpMethods,
      allowFreshSession: options.allowFreshSessionForStepUp,
      sessionCookieName,
      now,
    });
    if (!stepUp.ok) {
      return stepUp.response;
    }

    const result = await deleteMemberAccount(env.DB, stepUp.member.id, {
      reason: deletionSuppressionReason,
      now,
    });
    const clearCookies = buildClearSessionCookieHeaders(clearCookieOpts);
    if (!result.deleted) {
      return jsonWithCookies({ error: "not_found" }, 404, clearCookies);
    }

    return jsonWithCookies(
      {
        ok: true,
        deleted: true,
        suppressed: result.suppressed,
        sessions_revoked: result.sessionsRevoked,
        ai_grants_revoked: result.aiGrantsRevoked,
      },
      200,
      clearCookies,
    );
  }

  async function handleExportAccount(request: Request, env: D1AuthEnv): Promise<Response> {
    if (
      await isRateLimited(
        env.AUTH_RATE_LIMIT,
        buildRateLimitKey(request, `${prefix}/account/export`),
        { failClosed: rateLimitFailClosed },
      )
    ) {
      return jsonResponse({ error: "rate-limit" }, 429, {
        ...NO_STORE_HEADERS,
        "Retry-After": "60",
      });
    }

    const now = getNow();
    let memberId: string;
    if (options.requireStepUpForExport === true) {
      const stepUp = await requireStepUp(request, env, {
        keyring: options.stepUpVerifyKeyring,
        maxAgeSeconds: stepUpMaxAgeSeconds,
        allowedMethods: options.allowedStepUpMethods,
        allowFreshSession: options.allowFreshSessionForStepUp,
        sessionCookieName,
        now,
      });
      if (!stepUp.ok) return stepUp.response;
      memberId = stepUp.member.id;
    } else {
      const member = await readSessionMember(env.DB, request, {
        now,
        cookieName: sessionCookieName,
      });
      if (!member) {
        return jsonResponse({ error: "unauthorized" }, 401, NO_STORE_HEADERS);
      }
      memberId = member.id;
    }

    const exported = await exportMemberData(env.DB, memberId, { now });
    if (!exported) {
      return jsonResponse({ error: "not_found" }, 404, NO_STORE_HEADERS);
    }

    return jsonResponse(exported, 200, {
      ...NO_STORE_HEADERS,
      "Content-Disposition": 'attachment; filename="account-export.json"',
    });
  }

  return {
    handleDeleteAccount,
    handleExportAccount,
  };
}
