/**
 * Core Cloudflare D1 authentication store:
 * join, magic-link, PBKDF2-SHA256 + pepper password login, sessions,
 * single-use atomic tokens, password reset, and suppression-preserving deletion.
 *
 * Strictly scoped to core auth tables (`COMPATIBLE_D1_AUTH_TABLES`). Never
 * reads or joins isolated tenant tables (such as `founders_waitlist`).
 */

import { HOST_ONLY_COOKIES } from "../core/types.js";
import { DUMMY_PASSWORD_HASH, hashPassword, isValidPassword, verifyPassword } from "./password.js";
import {
  AUTH_TOKEN_TTL_SECONDS,
  DEFAULT_CONSENT_VERSION,
  generateOpaqueToken,
  isSafeHttpUrl,
  isValidEmail,
  normalizeEmail,
  readCookie,
  SESSION_TTL_SECONDS,
  sha256Hex,
  singleLine,
} from "./security.js";
import { hashEmailForSuppression, isEmailSuppressed } from "./suppression.js";
import type {
  AuthTokenPurpose,
  D1LikeDatabase,
  JoinMemberInput,
  JoinMemberResult,
  MemberRow,
  SafeMember,
  SessionMember,
} from "./types.js";

const SOURCE_CHANNEL_PATTERN = /[^a-z0-9_-]/gi;
const QUEST_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
export const MAX_JOIN_QUESTS = 32;

export function toSafeMember(row: MemberRow): SafeMember {
  return {
    id: row.id,
    email: row.email,
    display_name: row.display_name,
    company: row.company,
    role: row.role,
    region: row.region,
    bio: row.bio,
    website_url: row.website_url,
    linkedin_url: row.linkedin_url,
    email_verified: row.email_verified_at !== null,
    email_verified_at: row.email_verified_at,
    has_password: row.password_hash !== null,
    created_at: row.created_at,
    last_login_at: row.last_login_at,
  };
}

export async function createMemberSession(
  db: D1LikeDatabase,
  memberId: string,
  now: Date = new Date(),
  ttlSeconds: number = SESSION_TTL_SECONDS,
): Promise<{ token: string; tokenHash: string; expiresAt: string }> {
  const token = generateOpaqueToken(32);
  const tokenHash = await sha256Hex(token);
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  await db
    .prepare(
      "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(tokenHash, memberId, nowIso, expiresAt, nowIso)
    .run();
  return { token, tokenHash, expiresAt };
}

export async function readSessionMember(
  db: D1LikeDatabase,
  request: Request,
  options?: { now?: Date | undefined; cookieName?: string | undefined },
): Promise<SessionMember | null> {
  const cookieName = options?.cookieName ?? HOST_ONLY_COOKIES.session;
  const rawToken = readCookie(request, cookieName);
  if (!rawToken || rawToken.length < 16 || rawToken.length > 256) return null;
  const tokenHash = await sha256Hex(rawToken);
  const nowIso = (options?.now ?? new Date()).toISOString();
  const row = await db
    .prepare(
      `SELECT m.*, s.token_hash AS token_hash, s.created_at AS session_created_at, s.expires_at AS session_expires_at
       FROM member_sessions s
       INNER JOIN community_members m ON m.id = s.member_id
       WHERE s.token_hash = ? AND s.expires_at > ?`,
    )
    .bind(tokenHash, nowIso)
    .first<SessionMember>();
  return row ?? null;
}

export async function revokeMemberSession(db: D1LikeDatabase, tokenHash: string): Promise<number> {
  const res = await db
    .prepare("DELETE FROM member_sessions WHERE token_hash = ?")
    .bind(tokenHash)
    .run();
  return res.meta.changes ?? 0;
}

export async function revokeAllMemberSessions(db: D1LikeDatabase, memberId: string): Promise<number> {
  const res = await db
    .prepare("DELETE FROM member_sessions WHERE member_id = ?")
    .bind(memberId)
    .run();
  return res.meta.changes ?? 0;
}

export async function purgeExpiredMemberSessions(
  db: D1LikeDatabase,
  now: Date = new Date(),
): Promise<number> {
  const res = await db
    .prepare("DELETE FROM member_sessions WHERE expires_at <= ?")
    .bind(now.toISOString())
    .run();
  return res.meta.changes ?? 0;
}

export async function createAuthToken(
  db: D1LikeDatabase,
  memberId: string,
  purpose: AuthTokenPurpose,
  ttlSeconds: number = AUTH_TOKEN_TTL_SECONDS,
  now: Date = new Date(),
): Promise<{ token: string; tokenHash: string; expiresAt: string }> {
  const token = generateOpaqueToken(32);
  const tokenHash = await sha256Hex(token);
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  await db
    .prepare(
      "INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(tokenHash, memberId, purpose, expiresAt, nowIso)
    .run();
  return { token, tokenHash, expiresAt };
}

/**
 * Atomically consumes an unexpired, unused token matching the given purpose.
 */
export async function consumeAuthToken(
  db: D1LikeDatabase,
  rawToken: string,
  purpose: AuthTokenPurpose,
  now: Date = new Date(),
): Promise<{ memberId: string } | null> {
  if (!rawToken || rawToken.length < 16 || rawToken.length > 256) return null;
  const tokenHash = await sha256Hex(rawToken);
  const nowIso = now.toISOString();
  const row = await db
    .prepare(
      `UPDATE member_auth_tokens
       SET consumed_at = ?
       WHERE token_hash = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?
       RETURNING member_id`,
    )
    .bind(nowIso, tokenHash, purpose, nowIso)
    .first<{ member_id: string }>();
  if (!row) return null;
  return { memberId: row.member_id };
}

function sanitizeOptionalText(value: string | null | undefined, maxLen: number): string | null {
  if (!value) return null;
  const cleaned = singleLine(value).slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function sanitizeOptionalUrl(value: string | null | undefined): string | null {
  if (!value) return null;
  const cleaned = singleLine(value);
  return isSafeHttpUrl(cleaned) ? cleaned : null;
}

/**
 * Creates a new member account with suppression awareness, source attribution,
 * initial preferences, and optional quest progress. Never overwrites an
 * existing account (returns `{ created: false, neutral: true }`).
 */
export async function joinMember(
  db: D1LikeDatabase,
  input: JoinMemberInput,
  options?: {
    pepper?: string | undefined;
    now?: Date | undefined;
    tokenTtlSeconds?: number | undefined;
    consentVersion?: string | undefined;
  },
): Promise<JoinMemberResult> {
  const email = normalizeEmail(input.email);
  if (!isValidEmail(email)) {
    throw new Error("Invalid email address");
  }

  const hasPassword = typeof input.password === "string" && input.password.length > 0;
  if (hasPassword) {
    if (!isValidPassword(input.password)) {
      throw new Error("Password length out of allowed range");
    }
    if (!options?.pepper) {
      throw new Error("PASSWORD_PEPPER is required when joining with a password");
    }
  }

  const existing = await db
    .prepare("SELECT id FROM community_members WHERE email = ?")
    .bind(email)
    .first<{ id: string }>();
  if (existing) {
    if (hasPassword && options?.pepper) {
      await verifyPassword(input.password as string, DUMMY_PASSWORD_HASH, options.pepper);
    }
    return { created: false, neutral: true };
  }

  let passwordHash: string | null = null;
  if (hasPassword && options?.pepper) {
    passwordHash = await hashPassword(input.password as string, options.pepper);
  }

  const now = options?.now ?? new Date();
  const nowIso = now.toISOString();
  const suppressed = await isEmailSuppressed(db, email);
  const newsletterOptIn = input.newsletterOptIn === true && !suppressed;
  const syncStatus = suppressed ? "suppressed" : "pending";

  const displayName = sanitizeOptionalText(input.displayName, 120);
  const company = sanitizeOptionalText(input.company, 120);
  const role = sanitizeOptionalText(input.role, 80);
  const region = sanitizeOptionalText(input.region, 80);
  const websiteUrl = sanitizeOptionalUrl(input.websiteUrl);
  const linkedinUrl = sanitizeOptionalUrl(input.linkedinUrl);

  const consentTermsAt = input.consentTerms === true ? nowIso : null;
  const consentPrivacyAt = input.consentPrivacy === true ? nowIso : null;
  const consentVersion =
    consentTermsAt || consentPrivacyAt
      ? (input.consentVersion ?? DEFAULT_CONSENT_VERSION)
      : null;

  const sourceChannel = input.sourceChannel
    ? singleLine(input.sourceChannel)
        .replace(SOURCE_CHANNEL_PATTERN, "_")
        .toLowerCase()
        .slice(0, 64) || "community_join"
    : "community_join";
  const sourceDetail = sanitizeOptionalText(input.sourceDetail, 120);

  const memberId = crypto.randomUUID();
  const questIds = [
    ...new Set(
      (input.completedQuests ?? []).filter((q) => QUEST_ID_PATTERN.test(q)),
    ),
  ].slice(0, MAX_JOIN_QUESTS);

  try {
    await db.batch([
      db
        .prepare(
          `INSERT INTO community_members
             (id, email, password_hash, display_name, company, role, region, website_url, linkedin_url,
              consent_terms_at, consent_privacy_at, consent_version, resend_sync_status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          memberId,
          email,
          passwordHash,
          displayName,
          company,
          role,
          region,
          websiteUrl,
          linkedinUrl,
          consentTermsAt,
          consentPrivacyAt,
          consentVersion,
          syncStatus,
          nowIso,
          nowIso,
        ),
      db
        .prepare(
          `INSERT INTO member_preferences
             (member_id, newsletter_opt_in, product_updates_opt_in, events_opt_in, profile_visibility, updated_at)
           VALUES (?, ?, 0, 0, 'private', ?)`,
        )
        .bind(memberId, newsletterOptIn ? 1 : 0, nowIso),
      db
        .prepare(
          `INSERT OR IGNORE INTO member_sources (member_id, source_channel, source_detail, recorded_at)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(memberId, sourceChannel, sourceDetail, nowIso),
      ...questIds.map((questId) =>
        db
          .prepare(
            `INSERT OR IGNORE INTO member_quests (member_id, quest_id, completed_at)
             VALUES (?, ?, ?)`,
          )
          .bind(memberId, questId, nowIso),
      ),
    ]);
  } catch (err) {
    if (/UNIQUE constraint/i.test(err instanceof Error ? err.message : String(err))) {
      return { created: false, neutral: true };
    }
    throw err;
  }

  const tokenPurpose: "verify_email" | "magic_login" = hasPassword ? "verify_email" : "magic_login";
  const createdToken = await createAuthToken(
    db,
    memberId,
    tokenPurpose,
    options?.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS,
    now,
  );

  return {
    created: true,
    neutral: false,
    memberId,
    email,
    displayName,
    suppressed,
    newsletterOptIn,
    tokenPurpose,
    token: createdToken.token,
    tokenExpiresAt: createdToken.expiresAt,
  };
}

/**
 * Prepares a single-use magic-link token if an account exists for `email`.
 * Callers must return a neutral response regardless of `issued`.
 */
export async function requestMagicLink(
  db: D1LikeDatabase,
  email: string,
  options?: { now?: Date | undefined; tokenTtlSeconds?: number | undefined },
): Promise<
  | { issued: true; memberId: string; email: string; displayName: string | null; token: string; expiresAt: string }
  | { issued: false }
> {
  const normalized = normalizeEmail(email);
  if (!isValidEmail(normalized)) return { issued: false };

  const member = await db
    .prepare("SELECT id, display_name FROM community_members WHERE email = ?")
    .bind(normalized)
    .first<{ id: string; display_name: string | null }>();
  if (!member) return { issued: false };

  const created = await createAuthToken(
    db,
    member.id,
    "magic_login",
    options?.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS,
    options?.now ?? new Date(),
  );
  return {
    issued: true,
    memberId: member.id,
    email: normalized,
    displayName: member.display_name,
    token: created.token,
    expiresAt: created.expiresAt,
  };
}

/**
 * Authenticates a member by password using exact 100,000-iteration PBKDF2-SHA256
 * with `PASSWORD_PEPPER`. Equalizes timing on missing/passwordless accounts and
 * guards session creation on the exact verified `password_hash` to block races
 * with concurrent password resets.
 */
export async function authenticateWithPassword(
  db: D1LikeDatabase,
  email: string,
  password: string,
  pepper: string,
  options?: { now?: Date | undefined; sessionTtlSeconds?: number | undefined },
): Promise<
  | { ok: true; member: SafeMember; sessionToken: string; sessionExpiresAt: string }
  | { ok: false; code: "invalid_credentials" }
> {
  const normalized = normalizeEmail(email);
  if (!isValidEmail(normalized) || !pepper || typeof password !== "string" || password.length === 0) {
    return { ok: false, code: "invalid_credentials" };
  }

  const member = await db
    .prepare("SELECT * FROM community_members WHERE email = ?")
    .bind(normalized)
    .first<MemberRow>();
  if (!member || !member.password_hash || member.email_verified_at === null) {
    await verifyPassword(password, DUMMY_PASSWORD_HASH, pepper);
    return { ok: false, code: "invalid_credentials" };
  }

  const valid = await verifyPassword(password, member.password_hash, pepper);
  if (!valid) {
    return { ok: false, code: "invalid_credentials" };
  }

  const now = options?.now ?? new Date();
  const nowIso = now.toISOString();
  const sessionToken = generateOpaqueToken(32);
  const tokenHash = await sha256Hex(sessionToken);
  const sessionExpiresAt = new Date(
    now.getTime() + (options?.sessionTtlSeconds ?? SESSION_TTL_SECONDS) * 1000,
  ).toISOString();

  const insert = await db
    .prepare(
      `INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at)
       SELECT ?, id, ?, ?, ? FROM community_members
       WHERE id = ? AND password_hash = ? AND email_verified_at IS NOT NULL`,
    )
    .bind(tokenHash, nowIso, sessionExpiresAt, nowIso, member.id, member.password_hash)
    .run();
  if ((insert.meta.changes ?? 0) === 0) {
    return { ok: false, code: "invalid_credentials" };
  }

  await db
    .prepare("UPDATE community_members SET last_login_at = ?, updated_at = ? WHERE id = ?")
    .bind(nowIso, nowIso, member.id)
    .run();

  return {
    ok: true,
    member: toSafeMember({ ...member, last_login_at: nowIso, updated_at: nowIso }),
    sessionToken,
    sessionExpiresAt,
  };
}

/**
 * Redeems a single-use `verify_email` or `magic_login` token, marks the email
 * verified, updates `last_login_at`, and issues a fresh session token.
 */
export async function verifyAuthTokenAndCreateSession(
  db: D1LikeDatabase,
  rawToken: string,
  options?: {
    purpose?: "verify_email" | "magic_login" | undefined;
    now?: Date | undefined;
    sessionTtlSeconds?: number | undefined;
  },
): Promise<
  | {
      ok: true;
      purpose: "verify_email" | "magic_login";
      member: SafeMember;
      sessionToken: string;
      sessionExpiresAt: string;
    }
  | { ok: false; code: "invalid_token" }
> {
  const rawTokenOk = Boolean(rawToken && rawToken.length >= 16 && rawToken.length <= 256);
  if (!rawTokenOk) {
    return { ok: false, code: "invalid_token" };
  }
  const now = options?.now ?? new Date();
  const nowIso = now.toISOString();
  const tokenHash = await sha256Hex(rawToken);
  const sessionToken = generateOpaqueToken(32);
  const sessionTokenHash = await sha256Hex(sessionToken);
  const sessionExpiresAt = new Date(
    now.getTime() + (options?.sessionTtlSeconds ?? SESSION_TTL_SECONDS) * 1000,
  ).toISOString();
  const [p1, p2]: readonly ["verify_email" | "magic_login", "verify_email" | "magic_login"] =
    options?.purpose ? [options.purpose, options.purpose] : ["verify_email", "magic_login"];

  // Single atomic batch: every mutation is gated on the unconsumed, unexpired token,
  // and token consumption runs last so concurrent resets and replays fail closed.
  const results = await db.batch([
    db
      .prepare(
        `DELETE FROM member_sessions
         WHERE member_id IN (
           SELECT t.member_id
           FROM member_auth_tokens t
           INNER JOIN community_members m ON m.id = t.member_id
           WHERE t.token_hash = ?
             AND t.purpose IN (?, ?)
             AND t.consumed_at IS NULL
             AND t.expires_at > ?
             AND m.email_verified_at IS NULL
         )`,
      )
      .bind(tokenHash, p1, p2, nowIso),
    db
      .prepare(
        `DELETE FROM member_oauth_identities
         WHERE email_verified = 0
           AND member_id IN (
             SELECT t.member_id
             FROM member_auth_tokens t
             INNER JOIN community_members m ON m.id = t.member_id
             WHERE t.token_hash = ?
               AND t.purpose = 'magic_login'
               AND t.purpose IN (?, ?)
               AND t.consumed_at IS NULL
               AND t.expires_at > ?
               AND m.email_verified_at IS NULL
           )`,
      )
      .bind(tokenHash, p1, p2, nowIso),
    db
      .prepare(
        `DELETE FROM member_auth_tokens
         WHERE purpose = 'verify_email'
           AND consumed_at IS NULL
           AND token_hash != ?
           AND member_id IN (
             SELECT t.member_id
             FROM member_auth_tokens t
             INNER JOIN community_members m ON m.id = t.member_id
             WHERE t.token_hash = ?
               AND t.purpose = 'magic_login'
               AND t.purpose IN (?, ?)
               AND t.consumed_at IS NULL
               AND t.expires_at > ?
               AND m.email_verified_at IS NULL
           )`,
      )
      .bind(tokenHash, tokenHash, p1, p2, nowIso),
    db
      .prepare(
        `UPDATE community_members
         SET password_hash = CASE
               WHEN email_verified_at IS NULL AND EXISTS (
                 SELECT 1 FROM member_auth_tokens t
                 WHERE t.token_hash = ?
                   AND t.member_id = community_members.id
                   AND t.purpose = 'magic_login'
                   AND t.purpose IN (?, ?)
                   AND t.consumed_at IS NULL
                   AND t.expires_at > ?
               ) THEN NULL
               ELSE password_hash
             END,
             email_verified_at = COALESCE(email_verified_at, ?),
             last_login_at = ?,
             updated_at = ?
         WHERE id IN (
           SELECT member_id FROM member_auth_tokens
           WHERE token_hash = ?
             AND purpose IN (?, ?)
             AND consumed_at IS NULL
             AND expires_at > ?
         )
         RETURNING *`,
      )
      .bind(tokenHash, p1, p2, nowIso, nowIso, nowIso, nowIso, tokenHash, p1, p2, nowIso),
    db
      .prepare(
        `INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at)
         SELECT ?, t.member_id, ?, ?, ?
         FROM member_auth_tokens t
         INNER JOIN community_members m ON m.id = t.member_id
         WHERE t.token_hash = ?
           AND t.purpose IN (?, ?)
           AND t.consumed_at IS NULL
           AND t.expires_at > ?`,
      )
      .bind(sessionTokenHash, nowIso, sessionExpiresAt, nowIso, tokenHash, p1, p2, nowIso),
    db
      .prepare(
        `UPDATE member_auth_tokens
         SET consumed_at = ?
         WHERE token_hash = ?
           AND purpose IN (?, ?)
           AND consumed_at IS NULL
           AND expires_at > ?
         RETURNING member_id, purpose`,
      )
      .bind(nowIso, tokenHash, p1, p2, nowIso),
  ]);

  const member = (results[3]?.results?.[0] as MemberRow | undefined) ?? null;
  const sessionInserted = (results[4]?.meta.changes ?? 0) > 0;
  const consumedRow =
    (results[5]?.results?.[0] as { member_id: string; purpose: "verify_email" | "magic_login" } | undefined) ??
    null;
  if (!member || !sessionInserted || !consumedRow) {
    return { ok: false, code: "invalid_token" };
  }

  return {
    ok: true,
    purpose: consumedRow.purpose,
    member: toSafeMember(member),
    sessionToken,
    sessionExpiresAt,
  };
}

/**
 * Prepares a single-use `password_reset` token if an account exists for `email`.
 */
export async function requestPasswordReset(
  db: D1LikeDatabase,
  email: string,
  options?: { now?: Date | undefined; tokenTtlSeconds?: number | undefined },
): Promise<
  | { issued: true; memberId: string; email: string; displayName: string | null; token: string; expiresAt: string }
  | { issued: false }
> {
  const normalized = normalizeEmail(email);
  if (!isValidEmail(normalized)) return { issued: false };

  const member = await db
    .prepare("SELECT id, display_name FROM community_members WHERE email = ?")
    .bind(normalized)
    .first<{ id: string; display_name: string | null }>();
  if (!member) return { issued: false };

  const created = await createAuthToken(
    db,
    member.id,
    "password_reset",
    options?.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS,
    options?.now ?? new Date(),
  );
  return {
    issued: true,
    memberId: member.id,
    email: normalized,
    displayName: member.display_name,
    token: created.token,
    expiresAt: created.expiresAt,
  };
}

/**
 * Consumes a `password_reset` token atomically, sets the new peppered PBKDF2
 * hash, clears all unconsumed tokens, and revokes every active session.
 */
export async function confirmPasswordReset(
  db: D1LikeDatabase,
  rawToken: string,
  newPassword: string,
  pepper: string,
  options?: { now?: Date | undefined },
): Promise<
  | { ok: true; memberId: string; sessionsRevoked: number }
  | { ok: false; code: "invalid_token" | "invalid_password" }
> {
  if (!isValidPassword(newPassword)) {
    return { ok: false, code: "invalid_password" };
  }
  if (!pepper) {
    throw new Error("PASSWORD_PEPPER is required");
  }
  if (!rawToken || rawToken.length < 16 || rawToken.length > 256) {
    return { ok: false, code: "invalid_token" };
  }
  const now = options?.now ?? new Date();
  const nowIso = now.toISOString();
  // Hash and digest BEFORE touching D1 so a pepper/crypto error never burns the token.
  const passwordHash = await hashPassword(newPassword, pepper);
  const tokenHash = await sha256Hex(rawToken);

  // Single atomic batch: every mutation is gated on the unconsumed, unexpired token,
  // and token consumption runs last so concurrent resets fail closed without overwrites.
  const results = await db.batch([
    db
      .prepare(
        `DELETE FROM member_oauth_identities
         WHERE email_verified = 0
           AND member_id IN (
             SELECT m.id
             FROM community_members m
             INNER JOIN member_auth_tokens t ON t.member_id = m.id
             WHERE t.token_hash = ?
               AND t.purpose = 'password_reset'
               AND t.consumed_at IS NULL
               AND t.expires_at > ?
               AND m.email_verified_at IS NULL
           )`,
      )
      .bind(tokenHash, nowIso),
    db
      .prepare(
        `UPDATE community_members
         SET password_hash = ?,
             email_verified_at = COALESCE(email_verified_at, ?),
             updated_at = ?
         WHERE id IN (
           SELECT member_id FROM member_auth_tokens
           WHERE token_hash = ?
             AND purpose = 'password_reset'
             AND consumed_at IS NULL
             AND expires_at > ?
         )`,
      )
      .bind(passwordHash, nowIso, nowIso, tokenHash, nowIso),
    db
      .prepare(
        `DELETE FROM member_sessions
         WHERE member_id IN (
           SELECT member_id FROM member_auth_tokens
           WHERE token_hash = ?
             AND purpose = 'password_reset'
             AND consumed_at IS NULL
             AND expires_at > ?
         )`,
      )
      .bind(tokenHash, nowIso),
    db
      .prepare(
        `DELETE FROM member_auth_tokens
         WHERE token_hash != ?
           AND consumed_at IS NULL
           AND member_id IN (
             SELECT member_id FROM member_auth_tokens
             WHERE token_hash = ?
               AND purpose = 'password_reset'
               AND consumed_at IS NULL
               AND expires_at > ?
           )`,
      )
      .bind(tokenHash, tokenHash, nowIso),
    db
      .prepare(
        `UPDATE member_auth_tokens
         SET consumed_at = ?
         WHERE token_hash = ?
           AND purpose = 'password_reset'
           AND consumed_at IS NULL
           AND expires_at > ?
         RETURNING member_id`,
      )
      .bind(nowIso, tokenHash, nowIso),
  ]);

  const updatedMember = (results[1]?.meta.changes ?? 0) > 0;
  const consumedRow = (results[4]?.results?.[0] as { member_id: string } | undefined) ?? null;
  if (!updatedMember || !consumedRow) {
    return { ok: false, code: "invalid_token" };
  }

  const sessionsRevoked = results[2]?.meta.changes ?? 0;
  return { ok: true, memberId: consumedRow.member_id, sessionsRevoked };
}

/**
 * Deletes a member row while preserving their opt-out suppression hash in the
 * append-only `email_suppressions` ledger.
 */
export async function deleteMemberPreservingSuppression(
  db: D1LikeDatabase,
  memberId: string,
  options?: { reason?: string | undefined; now?: Date | undefined },
): Promise<{ deleted: boolean; suppressed: boolean }> {
  const member = await db
    .prepare("SELECT email FROM community_members WHERE id = ?")
    .bind(memberId)
    .first<{ email: string }>();
  if (!member) {
    return { deleted: false, suppressed: false };
  }
  const emailHash = await hashEmailForSuppression(member.email);
  const safeReason = singleLine(options?.reason ?? "account_deleted").slice(0, 64) || "account_deleted";
  const nowIso = (options?.now ?? new Date()).toISOString();

  const results = await db.batch([
    db
      .prepare(
        "INSERT OR IGNORE INTO email_suppressions (email_sha256, reason, created_at) VALUES (?, ?, ?)",
      )
      .bind(emailHash, safeReason, nowIso),
    db.prepare("DELETE FROM community_members WHERE id = ?").bind(memberId),
  ]);

  const suppressed = (results[0]?.meta.changes ?? 0) > 0;
  const deleted = (results[1]?.meta.changes ?? 0) > 0;
  return { deleted, suppressed };
}
