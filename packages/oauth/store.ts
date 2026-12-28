/**
 * Cloudflare D1 persistence for external OAuth 2.0 / OIDC sign-in identities
 * (`member_oauth_identities`).
 *
 * Security invariants:
 * - Never stores third-party OAuth access tokens, refresh tokens, or secrets.
 * - Pre-hijacking guard: never auto-links an OAuth identity onto an existing
 *   account whose email is unverified (`email_verified_at IS NULL`).
 * - Unverified/missing provider emails defer through `needs_completion`.
 * - Atomic SQL lockout guard blocks unlinking the last remaining sign-in factor.
 * - Strictly excludes `founders_waitlist`.
 */

import { resolveAiClientId } from "../ai-connectors/registry.js";
import {
  AUTH_TOKEN_TTL_SECONDS,
  createAuthToken,
  createMemberSession,
  DEFAULT_CONSENT_VERSION,
  generateOpaqueToken,
  isEmailSuppressed,
  isValidEmail,
  normalizeEmail,
  SESSION_TTL_SECONDS,
  sha256Hex,
  singleLine,
  toSafeMember,
  type D1LikeDatabase,
  type MemberRow,
  type SafeMember,
} from "../cloudflare-d1/index.js";

export const DEFAULT_VERIFY_RESEND_COOLDOWN_SECONDS = 300;
import type { OAuthProviderId } from "./catalog.js";
import type { OAuthProfile } from "./engine.js";

export type OAuthIntent = "login" | "signup" | "link";

export interface MemberOAuthIdentityRow {
  id: string;
  member_id: string;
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

export async function findOAuthIdentity(
  db: D1LikeDatabase,
  provider: string,
  subject: string,
): Promise<MemberOAuthIdentityRow | null> {
  return await db
    .prepare("SELECT * FROM member_oauth_identities WHERE provider = ? AND provider_subject = ?")
    .bind(provider, subject)
    .first<MemberOAuthIdentityRow>();
}

export async function listMemberOAuthIdentities(
  db: D1LikeDatabase,
  memberId: string,
): Promise<MemberOAuthIdentityRow[]> {
  const res = await db
    .prepare(
      "SELECT * FROM member_oauth_identities WHERE member_id = ? ORDER BY created_at DESC",
    )
    .bind(memberId)
    .all<MemberOAuthIdentityRow>();
  return res.results ?? [];
}

export type ResolveOAuthCallbackResult =
  | {
      outcome: "authenticated";
      memberId: string;
      createdMember: boolean;
      autoLinked: boolean;
      sessionToken: string;
      sessionExpiresAt: string;
    }
  | {
      outcome: "linked";
      memberId: string;
      identityId: string;
    }
  | {
      outcome: "needs_completion";
    }
  | {
      outcome: "error";
      code:
        | "already_linked"
        | "session_required"
        | "verify_existing_account"
        | "exchange_failed";
      pendingResendCandidate?:
        | { memberId: string; email: string; displayName: string | null }
        | undefined;
    };

export async function resolveOAuthCallbackIdentity(
  db: D1LikeDatabase,
  input: {
    profile: OAuthProfile;
    intent: OAuthIntent;
    linkMemberId?: string | null | undefined;
    aiClientId?: string | null | undefined;
    consentTerms?: boolean | undefined;
    consentPrivacy?: boolean | undefined;
    consentVersion?: string | undefined;
    sessionTtlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<ResolveOAuthCallbackResult> {
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const consentTermsAt = input.consentTerms === true ? nowIso : null;
  const consentPrivacyAt = input.consentPrivacy === true ? nowIso : null;
  const consentVersion =
    consentTermsAt || consentPrivacyAt
      ? (input.consentVersion ?? DEFAULT_CONSENT_VERSION)
      : null;
  const sessionTtl = input.sessionTtlSeconds ?? SESSION_TTL_SECONDS;
  const aiClient = resolveAiClientId(input.aiClientId);
  const { profile, intent } = input;

  // 1. Existing identity link for (provider, provider_subject).
  const existingLink = await findOAuthIdentity(db, profile.provider, profile.subject);
  if (existingLink) {
    if (intent === "link") {
      if (existingLink.member_id !== input.linkMemberId) {
        return { outcome: "error", code: "already_linked" };
      }
      await db
        .prepare(
          `UPDATE member_oauth_identities
           SET provider_username = COALESCE(?, provider_username),
               provider_email = COALESCE(?, provider_email),
               email_verified = ?,
               ai_client_id = COALESCE(?, ai_client_id),
               updated_at = ?,
               last_used_at = ?
           WHERE id = ?`,
        )
        .bind(
          profile.username,
          profile.email,
          profile.emailVerified ? 1 : 0,
          aiClient,
          nowIso,
          nowIso,
          existingLink.id,
        )
        .run();
      return { outcome: "linked", memberId: existingLink.member_id, identityId: existingLink.id };
    }

    const linkedMember = await db
      .prepare("SELECT id, email, display_name, email_verified_at FROM community_members WHERE id = ?")
      .bind(existingLink.member_id)
      .first<{
        id: string;
        email: string;
        display_name: string | null;
        email_verified_at: string | null;
      }>();
    if (!linkedMember) {
      return { outcome: "error", code: "verify_existing_account" };
    }
    if (linkedMember.email_verified_at === null) {
      if (existingLink.email_verified === 0) {
        return {
          outcome: "error",
          code: "verify_existing_account",
          pendingResendCandidate: {
            memberId: linkedMember.id,
            email: linkedMember.email,
            displayName: linkedMember.display_name,
          },
        };
      }
      return { outcome: "error", code: "verify_existing_account" };
    }

    await db.batch([
      db
        .prepare(
          `UPDATE member_oauth_identities
           SET provider_username = COALESCE(?, provider_username),
               provider_email = COALESCE(?, provider_email),
               email_verified = ?,
               ai_client_id = COALESCE(?, ai_client_id),
               updated_at = ?,
               last_used_at = ?
           WHERE id = ?`,
        )
        .bind(
          profile.username,
          profile.email,
          profile.emailVerified ? 1 : 0,
          aiClient,
          nowIso,
          nowIso,
          existingLink.id,
        ),
      db
        .prepare("UPDATE community_members SET last_login_at = ?, updated_at = ? WHERE id = ?")
        .bind(nowIso, nowIso, existingLink.member_id),
    ]);

    const session = await createMemberSession(db, existingLink.member_id, now, sessionTtl);
    return {
      outcome: "authenticated",
      memberId: existingLink.member_id,
      createdMember: false,
      autoLinked: false,
      sessionToken: session.token,
      sessionExpiresAt: session.expiresAt,
    };
  }

  // 2. Explicit account linking flow for an already signed-in member.
  if (intent === "link") {
    if (!input.linkMemberId) {
      return { outcome: "error", code: "session_required" };
    }
    const targetMember = await db
      .prepare("SELECT id FROM community_members WHERE id = ?")
      .bind(input.linkMemberId)
      .first<{ id: string }>();
    if (!targetMember) {
      return { outcome: "error", code: "session_required" };
    }

    const identityId = crypto.randomUUID();
    try {
      await db.batch([
        db
          .prepare(
            `INSERT INTO member_oauth_identities
               (id, member_id, provider, provider_subject, provider_username, provider_email, email_verified, ai_client_id, created_at, updated_at, last_used_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            identityId,
            targetMember.id,
            profile.provider,
            profile.subject,
            profile.username,
            profile.email,
            profile.emailVerified ? 1 : 0,
            aiClient,
            nowIso,
            nowIso,
            nowIso,
          ),
        db
          .prepare(
            "INSERT OR IGNORE INTO member_sources (member_id, source_channel, source_detail, recorded_at) VALUES (?, ?, ?, ?)",
          )
          .bind(targetMember.id, `oauth_${profile.provider}`, aiClient, nowIso),
      ]);
    } catch (err) {
      if (/UNIQUE constraint/i.test(err instanceof Error ? err.message : String(err))) {
        return { outcome: "error", code: "already_linked" };
      }
      return { outcome: "error", code: "exchange_failed" };
    }
    return { outcome: "linked", memberId: targetMember.id, identityId };
  }

  // 3. Verified email: safe auto-link or new member creation.
  if (profile.email && profile.emailVerified) {
    const email = normalizeEmail(profile.email);
    const existingMember = await db
      .prepare(
        "SELECT id, password_hash, email_verified_at FROM community_members WHERE email = ?",
      )
      .bind(email)
      .first<{ id: string; password_hash: string | null; email_verified_at: string | null }>();

    if (existingMember) {
      // Pre-hijacking defense: NEVER silently auto-link onto an unverified account.
      if (existingMember.email_verified_at === null) {
        return { outcome: "error", code: "verify_existing_account" };
      }

      const identityId = crypto.randomUUID();
      try {
        await db.batch([
          db
            .prepare(
              `INSERT INTO member_oauth_identities
                 (id, member_id, provider, provider_subject, provider_username, provider_email, email_verified, ai_client_id, created_at, updated_at, last_used_at)
               VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
            )
            .bind(
              identityId,
              existingMember.id,
              profile.provider,
              profile.subject,
              profile.username,
              email,
              aiClient,
              nowIso,
              nowIso,
              nowIso,
            ),
          db
            .prepare(
              "UPDATE community_members SET email_verified_at = COALESCE(email_verified_at, ?), last_login_at = ?, updated_at = ? WHERE id = ?",
            )
            .bind(nowIso, nowIso, nowIso, existingMember.id),
          db
            .prepare(
              "INSERT OR IGNORE INTO member_sources (member_id, source_channel, source_detail, recorded_at) VALUES (?, ?, ?, ?)",
            )
            .bind(existingMember.id, `oauth_${profile.provider}`, aiClient, nowIso),
        ]);
      } catch (err) {
        if (/UNIQUE constraint/i.test(err instanceof Error ? err.message : String(err))) {
          return { outcome: "error", code: "already_linked" };
        }
        return { outcome: "error", code: "exchange_failed" };
      }

      const session = await createMemberSession(db, existingMember.id, now, sessionTtl);
      return {
        outcome: "authenticated",
        memberId: existingMember.id,
        createdMember: false,
        autoLinked: true,
        sessionToken: session.token,
        sessionExpiresAt: session.expiresAt,
      };
    }

    const suppressed = await isEmailSuppressed(db, email);
    const memberId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const syncStatus = suppressed ? "suppressed" : "pending";

    try {
      await db.batch([
        db
          .prepare(
            `INSERT INTO community_members
               (id, email, password_hash, display_name, email_verified_at, consent_terms_at, consent_privacy_at, consent_version, resend_sync_status, created_at, updated_at, last_login_at)
             VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            memberId,
            email,
            profile.displayName,
            nowIso,
            consentTermsAt,
            consentPrivacyAt,
            consentVersion,
            syncStatus,
            nowIso,
            nowIso,
            nowIso,
          ),
        db
          .prepare(
            `INSERT INTO member_preferences
               (member_id, newsletter_opt_in, product_updates_opt_in, events_opt_in, profile_visibility, updated_at)
             VALUES (?, 0, 0, 0, 'private', ?)`,
          )
          .bind(memberId, nowIso),
        db
          .prepare(
            "INSERT OR IGNORE INTO member_sources (member_id, source_channel, source_detail, recorded_at) VALUES (?, ?, ?, ?)",
          )
          .bind(memberId, `oauth_${profile.provider}`, aiClient, nowIso),
        db
          .prepare(
            `INSERT INTO member_oauth_identities
               (id, member_id, provider, provider_subject, provider_username, provider_email, email_verified, ai_client_id, created_at, updated_at, last_used_at)
             VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
          )
          .bind(
            identityId,
            memberId,
            profile.provider,
            profile.subject,
            profile.username,
            email,
            aiClient,
            nowIso,
            nowIso,
            nowIso,
          ),
      ]);
    } catch {
      return { outcome: "error", code: "exchange_failed" };
    }

    const session = await createMemberSession(db, memberId, now, sessionTtl);
    return {
      outcome: "authenticated",
      memberId,
      createdMember: true,
      autoLinked: false,
      sessionToken: session.token,
      sessionExpiresAt: session.expiresAt,
    };
  }

  // 4. Missing or unverified email: require explicit completion + verification.
  return { outcome: "needs_completion" };
}

export async function completePendingOAuthSignup(
  db: D1LikeDatabase,
  input: {
    provider: OAuthProviderId;
    subject: string;
    username: string | null;
    displayName: string | null;
    email: string;
    newsletterOptIn?: boolean | undefined;
    aiClientId?: string | null | undefined;
    consentVersion?: string | undefined;
    tokenTtlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      ok: true;
      member: SafeMember;
      aiClientId: string | null;
      suppressed: boolean;
      newsletterOptIn: boolean;
      verificationRequired: true;
      verifyToken: string;
      verifyExpiresAt: string;
    }
  | { ok: false; code: "invalid_email" | "conflict" }
> {
  const email = normalizeEmail(input.email);
  if (!isValidEmail(email)) {
    return { ok: false, code: "invalid_email" };
  }

  const existingEmail = await db
    .prepare("SELECT id FROM community_members WHERE email = ?")
    .bind(email)
    .first<{ id: string }>();
  if (existingEmail) {
    return { ok: false, code: "conflict" };
  }

  const existingLink = await findOAuthIdentity(db, input.provider, input.subject);
  if (existingLink) {
    return { ok: false, code: "conflict" };
  }

  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const consentVersion = input.consentVersion ?? DEFAULT_CONSENT_VERSION;
  const displayName = input.displayName ? singleLine(input.displayName).slice(0, 120) || null : null;
  const suppressed = await isEmailSuppressed(db, email);
  const newsletterOptIn = input.newsletterOptIn === true && !suppressed;
  const syncStatus = suppressed ? "suppressed" : "pending";
  const aiClientId = resolveAiClientId(input.aiClientId);
  const memberId = crypto.randomUUID();
  const identityId = crypto.randomUUID();

  try {
    await db.batch([
      db
        .prepare(
          `INSERT INTO community_members
             (id, email, password_hash, display_name, email_verified_at, consent_terms_at, consent_privacy_at, consent_version, resend_sync_status, created_at, updated_at, last_login_at)
           VALUES (?, ?, NULL, ?, NULL, ?, ?, ?, ?, ?, ?, NULL)`,
        )
        .bind(
          memberId,
          email,
          displayName,
          nowIso,
          nowIso,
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
          "INSERT OR IGNORE INTO member_sources (member_id, source_channel, source_detail, recorded_at) VALUES (?, ?, ?, ?)",
        )
        .bind(memberId, `oauth_${input.provider}`, aiClientId, nowIso),
      db
        .prepare(
          `INSERT INTO member_oauth_identities
             (id, member_id, provider, provider_subject, provider_username, provider_email, email_verified, ai_client_id, created_at, updated_at, last_used_at)
           VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
        )
        .bind(
          identityId,
          memberId,
          input.provider,
          input.subject,
          input.username,
          email,
          aiClientId,
          nowIso,
          nowIso,
          nowIso,
        ),
    ]);
  } catch (err) {
    if (/UNIQUE constraint/i.test(err instanceof Error ? err.message : String(err))) {
      return { ok: false, code: "conflict" };
    }
    throw err;
  }

  const verify = await createAuthToken(
    db,
    memberId,
    "verify_email",
    input.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS,
    now,
  );
  const row = await db
    .prepare("SELECT * FROM community_members WHERE id = ?")
    .bind(memberId)
    .first<MemberRow>();

  const safeMember: SafeMember = row
    ? toSafeMember(row)
    : {
        id: memberId,
        email,
        display_name: displayName,
        company: null,
        role: null,
        region: null,
        bio: null,
        website_url: null,
        linkedin_url: null,
        email_verified: false,
        email_verified_at: null,
        has_password: false,
        created_at: nowIso,
        last_login_at: null,
      };

  return {
    ok: true,
    member: safeMember,
    aiClientId,
    suppressed,
    newsletterOptIn,
    verificationRequired: true,
    verifyToken: verify.token,
    verifyExpiresAt: verify.expiresAt,
  };
}

/**
 * Conditionally issues a fresh `verify_email` token for an unverified pending
 * OAuth signup when a repeated callback proves control of the same
 * `(provider, provider_subject)` and no `verify_email` token was issued within
 * `cooldownSeconds`. Sends only to the email already stored on the account.
 */
export async function resendPendingOAuthVerification(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    provider: OAuthProviderId;
    subject: string;
    cooldownSeconds?: number | undefined;
    tokenTtlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | {
      resent: true;
      memberId: string;
      email: string;
      displayName: string | null;
      token: string;
      expiresAt: string;
    }
  | { resent: false }
> {
  const member = await db
    .prepare("SELECT id, email, display_name, email_verified_at FROM community_members WHERE id = ?")
    .bind(input.memberId)
    .first<{
      id: string;
      email: string;
      display_name: string | null;
      email_verified_at: string | null;
    }>();
  if (!member || member.email_verified_at !== null) {
    return { resent: false };
  }

  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const cooldownSeconds = input.cooldownSeconds ?? DEFAULT_VERIFY_RESEND_COOLDOWN_SECONDS;
  if (!Number.isInteger(cooldownSeconds) || cooldownSeconds < 0) {
    throw new Error("cooldownSeconds must be a non-negative integer");
  }
  const cutoffIso = new Date(now.getTime() - cooldownSeconds * 1000).toISOString();
  const tokenTtl = input.tokenTtlSeconds ?? AUTH_TOKEN_TTL_SECONDS;
  const expiresAt = new Date(now.getTime() + tokenTtl * 1000).toISOString();
  const token = generateOpaqueToken(32);
  const tokenHash = await sha256Hex(token);

  const results = await db.batch([
    db
      .prepare(
        `INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, created_at)
         SELECT ?, m.id, 'verify_email', ?, ?
         FROM community_members m
         INNER JOIN member_oauth_identities i ON i.member_id = m.id
         WHERE m.id = ?
           AND m.email_verified_at IS NULL
           AND i.provider = ?
           AND i.provider_subject = ?
           AND i.email_verified = 0
           AND NOT EXISTS (
             SELECT 1 FROM member_auth_tokens t
             WHERE t.member_id = m.id
               AND t.purpose = 'verify_email'
               AND t.created_at > ?
           )`,
      )
      .bind(
        tokenHash,
        expiresAt,
        nowIso,
        member.id,
        input.provider,
        input.subject,
        cutoffIso,
      ),
    db
      .prepare(
        `DELETE FROM member_auth_tokens
         WHERE member_id = ?
           AND purpose = 'verify_email'
           AND consumed_at IS NULL
           AND token_hash != ?
           AND EXISTS (
             SELECT 1 FROM member_auth_tokens
             WHERE token_hash = ? AND member_id = ?
           )`,
      )
      .bind(member.id, tokenHash, tokenHash, member.id),
  ]);

  if ((results[0]?.meta.changes ?? 0) === 0) {
    return { resent: false };
  }

  return {
    resent: true,
    memberId: member.id,
    email: member.email,
    displayName: member.display_name,
    token,
    expiresAt,
  };
}

/**
 * Unlinks an OAuth identity with an atomic SQL lockout guard so concurrent
 * unlink calls can never remove a member's last remaining sign-in method.
 */
export async function unlinkOAuthIdentity(
  db: D1LikeDatabase,
  memberId: string,
  identityId: string,
  opts?: {
    allowPasskeyAsFallback?: boolean | undefined;
    allowEmailMagicLinkFallback?: boolean | undefined;
  },
): Promise<{ ok: true; unlinked: string } | { ok: false; code: "not_found" | "last_login_method" }> {
  const target = await db
    .prepare("SELECT id FROM member_oauth_identities WHERE id = ? AND member_id = ?")
    .bind(identityId, memberId)
    .first<{ id: string }>();
  if (!target) {
    return { ok: false, code: "not_found" };
  }

  const allowEmailMagicLinkFallback = opts?.allowEmailMagicLinkFallback ?? true;
  const fallbackClauses: string[] = [
    allowEmailMagicLinkFallback
      ? `EXISTS (
             SELECT 1 FROM community_members
             WHERE id = ? AND (password_hash IS NOT NULL OR email_verified_at IS NOT NULL)
           )`
      : `EXISTS (
             SELECT 1 FROM community_members
             WHERE id = ? AND password_hash IS NOT NULL
           )`,
    `(
             SELECT COUNT(*) FROM member_oauth_identities
             WHERE member_id = ? AND id != ?
           ) > 0`,
  ];
  const bindings: unknown[] = [target.id, memberId, memberId, memberId, target.id];

  if (opts?.allowPasskeyAsFallback) {
    fallbackClauses.push(
      `EXISTS (
             SELECT 1 FROM member_passkeys WHERE member_id = ?
           )`,
    );
    bindings.push(memberId);
  }

  const sql = `DELETE FROM member_oauth_identities
       WHERE id = ? AND member_id = ?
         AND (
           ${fallbackClauses.join("\n           OR ")}
         )`;

  const del = await db.prepare(sql).bind(...bindings).run();
  if ((del.meta.changes ?? 0) === 0) {
    return { ok: false, code: "last_login_method" };
  }

  return { ok: true, unlinked: target.id };
}
