/**
 * Cloudflare D1 persistence for WebAuthn Level 3 passkeys and single-use
 * ceremony challenges. Strictly scoped to `MFA_D1_TABLES`.
 */

import { sha256Hex, type D1LikeDatabase } from "../cloudflare-d1/index.js";
import {
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  isPostQuantumCoseAlg,
} from "./cose.js";

export const MFA_D1_TABLES = [
  "member_passkeys",
  "member_webauthn_challenges",
  "member_totp_factors",
  "member_recovery_codes",
] as const;

export type MfaD1Table = (typeof MFA_D1_TABLES)[number];

/**
 * DDL statements matching `migrations/0002_webauthn_totp.sql`.
 */
export const MFA_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS member_passkeys (
  credential_id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  cose_alg INTEGER NOT NULL,
  public_key_cose TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  aaguid TEXT,
  transports TEXT,
  backup_eligible INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligible IN (0, 1)),
  backup_state INTEGER NOT NULL DEFAULT 0 CHECK (backup_state IN (0, 1)),
  nickname TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_used_at TEXT
)`,
  `CREATE INDEX IF NOT EXISTS idx_member_passkeys_member_id
  ON member_passkeys(member_id)`,
  `CREATE TABLE IF NOT EXISTS member_webauthn_challenges (
  challenge_hash TEXT PRIMARY KEY,
  member_id TEXT REFERENCES community_members(id) ON DELETE CASCADE,
  ceremony TEXT NOT NULL CHECK (ceremony IN ('registration', 'authentication')),
  rp_id TEXT NOT NULL,
  expected_origin TEXT NOT NULL,
  require_post_quantum INTEGER NOT NULL DEFAULT 0 CHECK (require_post_quantum IN (0, 1)),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_member_webauthn_challenges_member_id
  ON member_webauthn_challenges(member_id)`,
  `CREATE INDEX IF NOT EXISTS idx_member_webauthn_challenges_expires_at
  ON member_webauthn_challenges(expires_at)`,
  `CREATE TABLE IF NOT EXISTS member_totp_factors (
  member_id TEXT PRIMARY KEY REFERENCES community_members(id) ON DELETE CASCADE,
  encrypted_secret TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'SHA-1' CHECK (algorithm IN ('SHA-1', 'SHA-256', 'SHA-512')),
  digits INTEGER NOT NULL DEFAULT 6 CHECK (digits IN (6, 8)),
  period INTEGER NOT NULL DEFAULT 30,
  verified_at TEXT,
  last_used_step INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS member_recovery_codes (
  id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (member_id, code_hash)
)`,
  `CREATE INDEX IF NOT EXISTS idx_member_recovery_codes_member_id
  ON member_recovery_codes(member_id)`,
];

export interface PasskeyRow {
  credential_id: string;
  member_id: string;
  cose_alg: number;
  public_key_cose: string;
  sign_count: number;
  aaguid: string | null;
  transports: string | null;
  backup_eligible: number;
  backup_state: number;
  nickname: string | null;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
}

export interface WebAuthnChallengeRow {
  challenge_hash: string;
  member_id: string | null;
  ceremony: "registration" | "authentication";
  rp_id: string;
  expected_origin: string;
  require_post_quantum: number;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

export const DEFAULT_CHALLENGE_TTL_SECONDS = 300;

export async function createWebAuthnChallenge(
  db: D1LikeDatabase,
  input: {
    challenge: string;
    memberId?: string | null | undefined;
    ceremony: "registration" | "authentication";
    rpId: string;
    expectedOrigin: string;
    requirePostQuantum?: boolean | undefined;
    ttlSeconds?: number | undefined;
    now?: Date | undefined;
  },
): Promise<{ challengeHash: string; expiresAt: string }> {
  const challengeHash = await sha256Hex(input.challenge);
  const now = input.now ?? new Date();
  const expiresAt = new Date(
    now.getTime() + (input.ttlSeconds ?? DEFAULT_CHALLENGE_TTL_SECONDS) * 1000,
  ).toISOString();
  await db
    .prepare(
      `INSERT INTO member_webauthn_challenges
         (challenge_hash, member_id, ceremony, rp_id, expected_origin, require_post_quantum, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      challengeHash,
      input.memberId ?? null,
      input.ceremony,
      input.rpId,
      input.expectedOrigin,
      input.requirePostQuantum ? 1 : 0,
      expiresAt,
      now.toISOString(),
    )
    .run();
  return { challengeHash, expiresAt };
}

/**
 * Atomically consumes an unexpired, unused WebAuthn challenge matching ceremony.
 */
export async function consumeWebAuthnChallenge(
  db: D1LikeDatabase,
  challenge: string,
  ceremony: "registration" | "authentication",
  now: Date = new Date(),
  memberId?: string,
  expected?: { rpId?: string | undefined; expectedOrigin?: string | undefined },
): Promise<WebAuthnChallengeRow | null> {
  if (!challenge || challenge.length < 16 || challenge.length > 256) return null;
  const challengeHash = await sha256Hex(challenge);
  const nowIso = now.toISOString();
  const clauses = [
    "challenge_hash = ?",
    "ceremony = ?",
    "consumed_at IS NULL",
    "expires_at > ?",
  ];
  const bindings: unknown[] = [nowIso, challengeHash, ceremony, nowIso];
  if (memberId !== undefined) {
    clauses.push("member_id = ?");
    bindings.push(memberId);
  }
  if (expected?.rpId !== undefined) {
    clauses.push("rp_id = ?");
    bindings.push(expected.rpId);
  }
  if (expected?.expectedOrigin !== undefined) {
    clauses.push("expected_origin = ?");
    bindings.push(expected.expectedOrigin);
  }
  const row = await db
    .prepare(
      `UPDATE member_webauthn_challenges
       SET consumed_at = ?
       WHERE ${clauses.join(" AND ")}
       RETURNING *`,
    )
    .bind(...bindings)
    .first<WebAuthnChallengeRow>();
  return row ?? null;
}

export async function savePasskey(
  db: D1LikeDatabase,
  input: {
    credentialId: string;
    memberId: string;
    coseAlg: number;
    publicKeyCose: string;
    signCount: number;
    aaguid?: string | null | undefined;
    transports?: readonly string[] | undefined;
    backupEligible: boolean;
    backupState: boolean;
    nickname?: string | null | undefined;
    now?: Date | undefined;
  },
): Promise<void> {
  const nowIso = (input.now ?? new Date()).toISOString();
  const transportsJson =
    input.transports && input.transports.length > 0 ? JSON.stringify(input.transports) : null;
  await db
    .prepare(
      `INSERT INTO member_passkeys
         (credential_id, member_id, cose_alg, public_key_cose, sign_count, aaguid, transports,
          backup_eligible, backup_state, nickname, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      input.credentialId,
      input.memberId,
      input.coseAlg,
      input.publicKeyCose,
      input.signCount,
      input.aaguid ?? null,
      transportsJson,
      input.backupEligible ? 1 : 0,
      input.backupState ? 1 : 0,
      input.nickname ?? null,
      nowIso,
      nowIso,
    )
    .run();
}

export async function getPasskeyById(
  db: D1LikeDatabase,
  credentialId: string,
): Promise<PasskeyRow | null> {
  return await db
    .prepare("SELECT * FROM member_passkeys WHERE credential_id = ?")
    .bind(credentialId)
    .first<PasskeyRow>();
}

export async function listMemberPasskeys(
  db: D1LikeDatabase,
  memberId: string,
): Promise<PasskeyRow[]> {
  const res = await db
    .prepare("SELECT * FROM member_passkeys WHERE member_id = ? ORDER BY created_at DESC")
    .bind(memberId)
    .all<PasskeyRow>();
  return res.results ?? [];
}

/**
 * Atomically updates `sign_count` and `backup_state` while guarding against
 * concurrent assertion replay / rollback.
 */
export async function updatePasskeySignCountAtomic(
  db: D1LikeDatabase,
  credentialId: string,
  newSignCount: number,
  backupState: boolean,
  now: Date = new Date(),
): Promise<boolean> {
  const nowIso = now.toISOString();
  const res = await db
    .prepare(
      `UPDATE member_passkeys
       SET sign_count = ?, backup_state = ?, last_used_at = ?, updated_at = ?
       WHERE credential_id = ? AND ((? = 0 AND sign_count = 0) OR ? > sign_count)`,
    )
    .bind(newSignCount, backupState ? 1 : 0, nowIso, nowIso, credentialId, newSignCount, newSignCount)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

export interface SafePasskey {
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
}

export interface DeletePasskeyLockoutOptions {
  allowEmailMagicLinkFallback?: boolean | undefined;
  allowOAuthAsFallback?: boolean | undefined;
  allowTotpAsFallback?: boolean | undefined;
  requirePostQuantum?: boolean | undefined;
}

/**
 * Strips raw `public_key_cose` key material before returning passkey metadata
 * over HTTP APIs.
 */
export function toSafePasskey(row: PasskeyRow): SafePasskey {
  let transports: string[] = [];
  if (row.transports) {
    try {
      const parsed: unknown = JSON.parse(row.transports);
      if (Array.isArray(parsed)) {
        transports = parsed.filter((item): item is string => typeof item === "string");
      }
    } catch {
      transports = [];
    }
  }

  return {
    credential_id: row.credential_id,
    cose_alg: row.cose_alg,
    post_quantum: isPostQuantumCoseAlg(row.cose_alg),
    aaguid: row.aaguid,
    transports,
    backup_eligible: row.backup_eligible === 1,
    backup_state: row.backup_state === 1,
    nickname: row.nickname,
    created_at: row.created_at,
    updated_at: row.updated_at,
    last_used_at: row.last_used_at,
  };
}

export async function deletePasskey(
  db: D1LikeDatabase,
  memberId: string,
  credentialId: string,
): Promise<boolean> {
  const res = await db
    .prepare("DELETE FROM member_passkeys WHERE member_id = ? AND credential_id = ?")
    .bind(memberId, credentialId)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/**
 * Deletes a member passkey with an atomic SQL lockout guard so concurrent
 * deletions can never remove a member's last remaining allowed login factor.
 */
export async function deletePasskeyWithLockoutGuard(
  db: D1LikeDatabase,
  memberId: string,
  credentialId: string,
  opts?: DeletePasskeyLockoutOptions,
): Promise<{ ok: true; deleted: string } | { ok: false; code: "not_found" | "last_login_method" }> {
  const target = await db
    .prepare("SELECT credential_id FROM member_passkeys WHERE member_id = ? AND credential_id = ?")
    .bind(memberId, credentialId)
    .first<{ credential_id: string }>();
  if (!target) {
    return { ok: false, code: "not_found" };
  }

  const allowEmailMagicLinkFallback = opts?.allowEmailMagicLinkFallback ?? true;
  const allowOAuthAsFallback = opts?.allowOAuthAsFallback ?? true;
  const allowTotpAsFallback = opts?.allowTotpAsFallback ?? false;
  const requirePostQuantum = opts?.requirePostQuantum ?? false;

  const fallbackClauses: string[] = [
    allowEmailMagicLinkFallback
      ? `EXISTS (SELECT 1 FROM community_members WHERE id = ? AND (password_hash IS NOT NULL OR email_verified_at IS NOT NULL))`
      : `EXISTS (SELECT 1 FROM community_members WHERE id = ? AND password_hash IS NOT NULL)`,
    requirePostQuantum
      ? `(SELECT COUNT(*) FROM member_passkeys WHERE member_id = ? AND credential_id != ? AND cose_alg IN (?, ?, ?)) > 0`
      : `(SELECT COUNT(*) FROM member_passkeys WHERE member_id = ? AND credential_id != ?) > 0`,
  ];
  const bindings: unknown[] = requirePostQuantum
    ? [
        target.credential_id,
        memberId,
        memberId,
        memberId,
        target.credential_id,
        COSE_ALG_ML_DSA_44,
        COSE_ALG_ML_DSA_65,
        COSE_ALG_ML_DSA_87,
      ]
    : [target.credential_id, memberId, memberId, memberId, target.credential_id];

  if (allowOAuthAsFallback) {
    fallbackClauses.push(
      `EXISTS (SELECT 1 FROM member_oauth_identities o INNER JOIN community_members m ON m.id = o.member_id WHERE o.member_id = ? AND m.email_verified_at IS NOT NULL)`,
    );
    bindings.push(memberId);
  }

  if (allowTotpAsFallback) {
    fallbackClauses.push(
      `EXISTS (SELECT 1 FROM member_totp_factors WHERE member_id = ? AND verified_at IS NOT NULL)`,
    );
    bindings.push(memberId);
  }

  const del = await db
    .prepare(
      `DELETE FROM member_passkeys
       WHERE credential_id = ? AND member_id = ?
         AND (${fallbackClauses.join(" OR ")})`,
    )
    .bind(...bindings)
    .run();
  if ((del.meta.changes ?? 0) === 0) {
    return { ok: false, code: "last_login_method" };
  }
  return { ok: true, deleted: target.credential_id };
}
