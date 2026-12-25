/**
 * Cloudflare D1 persistence for WebAuthn Level 3 passkeys and single-use
 * ceremony challenges. Strictly scoped to `MFA_D1_TABLES`.
 */

import { sha256Hex, type D1LikeDatabase } from "../cloudflare-d1/index.js";

export const MFA_D1_TABLES = [
  "member_passkeys",
  "member_webauthn_challenges",
  "member_totp_factors",
  "member_recovery_codes",
] as const;

export type MfaD1Table = (typeof MFA_D1_TABLES)[number];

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
