/**
 * Cloudflare D1 store for ML-KEM-768 encrypted TOTP factors (with atomic
 * `last_used_step` replay guard) and single-use recovery codes.
 */

import type { D1LikeDatabase } from "../cloudflare-d1/index.js";
import type { MlKem768DecryptionKey, MlKem768Recipient } from "../core/pq-crypto.js";
import { enrollEncryptedTotp, rotateEncryptedTotp, verifyEncryptedTotp } from "./encrypted-totp.js";
import { generateRecoveryCodes, hashRecoveryCode, normalizeRecoveryCode } from "./recovery-codes.js";
import type { TotpAlgorithm } from "./totp.js";

export interface TotpFactorRow {
  member_id: string;
  encrypted_secret: string;
  algorithm: TotpAlgorithm;
  digits: 6 | 8;
  period: number;
  verified_at: string | null;
  last_used_step: number | null;
  created_at: string;
  updated_at: string;
}

export async function enrollMemberTotp(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    accountName: string;
    issuer: string;
    recipient: MlKem768Recipient;
    algorithm?: TotpAlgorithm | undefined;
    digits?: 6 | 8 | undefined;
    period?: number | undefined;
    now?: Date | undefined;
  },
): Promise<{ secretBase32: string; otpauthUri: string; encryptedSecret: string }> {
  const enrolled = await enrollEncryptedTotp(input);
  const nowIso = (input.now ?? new Date()).toISOString();
  const res = await db
    .prepare(
      `INSERT INTO member_totp_factors
         (member_id, encrypted_secret, algorithm, digits, period, verified_at, last_used_step, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?)
       ON CONFLICT(member_id) DO UPDATE SET
         encrypted_secret = excluded.encrypted_secret,
         algorithm = excluded.algorithm,
         digits = excluded.digits,
         period = excluded.period,
         verified_at = NULL,
         last_used_step = NULL,
         updated_at = excluded.updated_at
       WHERE member_totp_factors.verified_at IS NULL`,
    )
    .bind(
      input.memberId,
      enrolled.encryptedSecret,
      enrolled.algorithm,
      enrolled.digits,
      enrolled.period,
      nowIso,
      nowIso,
    )
    .run();
  if ((res.meta.changes ?? 0) === 0) {
    throw new Error("Active verified TOTP factor already exists; disable it before re-enrolling");
  }
  return {
    secretBase32: enrolled.secretBase32,
    otpauthUri: enrolled.otpauthUri,
    encryptedSecret: enrolled.encryptedSecret,
  };
}

export async function confirmMemberTotp(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    code: string;
    keyring: readonly MlKem768DecryptionKey[];
    timestampSeconds?: number | undefined;
    window?: number | undefined;
    now?: Date | undefined;
  },
): Promise<{ confirmed: boolean; matchedStep: number | null }> {
  const row = await db
    .prepare("SELECT * FROM member_totp_factors WHERE member_id = ?")
    .bind(input.memberId)
    .first<TotpFactorRow>();
  if (!row) return { confirmed: false, matchedStep: null };

  const checked = await verifyEncryptedTotp({
    memberId: input.memberId,
    encryptedSecret: row.encrypted_secret,
    code: input.code,
    keyring: input.keyring,
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
    timestampSeconds: input.timestampSeconds,
    window: input.window,
    lastUsedStep: row.last_used_step,
  });
  if (!checked.valid || checked.matchedStep === null) {
    return { confirmed: false, matchedStep: null };
  }

  const nowIso = (input.now ?? new Date()).toISOString();
  const res = await db
    .prepare(
      `UPDATE member_totp_factors
       SET verified_at = COALESCE(verified_at, ?),
           last_used_step = ?,
           updated_at = ?
       WHERE member_id = ?
         AND encrypted_secret = ?
         AND (last_used_step IS NULL OR last_used_step < ?)`,
    )
    .bind(nowIso, checked.matchedStep, nowIso, input.memberId, row.encrypted_secret, checked.matchedStep)
    .run();
  if ((res.meta.changes ?? 0) === 0) {
    return { confirmed: false, matchedStep: null };
  }
  return { confirmed: true, matchedStep: checked.matchedStep };
}

export async function verifyMemberTotp(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    code: string;
    keyring: readonly MlKem768DecryptionKey[];
    timestampSeconds?: number | undefined;
    window?: number | undefined;
    now?: Date | undefined;
  },
): Promise<{ valid: boolean; matchedStep: number | null }> {
  const row = await db
    .prepare("SELECT * FROM member_totp_factors WHERE member_id = ? AND verified_at IS NOT NULL")
    .bind(input.memberId)
    .first<TotpFactorRow>();
  if (!row) return { valid: false, matchedStep: null };

  const checked = await verifyEncryptedTotp({
    memberId: input.memberId,
    encryptedSecret: row.encrypted_secret,
    code: input.code,
    keyring: input.keyring,
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
    timestampSeconds: input.timestampSeconds,
    window: input.window,
    lastUsedStep: row.last_used_step,
  });
  if (!checked.valid || checked.matchedStep === null) {
    return { valid: false, matchedStep: null };
  }

  const nowIso = (input.now ?? new Date()).toISOString();
  const res = await db
    .prepare(
      `UPDATE member_totp_factors
       SET last_used_step = ?, updated_at = ?
       WHERE member_id = ? AND (last_used_step IS NULL OR last_used_step < ?)`,
    )
    .bind(checked.matchedStep, nowIso, input.memberId, checked.matchedStep)
    .run();
  if ((res.meta.changes ?? 0) === 0) {
    return { valid: false, matchedStep: null };
  }
  return { valid: true, matchedStep: checked.matchedStep };
}

export async function rotateMemberTotpEnvelope(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    keyring: readonly MlKem768DecryptionKey[];
    newRecipient: MlKem768Recipient;
    now?: Date | undefined;
  },
): Promise<{ rotated: boolean; encryptedSecret: string | null }> {
  const row = await db
    .prepare("SELECT encrypted_secret FROM member_totp_factors WHERE member_id = ?")
    .bind(input.memberId)
    .first<{ encrypted_secret: string }>();
  if (!row) return { rotated: false, encryptedSecret: null };

  const rotatedEnvelope = await rotateEncryptedTotp({
    memberId: input.memberId,
    encryptedSecret: row.encrypted_secret,
    keyring: input.keyring,
    newRecipient: input.newRecipient,
  });
  const nowIso = (input.now ?? new Date()).toISOString();
  const res = await db
    .prepare(
      `UPDATE member_totp_factors
       SET encrypted_secret = ?, updated_at = ?
       WHERE member_id = ? AND encrypted_secret = ?`,
    )
    .bind(rotatedEnvelope, nowIso, input.memberId, row.encrypted_secret)
    .run();
  if ((res.meta.changes ?? 0) === 0) {
    return { rotated: false, encryptedSecret: null };
  }
  return { rotated: true, encryptedSecret: rotatedEnvelope };
}

export interface TotpLockoutFallbackOptions {
  allowEmailMagicLinkFallback?: boolean | undefined;
  allowPasskeyAsFallback?: boolean | undefined;
  allowOAuthAsFallback?: boolean | undefined;
}

export async function confirmPendingMemberTotpWithRecoveryCodes(
  db: D1LikeDatabase,
  input: {
    memberId: string;
    code: string;
    pepper: string;
    keyring: readonly MlKem768DecryptionKey[];
    recoveryCodeCount?: number | undefined;
    timestampSeconds?: number | undefined;
    window?: number | undefined;
    now?: Date | undefined;
  },
): Promise<
  | { confirmed: true; matchedStep: number; recoveryCodes: string[] }
  | { confirmed: false; code: "not_enrolled" | "already_verified" | "invalid_code" }
> {
  const row = await db
    .prepare("SELECT * FROM member_totp_factors WHERE member_id = ?")
    .bind(input.memberId)
    .first<TotpFactorRow>();
  if (!row) return { confirmed: false, code: "not_enrolled" };
  if (row.verified_at !== null) return { confirmed: false, code: "already_verified" };

  const checked = await verifyEncryptedTotp({
    memberId: input.memberId,
    encryptedSecret: row.encrypted_secret,
    code: input.code,
    keyring: input.keyring,
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
    timestampSeconds: input.timestampSeconds,
    window: input.window,
    lastUsedStep: row.last_used_step,
  });
  if (!checked.valid || checked.matchedStep === null) {
    return { confirmed: false, code: "invalid_code" };
  }

  // Generate and hash recovery codes BEFORE mutating D1 so hashing errors never
  // mark the factor verified without issuing recovery codes.
  const recoveryCodes = generateRecoveryCodes(input.recoveryCodeCount ?? 10);
  const hashes = await Promise.all(
    recoveryCodes.map((code) => hashRecoveryCode(input.memberId, code, input.pepper)),
  );
  const nowIso = (input.now ?? new Date()).toISOString();

  // Single atomic batch: gate recovery-code replacement on the exact pending
  // encrypted_secret, unverified state, and unused step, and update the factor
  // last so concurrent re-enrollments or failures never activate an unchecked
  // factor or leave TOTP verified without recovery codes.
  const results = await db.batch([
    db
      .prepare(
        `DELETE FROM member_recovery_codes
         WHERE member_id = ?
           AND EXISTS (
             SELECT 1 FROM member_totp_factors
             WHERE member_id = ?
               AND encrypted_secret = ?
               AND verified_at IS NULL
               AND (last_used_step IS NULL OR last_used_step < ?)
           )`,
      )
      .bind(input.memberId, input.memberId, row.encrypted_secret, checked.matchedStep),
    ...hashes.map((hash) =>
      db
        .prepare(
          `INSERT INTO member_recovery_codes (id, member_id, code_hash, created_at)
           SELECT ?, ?, ?, ?
           WHERE EXISTS (
             SELECT 1 FROM member_totp_factors
             WHERE member_id = ?
               AND encrypted_secret = ?
               AND verified_at IS NULL
               AND (last_used_step IS NULL OR last_used_step < ?)
           )`,
        )
        .bind(
          crypto.randomUUID(),
          input.memberId,
          hash,
          nowIso,
          input.memberId,
          row.encrypted_secret,
          checked.matchedStep,
        ),
    ),
    db
      .prepare(
        `UPDATE member_totp_factors
         SET verified_at = ?,
             last_used_step = ?,
             updated_at = ?
         WHERE member_id = ?
           AND encrypted_secret = ?
           AND verified_at IS NULL
           AND (last_used_step IS NULL OR last_used_step < ?)`,
      )
      .bind(
        nowIso,
        checked.matchedStep,
        nowIso,
        input.memberId,
        row.encrypted_secret,
        checked.matchedStep,
      ),
  ]);

  if ((results[results.length - 1]?.meta.changes ?? 0) === 0) {
    return { confirmed: false, code: "invalid_code" };
  }

  return { confirmed: true, matchedStep: checked.matchedStep, recoveryCodes };
}

export async function disableMemberTotp(
  db: D1LikeDatabase,
  memberId: string,
): Promise<boolean> {
  const results = await db.batch([
    db.prepare("DELETE FROM member_totp_factors WHERE member_id = ?").bind(memberId),
    db.prepare("DELETE FROM member_recovery_codes WHERE member_id = ?").bind(memberId),
  ]);
  return (results[0]?.meta.changes ?? 0) > 0;
}

/**
 * Disables a member's TOTP factor and deletes recovery codes with an atomic
 * SQL lockout guard so a verified factor cannot be removed when no other
 * allowed login method remains. Unverified pending enrollments may always be
 * removed.
 */
export async function disableMemberTotpWithLockoutGuard(
  db: D1LikeDatabase,
  memberId: string,
  opts?: TotpLockoutFallbackOptions,
): Promise<{ ok: true } | { ok: false; code: "not_found" | "last_login_method" }> {
  const existing = await db
    .prepare("SELECT member_id FROM member_totp_factors WHERE member_id = ?")
    .bind(memberId)
    .first<{ member_id: string }>();
  if (!existing) {
    return { ok: false, code: "not_found" };
  }

  const allowEmailMagicLinkFallback = opts?.allowEmailMagicLinkFallback ?? true;
  const allowPasskeyAsFallback = opts?.allowPasskeyAsFallback ?? true;
  const allowOAuthAsFallback = opts?.allowOAuthAsFallback ?? true;

  const fallbackClauses: string[] = [
    allowEmailMagicLinkFallback
      ? `EXISTS (SELECT 1 FROM community_members WHERE id = ? AND (password_hash IS NOT NULL OR email_verified_at IS NOT NULL))`
      : `EXISTS (SELECT 1 FROM community_members WHERE id = ? AND password_hash IS NOT NULL)`,
  ];
  const deleteBindings: unknown[] = [memberId, memberId];

  if (allowPasskeyAsFallback) {
    fallbackClauses.push(`EXISTS (SELECT 1 FROM member_passkeys WHERE member_id = ?)`);
    deleteBindings.push(memberId);
  }

  if (allowOAuthAsFallback) {
    fallbackClauses.push(
      `EXISTS (SELECT 1 FROM member_oauth_identities o INNER JOIN community_members m ON m.id = o.member_id WHERE o.member_id = ? AND m.email_verified_at IS NOT NULL)`,
    );
    deleteBindings.push(memberId);
  }

  const results = await db.batch([
    db
      .prepare(
        `DELETE FROM member_totp_factors
         WHERE member_id = ?
           AND (verified_at IS NULL OR ${fallbackClauses.join(" OR ")})`,
      )
      .bind(...deleteBindings),
    db
      .prepare(
        `DELETE FROM member_recovery_codes
         WHERE member_id = ?
           AND NOT EXISTS (SELECT 1 FROM member_totp_factors WHERE member_id = ?)`,
      )
      .bind(memberId, memberId),
  ]);

  if ((results[0]?.meta.changes ?? 0) === 0) {
    return { ok: false, code: "last_login_method" };
  }
  return { ok: true };
}

export async function replaceMemberRecoveryCodes(
  db: D1LikeDatabase,
  memberId: string,
  pepper: string,
  options?: { count?: number | undefined; now?: Date | undefined },
): Promise<string[]> {
  const codes = generateRecoveryCodes(options?.count ?? 10);
  const nowIso = (options?.now ?? new Date()).toISOString();
  const hashes = await Promise.all(codes.map((code) => hashRecoveryCode(memberId, code, pepper)));

  await db.batch([
    db.prepare("DELETE FROM member_recovery_codes WHERE member_id = ?").bind(memberId),
    ...hashes.map((hash) =>
      db
        .prepare(
          `INSERT INTO member_recovery_codes (id, member_id, code_hash, created_at)
           VALUES (?, ?, ?, ?)`,
        )
        .bind(crypto.randomUUID(), memberId, hash, nowIso),
    ),
  ]);

  return codes;
}

/**
 * Atomically replaces recovery codes only while a verified TOTP factor exists,
 * preventing races with `DELETE /` from leaving usable orphan recovery codes.
 */
export async function replaceVerifiedMemberRecoveryCodes(
  db: D1LikeDatabase,
  memberId: string,
  pepper: string,
  options?: { count?: number | undefined; now?: Date | undefined },
): Promise<string[] | null> {
  const codes = generateRecoveryCodes(options?.count ?? 10);
  const nowIso = (options?.now ?? new Date()).toISOString();
  const hashes = await Promise.all(codes.map((code) => hashRecoveryCode(memberId, code, pepper)));

  const results = await db.batch([
    db
      .prepare(
        `DELETE FROM member_recovery_codes
         WHERE member_id = ?
           AND EXISTS (
             SELECT 1 FROM member_totp_factors
             WHERE member_id = ? AND verified_at IS NOT NULL
           )`,
      )
      .bind(memberId, memberId),
    ...hashes.map((hash) =>
      db
        .prepare(
          `INSERT INTO member_recovery_codes (id, member_id, code_hash, created_at)
           SELECT ?, ?, ?, ?
           WHERE EXISTS (
             SELECT 1 FROM member_totp_factors
             WHERE member_id = ? AND verified_at IS NOT NULL
           )`,
        )
        .bind(crypto.randomUUID(), memberId, hash, nowIso, memberId),
    ),
  ]);

  if ((results[1]?.meta.changes ?? 0) === 0) {
    return null;
  }

  return codes;
}

export async function redeemMemberRecoveryCode(
  db: D1LikeDatabase,
  memberId: string,
  code: string,
  pepper: string,
  now: Date = new Date(),
): Promise<boolean> {
  if (normalizeRecoveryCode(code).length < 8) return false;
  let codeHash: string;
  try {
    codeHash = await hashRecoveryCode(memberId, code, pepper);
  } catch {
    return false;
  }
  const row = await db
    .prepare(
      `UPDATE member_recovery_codes
       SET consumed_at = ?
       WHERE member_id = ? AND code_hash = ? AND consumed_at IS NULL
       RETURNING id`,
    )
    .bind(now.toISOString(), memberId, codeHash)
    .first<{ id: string }>();
  return row !== null;
}

export async function countRemainingRecoveryCodes(
  db: D1LikeDatabase,
  memberId: string,
): Promise<number> {
  const row = await db
    .prepare(
      "SELECT COUNT(*) AS cnt FROM member_recovery_codes WHERE member_id = ? AND consumed_at IS NULL",
    )
    .bind(memberId)
    .first<{ cnt: number }>();
  return row?.cnt ?? 0;
}
