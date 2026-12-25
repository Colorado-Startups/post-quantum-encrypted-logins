/**
 * Append-only email suppression ledger backed by `email_suppressions`.
 *
 * Keyed strictly by SHA-256 of the normalized email address with NO foreign
 * key to `community_members`, so opt-out suppressions survive account deletion
 * without retaining raw email addresses.
 */

import { normalizeEmail, sha256Hex, singleLine } from "./security.js";
import type { D1LikeDatabase } from "./types.js";

export async function hashEmailForSuppression(email: string): Promise<string> {
  return await sha256Hex(normalizeEmail(email));
}

export async function isEmailSuppressed(db: D1LikeDatabase, email: string): Promise<boolean> {
  const hash = await hashEmailForSuppression(email);
  const row = await db
    .prepare("SELECT 1 AS hit FROM email_suppressions WHERE email_sha256 = ?")
    .bind(hash)
    .first<{ hit: number }>();
  return row !== null;
}

/**
 * Appends a suppression hash to the append-only ledger (`INSERT OR IGNORE`).
 * Returns true if a new row was inserted, false if already suppressed.
 */
export async function recordEmailSuppression(
  db: D1LikeDatabase,
  email: string,
  reason: string,
  now: Date = new Date(),
): Promise<boolean> {
  const hash = await hashEmailForSuppression(email);
  const safeReason = singleLine(reason).slice(0, 64) || "opt_out";
  const res = await db
    .prepare(
      "INSERT OR IGNORE INTO email_suppressions (email_sha256, reason, created_at) VALUES (?, ?, ?)",
    )
    .bind(hash, safeReason, now.toISOString())
    .run();
  return (res.meta.changes ?? 0) > 0;
}
