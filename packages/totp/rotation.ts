/**
 * Cursor-paginated, zero-downtime `ML-KEM-768` (`pqe1`) envelope rotation
 * helper for `member_totp_factors` rows stored in Cloudflare D1 or Durable
 * Object SQLite.
 *
 * Strictly scoped to `member_totp_factors`; never touches `founders_waitlist`
 * or logs decrypted secrets / raw ciphertexts.
 * Zero runtime dependencies and zero `node:*` imports.
 */

import type { D1LikeDatabase } from "../cloudflare-d1/index.js";
import {
  parseEnvelopeHeader,
  type MlKem768DecryptionKey,
  type MlKem768Recipient,
} from "../core/pq-crypto.js";
import { rotateEncryptedTotp } from "./encrypted-totp.js";

export const DEFAULT_TOTP_ROTATION_BATCH_SIZE = 25;
export const MAX_TOTP_ROTATION_BATCH_SIZE = 500;

const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export type RotateTotpEnvelopeFailureReason =
  | "MALFORMED_ENVELOPE"
  | "UNKNOWN_KID"
  | "ROTATION_FAILED";

export interface RotateTotpEnvelopeFailure {
  memberId: string;
  kid: string | null;
  reason: RotateTotpEnvelopeFailureReason;
}

export interface RotateTotpEnvelopesBatchOptions {
  /** Target recipient public key and `kid` to re-wrap envelopes under. */
  newRecipient: MlKem768Recipient;
  /** Rows processed per page (1..500). Defaults to 25 (fits Workers Free 50-query budget). */
  batchSize?: number | undefined;
  /** Optional cap on pages processed in a single invocation. */
  maxBatches?: number | undefined;
  /** Resume cursor (`member_id`) returned by a previous invocation. */
  cursor?: string | null | undefined;
  /** Optional allowlist of source `kid`s to rotate; other `kid`s are skipped. */
  fromKids?: readonly string[] | undefined;
  /** Optional timestamp override for `updated_at`. */
  now?: Date | (() => Date) | undefined;
}

export interface RotateTotpEnvelopesBatchResult {
  scanned: number;
  rotated: number;
  skipped: number;
  failed: number;
  batches: number;
  nextCursor: string | null;
  done: boolean;
  failures: RotateTotpEnvelopeFailure[];
}

interface TotpEnvelopeScanRow {
  member_id: string;
  encrypted_secret: string;
}

function assertValidKid(kid: string, label: string): void {
  if (!KID_PATTERN.test(kid)) {
    throw new Error(`Invalid ${label}: must match /^[A-Za-z0-9_-]{1,64}$/`);
  }
}

/**
 * Re-encrypts `member_totp_factors` rows encrypted under older `ML-KEM-768`
 * `kid`s to `options.newRecipient` using cursor pagination and per-row
 * `rotateEncryptedTotp` optimistic concurrency checks (`1` scan + `<= 1` update per row).
 *
 * Malformed envelopes, unknown source `kid`s, and per-row decryption/write
 * errors are isolated into `failures` with structured reason codes so healthy
 * rows continue rotating without exposing ciphertext or plaintext material.
 */
export async function rotateTotpEnvelopesBatch(
  db: D1LikeDatabase,
  keyring: readonly MlKem768DecryptionKey[],
  options: RotateTotpEnvelopesBatchOptions,
): Promise<RotateTotpEnvelopesBatchResult> {
  assertValidKid(options.newRecipient.kid, "newRecipient.kid");

  const batchSize = options.batchSize ?? DEFAULT_TOTP_ROTATION_BATCH_SIZE;
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > MAX_TOTP_ROTATION_BATCH_SIZE) {
    throw new Error(`batchSize must be an integer between 1 and ${MAX_TOTP_ROTATION_BATCH_SIZE}`);
  }

  const maxBatches = options.maxBatches;
  if (maxBatches !== undefined && (!Number.isInteger(maxBatches) || maxBatches < 1)) {
    throw new Error("maxBatches must be a positive integer");
  }

  let fromKidSet: Set<string> | null = null;
  if (options.fromKids !== undefined) {
    fromKidSet = new Set<string>();
    for (const kid of options.fromKids) {
      assertValidKid(kid, "fromKids entry");
      fromKidSet.add(kid);
    }
  }

  const keyringKids = new Set<string>();
  for (const entry of keyring) {
    assertValidKid(entry.kid, "keyring entry kid");
    keyringKids.add(entry.kid);
  }

  const resolveNow = (): Date => {
    if (typeof options.now === "function") return options.now();
    if (options.now instanceof Date) return options.now;
    return new Date();
  };

  const fetchLimit = batchSize + 1;
  let cursor: string | null = options.cursor ?? null;
  let scanned = 0;
  let rotated = 0;
  let skipped = 0;
  let failed = 0;
  let batches = 0;
  let nextCursor: string | null = null;
  let done = false;
  const failures: RotateTotpEnvelopeFailure[] = [];

  while (true) {
    const res =
      cursor === null
        ? await db
            .prepare(
              `SELECT member_id, encrypted_secret
               FROM member_totp_factors
               ORDER BY member_id ASC
               LIMIT ?`,
            )
            .bind(fetchLimit)
            .all<TotpEnvelopeScanRow>()
        : await db
            .prepare(
              `SELECT member_id, encrypted_secret
               FROM member_totp_factors
               WHERE member_id > ?
               ORDER BY member_id ASC
               LIMIT ?`,
            )
            .bind(cursor, fetchLimit)
            .all<TotpEnvelopeScanRow>();

    const allRows = res.results ?? [];
    const hasMore = allRows.length > batchSize;
    const page = hasMore ? allRows.slice(0, batchSize) : allRows;

    if (page.length === 0) {
      done = true;
      nextCursor = null;
      break;
    }

    batches += 1;

    for (const row of page) {
      scanned += 1;
      const header = parseEnvelopeHeader(row.encrypted_secret);
      if (!header) {
        failed += 1;
        failures.push({ memberId: row.member_id, kid: null, reason: "MALFORMED_ENVELOPE" });
        continue;
      }

      if (header.kid === options.newRecipient.kid) {
        skipped += 1;
        continue;
      }

      if (fromKidSet && !fromKidSet.has(header.kid)) {
        skipped += 1;
        continue;
      }

      if (!keyringKids.has(header.kid)) {
        failed += 1;
        failures.push({ memberId: row.member_id, kid: header.kid, reason: "UNKNOWN_KID" });
        continue;
      }

      try {
        // Rotate directly from the scanned ciphertext (1 scan + 1 conditional UPDATE per row)
        // so batches fit cleanly inside Cloudflare D1's per-invocation query budget.
        const rotatedEnvelope = await rotateEncryptedTotp({
          memberId: row.member_id,
          encryptedSecret: row.encrypted_secret,
          keyring,
          newRecipient: options.newRecipient,
        });
        const updateRes = await db
          .prepare(
            `UPDATE member_totp_factors
             SET encrypted_secret = ?, updated_at = ?
             WHERE member_id = ? AND encrypted_secret = ?`,
          )
          .bind(rotatedEnvelope, resolveNow().toISOString(), row.member_id, row.encrypted_secret)
          .run();
        if ((updateRes.meta.changes ?? 0) > 0) {
          rotated += 1;
        } else {
          skipped += 1;
        }
      } catch {
        // Never surface decrypted data, raw ciphertext, or driver error details.
        failed += 1;
        failures.push({ memberId: row.member_id, kid: header.kid, reason: "ROTATION_FAILED" });
      }
    }

    if (!hasMore) {
      done = true;
      nextCursor = null;
      break;
    }

    cursor = page[page.length - 1]!.member_id;
    if (maxBatches !== undefined && batches >= maxBatches) {
      done = false;
      nextCursor = cursor;
      break;
    }
  }

  return {
    scanned,
    rotated,
    skipped,
    failed,
    batches,
    nextCursor,
    done,
    failures,
  };
}
