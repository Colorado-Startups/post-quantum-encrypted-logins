/**
 * Single-use MFA recovery codes formatted as `XXXX-XXXX-XXXX` (60-bit entropy
 * per code) using an unambiguous Base32 alphabet. Stored exclusively as
 * member-bound HMAC-SHA256 digests keyed by `PASSWORD_PEPPER`.
 */

import { bytesToBase64Url } from "../core/pq-crypto.js";

const RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 symbols, no 0/O/1/I
const textEncoder = new TextEncoder();

export function generateRecoveryCodes(count = 10): string[] {
  if (!Number.isInteger(count) || count < 1 || count > 24) {
    throw new Error("Recovery code count must be an integer between 1 and 24");
  }
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = new Uint8Array(12);
    crypto.getRandomValues(raw);
    let chars = "";
    for (let j = 0; j < 12; j++) {
      chars += RECOVERY_ALPHABET[raw[j]! & 0x1f]!;
    }
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`);
  }
  return codes;
}

export function normalizeRecoveryCode(raw: string): string {
  return raw.replace(/[\s-]+/g, "").toUpperCase();
}

export async function hashRecoveryCode(
  memberId: string,
  code: string,
  pepper: string,
): Promise<string> {
  if (!pepper) throw new Error("PASSWORD_PEPPER is required for recovery code hashing");
  if (!memberId) throw new Error("memberId is required for recovery code hashing");
  const normalized = normalizeRecoveryCode(code);
  if (normalized.length < 8) {
    throw new Error("Invalid recovery code format");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(pepper),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    textEncoder.encode(`recovery-v1:${memberId}:${normalized}`),
  );
  return bytesToBase64Url(new Uint8Array(sig));
}
