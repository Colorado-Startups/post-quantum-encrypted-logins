/**
 * Post-quantum `ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM` (`pqe1`) envelope
 * encryption wrapper for TOTP secrets stored in Cloudflare D1.
 *
 * Binds each encrypted TOTP seed to `member:<memberId>:totp_seed` via AAD so
 * ciphertexts cannot be transplanted across member rows.
 */

import {
  decryptEnvelopeToString,
  encryptEnvelope,
  rotateEnvelope,
  type MlKem768DecryptionKey,
  type MlKem768Recipient,
} from "../core/pq-crypto.js";
import { buildOtpAuthUri, generateTotpSecret, verifyTotpCode, type TotpAlgorithm } from "./totp.js";

export function buildTotpAad(memberId: string): string {
  if (!memberId || memberId.length > 128) {
    throw new Error("Valid memberId is required for TOTP AAD binding");
  }
  return `member:${memberId}:totp_seed`;
}

export async function enrollEncryptedTotp(input: {
  memberId: string;
  accountName: string;
  issuer: string;
  recipient: MlKem768Recipient;
  algorithm?: TotpAlgorithm | undefined;
  digits?: 6 | 8 | undefined;
  period?: number | undefined;
}): Promise<{
  secretBase32: string;
  otpauthUri: string;
  encryptedSecret: string;
  algorithm: TotpAlgorithm;
  digits: 6 | 8;
  period: number;
}> {
  const algorithm = input.algorithm ?? "SHA-1";
  const digits = input.digits ?? 6;
  const period = input.period ?? 30;
  const secret = generateTotpSecret(20);
  const encryptedSecret = await encryptEnvelope(secret.base32, input.recipient, {
    aad: buildTotpAad(input.memberId),
  });
  const otpauthUri = buildOtpAuthUri({
    secretBase32: secret.base32,
    accountName: input.accountName,
    issuer: input.issuer,
    algorithm,
    digits,
    period,
  });
  return {
    secretBase32: secret.base32,
    otpauthUri,
    encryptedSecret,
    algorithm,
    digits,
    period,
  };
}

export async function verifyEncryptedTotp(input: {
  memberId: string;
  encryptedSecret: string;
  code: string;
  keyring: readonly MlKem768DecryptionKey[];
  algorithm?: TotpAlgorithm | undefined;
  digits?: 6 | 8 | undefined;
  period?: number | undefined;
  timestampSeconds?: number | undefined;
  window?: number | undefined;
  lastUsedStep?: number | null | undefined;
}): Promise<{ valid: boolean; matchedStep: number | null }> {
  let secretBase32: string;
  try {
    secretBase32 = await decryptEnvelopeToString(input.encryptedSecret, input.keyring, {
      aad: buildTotpAad(input.memberId),
    });
  } catch {
    return { valid: false, matchedStep: null };
  }
  return await verifyTotpCode(secretBase32, input.code, {
    algorithm: input.algorithm,
    digits: input.digits,
    period: input.period,
    timestampSeconds: input.timestampSeconds,
    window: input.window,
    lastUsedStep: input.lastUsedStep,
  });
}

export async function rotateEncryptedTotp(input: {
  memberId: string;
  encryptedSecret: string;
  keyring: readonly MlKem768DecryptionKey[];
  newRecipient: MlKem768Recipient;
}): Promise<string> {
  return await rotateEnvelope(input.encryptedSecret, input.keyring, input.newRecipient, {
    aad: buildTotpAad(input.memberId),
  });
}
