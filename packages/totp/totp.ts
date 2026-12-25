/**
 * Pure WebCrypto RFC 4648 Base32 and RFC 6238 TOTP generator/verifier.
 * Zero runtime dependencies and zero `node:*` imports.
 */

import { constantTimeEqual } from "../core/pq-crypto.js";

export type TotpAlgorithm = "SHA-1" | "SHA-256" | "SHA-512";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const textEncoder = new TextEncoder();

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 0x1f]!;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f]!;
  }
  return out;
}

export function base32Decode(input: string): Uint8Array<ArrayBuffer> | null {
  const cleaned = input.replace(/[\s=-]+/g, "").toUpperCase();
  if (cleaned.length === 0) return null;
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

export function generateTotpSecret(byteLength = 20): {
  bytes: Uint8Array<ArrayBuffer>;
  base32: string;
} {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 64) {
    throw new Error("TOTP secret byteLength must be between 16 and 64");
  }
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return { bytes, base32: base32Encode(bytes) };
}

export function buildOtpAuthUri(input: {
  secretBase32: string;
  accountName: string;
  issuer: string;
  algorithm?: TotpAlgorithm | undefined;
  digits?: 6 | 8 | undefined;
  period?: number | undefined;
}): string {
  const algorithm = input.algorithm ?? "SHA-1";
  const digits = input.digits ?? 6;
  const period = input.period ?? 30;
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.accountName)}`;
  const params = new URLSearchParams({
    secret: input.secretBase32,
    issuer: input.issuer,
    algorithm: algorithm.replace("-", ""),
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function computeTotpStep(timestampSeconds: number, period = 30): number {
  if (!Number.isFinite(timestampSeconds) || !Number.isInteger(period) || period <= 0) {
    throw new Error("Invalid timestamp or period");
  }
  return Math.floor(timestampSeconds / period);
}

async function generateHotp(
  secretBytes: Uint8Array,
  counter: number,
  algorithm: TotpAlgorithm,
  digits: 6 | 8,
): Promise<string> {
  const ownedSecret = new Uint8Array(secretBytes.byteLength);
  ownedSecret.set(secretBytes);
  const key = await crypto.subtle.importKey(
    "raw",
    ownedSecret,
    { name: "HMAC", hash: algorithm },
    false,
    ["sign"],
  );
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  const big = BigInt(counter);
  view.setUint32(0, Number(big >> 32n), false);
  view.setUint32(4, Number(big & 0xffffffffn), false);

  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes));
  const offset = mac[mac.byteLength - 1]! & 0x0f;
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    ((mac[offset + 1]! & 0xff) << 16) |
    ((mac[offset + 2]! & 0xff) << 8) |
    (mac[offset + 3]! & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

export async function generateTotpCode(
  secret: string | Uint8Array,
  options?: {
    timestampSeconds?: number | undefined;
    period?: number | undefined;
    digits?: 6 | 8 | undefined;
    algorithm?: TotpAlgorithm | undefined;
  },
): Promise<{ code: string; step: number }> {
  const secretBytes = typeof secret === "string" ? base32Decode(secret) : secret;
  if (!secretBytes || secretBytes.byteLength === 0) {
    throw new Error("Invalid TOTP secret");
  }
  const period = options?.period ?? 30;
  const digits = options?.digits ?? 6;
  const algorithm = options?.algorithm ?? "SHA-1";
  const timestampSeconds = options?.timestampSeconds ?? Math.floor(Date.now() / 1000);
  const step = computeTotpStep(timestampSeconds, period);
  const code = await generateHotp(secretBytes, step, algorithm, digits);
  return { code, step };
}

export async function verifyTotpCode(
  secret: string | Uint8Array,
  providedCode: string,
  options?: {
    timestampSeconds?: number | undefined;
    period?: number | undefined;
    digits?: 6 | 8 | undefined;
    algorithm?: TotpAlgorithm | undefined;
    window?: number | undefined;
    lastUsedStep?: number | null | undefined;
  },
): Promise<{ valid: boolean; matchedStep: number | null }> {
  const secretBytes = typeof secret === "string" ? base32Decode(secret) : secret;
  if (!secretBytes || secretBytes.byteLength === 0) {
    return { valid: false, matchedStep: null };
  }
  const digits = options?.digits ?? 6;
  const normalized = providedCode.replace(/\s+/g, "");
  if (normalized.length !== digits || !/^\d+$/.test(normalized)) {
    return { valid: false, matchedStep: null };
  }
  const period = options?.period ?? 30;
  const algorithm = options?.algorithm ?? "SHA-1";
  const window = options?.window ?? 1;
  const timestampSeconds = options?.timestampSeconds ?? Math.floor(Date.now() / 1000);
  const currentStep = computeTotpStep(timestampSeconds, period);
  const providedBytes = textEncoder.encode(normalized);

  let matchedStep: number | null = null;
  for (let delta = -window; delta <= window; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    const expected = await generateHotp(secretBytes, candidateStep, algorithm, digits);
    const match = constantTimeEqual(textEncoder.encode(expected), providedBytes);
    if (match && (options?.lastUsedStep === null || options?.lastUsedStep === undefined || candidateStep > options.lastUsedStep)) {
      if (matchedStep === null || candidateStep > matchedStep) {
        matchedStep = candidateStep;
      }
    }
  }
  return { valid: matchedStep !== null, matchedStep };
}
