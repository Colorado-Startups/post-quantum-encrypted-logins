/**
 * WebAuthn Level 3 registration and authentication ceremony helpers.
 * Advertises ML-DSA (`COSE -49/-48/-50`) first with `EdDSA` (`-8`) and
 * `ES256` (`-7`) fallback, verifies `clientDataJSON`, `rpIdHash`, UP/UV flags,
 * challenge binding, COSE signatures, and signCount clone detection.
 */

import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual } from "../core/pq-crypto.js";
import { decodeCbor, decodeCborPrefix } from "./cbor.js";
import {
  DEFAULT_PUB_KEY_CRED_PARAMS,
  POST_QUANTUM_ONLY_PUB_KEY_CRED_PARAMS,
  isPostQuantumCoseAlg,
  parseCosePublicKey,
  verifyCoseSignature,
  type ParsedCosePublicKey,
  type PubKeyCredParam,
  type SupportedCoseAlg,
} from "./cose.js";

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface PublicKeyCredentialCreationOptionsJson {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: PubKeyCredParam[];
  timeout: number;
  attestation: "none";
  authenticatorSelection: {
    residentKey: "preferred" | "required" | "discouraged";
    requireResidentKey: boolean;
    userVerification: "required" | "preferred" | "discouraged";
  };
  excludeCredentials?: Array<{ type: "public-key"; id: string; transports?: string[] }>;
}

export interface PublicKeyCredentialRequestOptionsJson {
  challenge: string;
  rpId: string;
  timeout: number;
  userVerification: "required" | "preferred" | "discouraged";
  allowCredentials?: Array<{ type: "public-key"; id: string; transports?: string[] }>;
}

export interface RegistrationResponseJson {
  id: string;
  rawId?: string | undefined;
  type: "public-key";
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: string[] | undefined;
  };
}

export interface AuthenticationResponseJson {
  id: string;
  rawId?: string | undefined;
  type: "public-key";
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string | null | undefined;
  };
}

export interface ParsedAuthenticatorData {
  rpIdHash: Uint8Array<ArrayBuffer>;
  flags: number;
  userPresent: boolean;
  userVerified: boolean;
  backupEligible: boolean;
  backupState: boolean;
  attestedCredentialDataIncluded: boolean;
  signCount: number;
  aaguid: string | null;
  credentialId: Uint8Array<ArrayBuffer> | null;
  credentialPublicKeyCose: Uint8Array<ArrayBuffer> | null;
}

export type VerifyRegistrationResult =
  | {
      ok: true;
      credentialId: string;
      coseAlg: SupportedCoseAlg;
      isPostQuantum: boolean;
      publicKeyCose: string;
      parsedKey: ParsedCosePublicKey;
      signCount: number;
      aaguid: string | null;
      backupEligible: boolean;
      backupState: boolean;
      transports: string[];
    }
  | {
      ok: false;
      code:
        | "INVALID_RESPONSE"
        | "INVALID_CLIENT_DATA"
        | "CHALLENGE_MISMATCH"
        | "ORIGIN_MISMATCH"
        | "CROSS_ORIGIN_REJECTED"
        | "RP_ID_MISMATCH"
        | "USER_PRESENCE_REQUIRED"
        | "USER_VERIFICATION_REQUIRED"
        | "MISSING_ATTESTED_CREDENTIAL"
        | "CREDENTIAL_ID_MISMATCH"
        | "INVALID_COSE_KEY"
        | "POST_QUANTUM_REQUIRED";
      message: string;
    };

export type VerifyAuthenticationResult =
  | {
      ok: true;
      credentialId: string;
      signCount: number;
      backupEligible: boolean;
      backupState: boolean;
    }
  | {
      ok: false;
      code:
        | "INVALID_RESPONSE"
        | "INVALID_CLIENT_DATA"
        | "CHALLENGE_MISMATCH"
        | "ORIGIN_MISMATCH"
        | "CROSS_ORIGIN_REJECTED"
        | "RP_ID_MISMATCH"
        | "USER_PRESENCE_REQUIRED"
        | "USER_VERIFICATION_REQUIRED"
        | "SIGN_COUNT_REPLAY"
        | "INVALID_COSE_KEY"
        | "INVALID_SIGNATURE";
      message: string;
    };

function toOwnedBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function formatUuid(bytes: Uint8Array): string {
  const h = bytesToHex(bytes);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

async function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest("SHA-256", toOwnedBytes(bytes));
  return new Uint8Array(digest);
}

export function generateWebAuthnChallenge(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function createRegistrationOptions(input: {
  rpId: string;
  rpName: string;
  userId: string;
  userName: string;
  userDisplayName: string;
  challenge?: string | undefined;
  timeoutMs?: number | undefined;
  requirePostQuantum?: boolean | undefined;
  userVerification?: "required" | "preferred" | "discouraged" | undefined;
  residentKey?: "preferred" | "required" | "discouraged" | undefined;
  excludeCredentialIds?: readonly string[] | undefined;
}): PublicKeyCredentialCreationOptionsJson {
  const challenge = input.challenge ?? generateWebAuthnChallenge(32);
  const residentKey = input.residentKey ?? "preferred";
  const userVerification = input.userVerification ?? "preferred";
  const params = input.requirePostQuantum
    ? [...POST_QUANTUM_ONLY_PUB_KEY_CRED_PARAMS]
    : [...DEFAULT_PUB_KEY_CRED_PARAMS];

  const options: PublicKeyCredentialCreationOptionsJson = {
    challenge,
    rp: { id: input.rpId, name: input.rpName },
    user: {
      id: bytesToBase64Url(textEncoder.encode(input.userId)),
      name: input.userName,
      displayName: input.userDisplayName,
    },
    pubKeyCredParams: params,
    timeout: input.timeoutMs ?? 60_000,
    attestation: "none",
    authenticatorSelection: {
      residentKey,
      requireResidentKey: residentKey === "required",
      userVerification,
    },
  };

  if (input.excludeCredentialIds && input.excludeCredentialIds.length > 0) {
    options.excludeCredentials = input.excludeCredentialIds.map((id) => ({
      type: "public-key",
      id,
    }));
  }
  return options;
}

export function createAuthenticationOptions(input: {
  rpId: string;
  challenge?: string | undefined;
  timeoutMs?: number | undefined;
  userVerification?: "required" | "preferred" | "discouraged" | undefined;
  allowCredentialIds?: readonly string[] | undefined;
}): PublicKeyCredentialRequestOptionsJson {
  const options: PublicKeyCredentialRequestOptionsJson = {
    challenge: input.challenge ?? generateWebAuthnChallenge(32),
    rpId: input.rpId,
    timeout: input.timeoutMs ?? 60_000,
    userVerification: input.userVerification ?? "preferred",
  };
  if (input.allowCredentialIds && input.allowCredentialIds.length > 0) {
    options.allowCredentials = input.allowCredentialIds.map((id) => ({
      type: "public-key",
      id,
    }));
  }
  return options;
}

export function parseAuthenticatorData(authData: Uint8Array): ParsedAuthenticatorData {
  if (authData.byteLength < 37) {
    throw new Error("authenticatorData must be at least 37 bytes");
  }
  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32]!;
  const signCount = view.getUint32(33, false);

  const userPresent = (flags & FLAG_UP) !== 0;
  const userVerified = (flags & FLAG_UV) !== 0;
  const backupEligible = (flags & FLAG_BE) !== 0;
  const backupState = (flags & FLAG_BS) !== 0;
  const attestedCredentialDataIncluded = (flags & FLAG_AT) !== 0;

  let aaguid: string | null = null;
  let credentialId: Uint8Array<ArrayBuffer> | null = null;
  let credentialPublicKeyCose: Uint8Array<ArrayBuffer> | null = null;

  if (attestedCredentialDataIncluded) {
    if (authData.byteLength < 55) {
      throw new Error("Truncated attested credential data");
    }
    aaguid = formatUuid(authData.subarray(37, 53));
    const credIdLen = view.getUint16(53, false);
    const credIdStart = 55;
    const credIdEnd = credIdStart + credIdLen;
    if (credIdLen === 0 || credIdEnd >= authData.byteLength) {
      throw new Error("Invalid credentialId length in authenticatorData");
    }
    credentialId = authData.slice(credIdStart, credIdEnd);
    const keySlice = authData.subarray(credIdEnd);
    const { bytesRead } = decodeCborPrefix(keySlice);
    credentialPublicKeyCose = keySlice.slice(0, bytesRead);
  }

  return {
    rpIdHash,
    flags,
    userPresent,
    userVerified,
    backupEligible,
    backupState,
    attestedCredentialDataIncluded,
    signCount,
    aaguid,
    credentialId,
    credentialPublicKeyCose,
  };
}

interface ValidatedClientData {
  bytes: Uint8Array<ArrayBuffer>;
}

function validateClientData(
  clientDataB64: string,
  expectedType: "webauthn.create" | "webauthn.get",
  expectedChallenge: string,
  expectedOrigin: string,
):
  | { ok: true; data: ValidatedClientData }
  | {
      ok: false;
      code:
        | "INVALID_CLIENT_DATA"
        | "CHALLENGE_MISMATCH"
        | "ORIGIN_MISMATCH"
        | "CROSS_ORIGIN_REJECTED";
      message: string;
    } {
  const bytes = base64UrlToBytes(clientDataB64);
  if (!bytes || bytes.byteLength === 0 || bytes.byteLength > 8192) {
    return { ok: false, code: "INVALID_CLIENT_DATA", message: "Malformed clientDataJSON encoding" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(bytes));
  } catch {
    return { ok: false, code: "INVALID_CLIENT_DATA", message: "clientDataJSON is not valid UTF-8 JSON" };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, code: "INVALID_CLIENT_DATA", message: "clientDataJSON must be an object" };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj["type"] !== expectedType) {
    return { ok: false, code: "INVALID_CLIENT_DATA", message: `Expected type ${expectedType}` };
  }
  if (obj["crossOrigin"] === true) {
    return { ok: false, code: "CROSS_ORIGIN_REJECTED", message: "Cross-origin WebAuthn ceremonies are rejected" };
  }
  if (typeof obj["origin"] !== "string" || obj["origin"] !== expectedOrigin) {
    return { ok: false, code: "ORIGIN_MISMATCH", message: "WebAuthn origin does not match expected origin" };
  }
  const receivedChallenge =
    typeof obj["challenge"] === "string" ? base64UrlToBytes(obj["challenge"]) : null;
  const expectedChallengeBytes = base64UrlToBytes(expectedChallenge);
  if (
    !receivedChallenge ||
    !expectedChallengeBytes ||
    !constantTimeEqual(receivedChallenge, expectedChallengeBytes)
  ) {
    return { ok: false, code: "CHALLENGE_MISMATCH", message: "WebAuthn challenge mismatch" };
  }
  return { ok: true, data: { bytes } };
}

export async function verifyRegistrationResponse(input: {
  response: RegistrationResponseJson;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  requireUserVerification?: boolean | undefined;
  requirePostQuantum?: boolean | undefined;
}): Promise<VerifyRegistrationResult> {
  if (
    input.response?.type !== "public-key" ||
    !input.response.id ||
    !input.response.response ||
    typeof input.response.response !== "object" ||
    typeof input.response.response.clientDataJSON !== "string" ||
    typeof input.response.response.attestationObject !== "string"
  ) {
    return { ok: false, code: "INVALID_RESPONSE", message: "Invalid registration response shape" };
  }
  if (input.response.rawId && input.response.rawId !== input.response.id) {
    return { ok: false, code: "CREDENTIAL_ID_MISMATCH", message: "rawId does not match id" };
  }

  const cdCheck = validateClientData(
    input.response.response.clientDataJSON,
    "webauthn.create",
    input.expectedChallenge,
    input.expectedOrigin,
  );
  if (!cdCheck.ok) return cdCheck;

  const attBytes = base64UrlToBytes(input.response.response.attestationObject);
  if (!attBytes) {
    return { ok: false, code: "INVALID_RESPONSE", message: "Malformed attestationObject encoding" };
  }
  let authDataBytes: Uint8Array;
  try {
    const attObj = decodeCbor(attBytes);
    if (!(attObj instanceof Map)) {
      return { ok: false, code: "INVALID_RESPONSE", message: "attestationObject must be a CBOR map" };
    }
    const rawAuthData = attObj.get("authData");
    if (!(rawAuthData instanceof Uint8Array)) {
      return { ok: false, code: "INVALID_RESPONSE", message: "attestationObject missing authData" };
    }
    authDataBytes = rawAuthData;
  } catch (err) {
    return {
      ok: false,
      code: "INVALID_RESPONSE",
      message: err instanceof Error ? err.message : "Invalid attestationObject CBOR",
    };
  }

  let authData: ParsedAuthenticatorData;
  try {
    authData = parseAuthenticatorData(authDataBytes);
  } catch (err) {
    return {
      ok: false,
      code: "INVALID_RESPONSE",
      message: err instanceof Error ? err.message : "Invalid authenticatorData",
    };
  }

  const expectedRpHash = await sha256Bytes(textEncoder.encode(input.expectedRpId));
  if (!constantTimeEqual(authData.rpIdHash, expectedRpHash)) {
    return { ok: false, code: "RP_ID_MISMATCH", message: "authenticatorData rpIdHash mismatch" };
  }
  if (!authData.userPresent) {
    return { ok: false, code: "USER_PRESENCE_REQUIRED", message: "User presence flag (UP) is not set" };
  }
  if (input.requireUserVerification && !authData.userVerified) {
    return { ok: false, code: "USER_VERIFICATION_REQUIRED", message: "User verification flag (UV) is not set" };
  }
  if (!authData.attestedCredentialDataIncluded || !authData.credentialId || !authData.credentialPublicKeyCose) {
    return { ok: false, code: "MISSING_ATTESTED_CREDENTIAL", message: "Attested credential data missing" };
  }

  const credIdB64 = bytesToBase64Url(authData.credentialId);
  if (credIdB64 !== input.response.id) {
    return { ok: false, code: "CREDENTIAL_ID_MISMATCH", message: "Credential ID does not match authData" };
  }

  let parsedKey: ParsedCosePublicKey;
  try {
    parsedKey = parseCosePublicKey(authData.credentialPublicKeyCose);
  } catch (err) {
    return {
      ok: false,
      code: "INVALID_COSE_KEY",
      message: err instanceof Error ? err.message : "Unsupported or malformed COSE public key",
    };
  }

  const isPq = isPostQuantumCoseAlg(parsedKey.alg);
  if (input.requirePostQuantum && !isPq) {
    return {
      ok: false,
      code: "POST_QUANTUM_REQUIRED",
      message: "Policy requires a post-quantum ML-DSA passkey (-49, -48, or -50)",
    };
  }

  return {
    ok: true,
    credentialId: credIdB64,
    coseAlg: parsedKey.alg,
    isPostQuantum: isPq,
    publicKeyCose: bytesToBase64Url(authData.credentialPublicKeyCose),
    parsedKey,
    signCount: authData.signCount,
    aaguid: authData.aaguid,
    backupEligible: authData.backupEligible,
    backupState: authData.backupState,
    transports: Array.isArray(input.response.response.transports)
      ? input.response.response.transports.filter((t): t is string => typeof t === "string").slice(0, 8)
      : [],
  };
}

export async function verifyAuthenticationResponse(input: {
  response: AuthenticationResponseJson;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  storedPublicKeyCose: string;
  storedSignCount: number;
  requireUserVerification?: boolean | undefined;
}): Promise<VerifyAuthenticationResult> {
  if (
    input.response?.type !== "public-key" ||
    !input.response.id ||
    !input.response.response ||
    typeof input.response.response !== "object" ||
    typeof input.response.response.clientDataJSON !== "string" ||
    typeof input.response.response.authenticatorData !== "string" ||
    typeof input.response.response.signature !== "string"
  ) {
    return { ok: false, code: "INVALID_RESPONSE", message: "Invalid authentication response shape" };
  }
  if (input.response.rawId && input.response.rawId !== input.response.id) {
    return { ok: false, code: "INVALID_RESPONSE", message: "rawId does not match id" };
  }

  const cdCheck = validateClientData(
    input.response.response.clientDataJSON,
    "webauthn.get",
    input.expectedChallenge,
    input.expectedOrigin,
  );
  if (!cdCheck.ok) return cdCheck;

  const authDataBytes = base64UrlToBytes(input.response.response.authenticatorData);
  const sigBytes = base64UrlToBytes(input.response.response.signature);
  const coseBytes = base64UrlToBytes(input.storedPublicKeyCose);
  if (!authDataBytes || !sigBytes || !coseBytes) {
    return { ok: false, code: "INVALID_RESPONSE", message: "Malformed assertion encoding" };
  }

  let authData: ParsedAuthenticatorData;
  try {
    authData = parseAuthenticatorData(authDataBytes);
  } catch (err) {
    return {
      ok: false,
      code: "INVALID_RESPONSE",
      message: err instanceof Error ? err.message : "Invalid authenticatorData",
    };
  }

  const expectedRpHash = await sha256Bytes(textEncoder.encode(input.expectedRpId));
  if (!constantTimeEqual(authData.rpIdHash, expectedRpHash)) {
    return { ok: false, code: "RP_ID_MISMATCH", message: "authenticatorData rpIdHash mismatch" };
  }
  if (!authData.userPresent) {
    return { ok: false, code: "USER_PRESENCE_REQUIRED", message: "User presence flag (UP) is not set" };
  }
  if (input.requireUserVerification && !authData.userVerified) {
    return { ok: false, code: "USER_VERIFICATION_REQUIRED", message: "User verification flag (UV) is not set" };
  }

  if (
    (input.storedSignCount > 0 || authData.signCount > 0) &&
    authData.signCount <= input.storedSignCount
  ) {
    return { ok: false, code: "SIGN_COUNT_REPLAY", message: "Authenticator signCount did not advance" };
  }

  let parsedKey: ParsedCosePublicKey;
  try {
    parsedKey = parseCosePublicKey(coseBytes);
  } catch (err) {
    return {
      ok: false,
      code: "INVALID_COSE_KEY",
      message: err instanceof Error ? err.message : "Stored COSE key is invalid",
    };
  }

  const clientDataHash = await sha256Bytes(cdCheck.data.bytes);
  const signedData = new Uint8Array(authDataBytes.byteLength + clientDataHash.byteLength);
  signedData.set(authDataBytes, 0);
  signedData.set(clientDataHash, authDataBytes.byteLength);

  let valid = false;
  try {
    valid = await verifyCoseSignature(parsedKey, sigBytes, signedData);
  } catch {
    return { ok: false, code: "INVALID_SIGNATURE", message: "Signature verification failed" };
  }
  if (!valid) {
    return { ok: false, code: "INVALID_SIGNATURE", message: "Invalid assertion signature" };
  }

  return {
    ok: true,
    credentialId: input.response.id,
    signCount: authData.signCount,
    backupEligible: authData.backupEligible,
    backupState: authData.backupState,
  };
}
