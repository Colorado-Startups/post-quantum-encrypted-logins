/**
 * IANA COSE key parsing, encoding, and native WebCrypto verification for
 * WebAuthn Level 3 post-quantum ML-DSA (`-49`, `-48`, `-50`, RFC 9964 `AKP`)
 * with classical `EdDSA` (`-8`) and `ES256` (`-7`) fallback.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

import { decodeCbor, encodeCbor, type CborValue } from "./cbor.js";

// IANA COSE Algorithm Identifiers
export const COSE_ALG_ML_DSA_44 = -48 as const;
export const COSE_ALG_ML_DSA_65 = -49 as const;
export const COSE_ALG_ML_DSA_87 = -50 as const;
export const COSE_ALG_EDDSA = -8 as const;
export const COSE_ALG_ES256 = -7 as const;

// IANA COSE Key Types
export const COSE_KTY_OKP = 1 as const;
export const COSE_KTY_EC2 = 2 as const;
export const COSE_KTY_AKP = 7 as const; // RFC 9964 Algorithm Key Pair

// IANA COSE Curves
export const COSE_CRV_P256 = 1 as const;
export const COSE_CRV_ED25519 = 6 as const;

export type SupportedCoseAlg =
  | typeof COSE_ALG_ML_DSA_44
  | typeof COSE_ALG_ML_DSA_65
  | typeof COSE_ALG_ML_DSA_87
  | typeof COSE_ALG_EDDSA
  | typeof COSE_ALG_ES256;

export type PostQuantumCoseAlg =
  | typeof COSE_ALG_ML_DSA_44
  | typeof COSE_ALG_ML_DSA_65
  | typeof COSE_ALG_ML_DSA_87;

export interface PubKeyCredParam {
  type: "public-key";
  alg: SupportedCoseAlg;
}

/**
 * Default WebAuthn `pubKeyCredParams` advertising ML-DSA first
 * (`-49` ML-DSA-65, `-48` ML-DSA-44, `-50` ML-DSA-87) with classical
 * `EdDSA` (`-8`) and `ES256` (`-7`) fallback.
 */
export const DEFAULT_PUB_KEY_CRED_PARAMS: readonly PubKeyCredParam[] = [
  { type: "public-key", alg: COSE_ALG_ML_DSA_65 },
  { type: "public-key", alg: COSE_ALG_ML_DSA_44 },
  { type: "public-key", alg: COSE_ALG_ML_DSA_87 },
  { type: "public-key", alg: COSE_ALG_EDDSA },
  { type: "public-key", alg: COSE_ALG_ES256 },
];

/**
 * Strict post-quantum-only `pubKeyCredParams`.
 */
export const POST_QUANTUM_ONLY_PUB_KEY_CRED_PARAMS: readonly PubKeyCredParam[] = [
  { type: "public-key", alg: COSE_ALG_ML_DSA_65 },
  { type: "public-key", alg: COSE_ALG_ML_DSA_44 },
  { type: "public-key", alg: COSE_ALG_ML_DSA_87 },
];

export const ML_DSA_PUBLIC_KEY_LENGTHS: Readonly<Record<PostQuantumCoseAlg, number>> = {
  [COSE_ALG_ML_DSA_44]: 1312,
  [COSE_ALG_ML_DSA_65]: 1952,
  [COSE_ALG_ML_DSA_87]: 2592,
};

export const ML_DSA_WEBCRYPTO_NAMES: Readonly<Record<PostQuantumCoseAlg, string>> = {
  [COSE_ALG_ML_DSA_44]: "ML-DSA-44",
  [COSE_ALG_ML_DSA_65]: "ML-DSA-65",
  [COSE_ALG_ML_DSA_87]: "ML-DSA-87",
};

export type ParsedCosePublicKey =
  | {
      kty: typeof COSE_KTY_AKP;
      alg: PostQuantumCoseAlg;
      pub: Uint8Array<ArrayBuffer>;
    }
  | {
      kty: typeof COSE_KTY_OKP;
      alg: typeof COSE_ALG_EDDSA;
      crv: typeof COSE_CRV_ED25519;
      x: Uint8Array<ArrayBuffer>;
    }
  | {
      kty: typeof COSE_KTY_EC2;
      alg: typeof COSE_ALG_ES256;
      crv: typeof COSE_CRV_P256;
      x: Uint8Array<ArrayBuffer>;
      y: Uint8Array<ArrayBuffer>;
    };

function toOwnedBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export function isPostQuantumCoseAlg(alg: number): alg is PostQuantumCoseAlg {
  return (
    alg === COSE_ALG_ML_DSA_44 || alg === COSE_ALG_ML_DSA_65 || alg === COSE_ALG_ML_DSA_87
  );
}

export function isSupportedCoseAlg(alg: number): alg is SupportedCoseAlg {
  return isPostQuantumCoseAlg(alg) || alg === COSE_ALG_EDDSA || alg === COSE_ALG_ES256;
}

export function parseCosePublicKey(coseBytes: Uint8Array): ParsedCosePublicKey {
  const decoded = decodeCbor(coseBytes);
  if (!(decoded instanceof Map)) {
    throw new Error("COSE_Key must be a CBOR map");
  }
  const kty = decoded.get(1);
  const alg = decoded.get(3);

  if (kty === COSE_KTY_AKP) {
    if (decoded.has(-2)) {
      throw new Error("AKP COSE public key must not contain private seed parameter (-2)");
    }
    if (!isPostQuantumCoseAlg(typeof alg === "number" ? alg : Number.NaN)) {
      throw new Error(`Unsupported AKP ML-DSA COSE alg: ${String(alg)}`);
    }
    const pub = decoded.get(-1);
    const expectedLen = ML_DSA_PUBLIC_KEY_LENGTHS[alg as PostQuantumCoseAlg];
    if (!(pub instanceof Uint8Array) || pub.byteLength !== expectedLen) {
      throw new Error(`Invalid AKP ML-DSA public key length: expected ${expectedLen} bytes`);
    }
    return {
      kty: COSE_KTY_AKP,
      alg: alg as PostQuantumCoseAlg,
      pub: toOwnedBytes(pub),
    };
  }

  if (kty === COSE_KTY_OKP) {
    if (decoded.has(-4)) {
      throw new Error("OKP COSE public key must not contain private parameter (-4)");
    }
    if (alg !== COSE_ALG_EDDSA) {
      throw new Error(`Unsupported OKP COSE alg: ${String(alg)}`);
    }
    const crv = decoded.get(-1);
    const x = decoded.get(-2);
    if (crv !== COSE_CRV_ED25519) {
      throw new Error(`Unsupported OKP curve: ${String(crv)}`);
    }
    if (!(x instanceof Uint8Array) || x.byteLength !== 32) {
      throw new Error("Ed25519 OKP public key x must be 32 bytes");
    }
    return {
      kty: COSE_KTY_OKP,
      alg: COSE_ALG_EDDSA,
      crv: COSE_CRV_ED25519,
      x: toOwnedBytes(x),
    };
  }

  if (kty === COSE_KTY_EC2) {
    if (decoded.has(-4)) {
      throw new Error("EC2 COSE public key must not contain private parameter (-4)");
    }
    if (alg !== COSE_ALG_ES256) {
      throw new Error(`Unsupported EC2 COSE alg: ${String(alg)}`);
    }
    const crv = decoded.get(-1);
    const x = decoded.get(-2);
    const y = decoded.get(-3);
    if (crv !== COSE_CRV_P256) {
      throw new Error(`Unsupported EC2 curve: ${String(crv)}`);
    }
    if (
      !(x instanceof Uint8Array) ||
      x.byteLength !== 32 ||
      !(y instanceof Uint8Array) ||
      y.byteLength !== 32
    ) {
      throw new Error("ES256 EC2 public key coordinates x and y must be 32 bytes each");
    }
    return {
      kty: COSE_KTY_EC2,
      alg: COSE_ALG_ES256,
      crv: COSE_CRV_P256,
      x: toOwnedBytes(x),
      y: toOwnedBytes(y),
    };
  }

  throw new Error(`Unsupported COSE key type: ${String(kty)}`);
}

export function encodeCosePublicKey(key: ParsedCosePublicKey): Uint8Array<ArrayBuffer> {
  const map = new Map<CborValue, CborValue>();
  map.set(1, key.kty);
  map.set(3, key.alg);
  if (key.kty === COSE_KTY_AKP) {
    map.set(-1, key.pub);
  } else if (key.kty === COSE_KTY_OKP) {
    map.set(-1, key.crv);
    map.set(-2, key.x);
  } else {
    map.set(-1, key.crv);
    map.set(-2, key.x);
    map.set(-3, key.y);
  }
  return encodeCbor(map);
}

/**
 * Strictly decodes an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { r, s }`)
 * into fixed-width IEEE P1363 format (`r || s`). Rejects trailing bytes,
 * non-minimal length encodings, and negative/zero integers.
 */
export function derEcdsaSigToP1363(
  der: Uint8Array,
  componentBytes = 32,
): Uint8Array<ArrayBuffer> {
  let offset = 0;
  const readLen = (): number => {
    if (offset >= der.byteLength) throw new Error("Truncated DER length");
    const first = der[offset++]!;
    if ((first & 0x80) === 0) return first;
    const count = first & 0x7f;
    if (count === 0 || count > 2 || offset + count > der.byteLength) {
      throw new Error("Invalid DER length encoding");
    }
    let len = 0;
    for (let i = 0; i < count; i++) {
      len = (len << 8) | der[offset++]!;
    }
    if (len < 128) throw new Error("Non-minimal DER length encoding");
    return len;
  };

  if (der.byteLength < 8 || der[offset++] !== 0x30) {
    throw new Error("Invalid DER SEQUENCE tag");
  }
  const seqLen = readLen();
  if (offset + seqLen !== der.byteLength) {
    throw new Error("DER SEQUENCE length mismatch");
  }

  const readInt = (): Uint8Array => {
    if (offset >= der.byteLength || der[offset++] !== 0x02) {
      throw new Error("Invalid DER INTEGER tag");
    }
    const len = readLen();
    if (len === 0 || offset + len > der.byteLength) {
      throw new Error("Invalid DER INTEGER length");
    }
    const slice = der.subarray(offset, offset + len);
    offset += len;
    if ((slice[0]! & 0x80) !== 0) throw new Error("Negative DER INTEGER");
    if (len > 1 && slice[0] === 0 && (slice[1]! & 0x80) === 0) {
      throw new Error("Non-minimal DER INTEGER padding");
    }
    let trimmed = slice;
    if (trimmed.byteLength === componentBytes + 1 && trimmed[0] === 0) {
      trimmed = trimmed.subarray(1);
    }
    if (trimmed.byteLength > componentBytes) {
      throw new Error("DER INTEGER exceeds component width");
    }
    if (trimmed.every((b) => b === 0)) {
      throw new Error("Zero DER ECDSA integer");
    }
    const out = new Uint8Array(componentBytes);
    out.set(trimmed, componentBytes - trimmed.byteLength);
    return out;
  };

  const r = readInt();
  const s = readInt();
  if (offset !== der.byteLength) {
    throw new Error("Trailing bytes in DER ECDSA signature");
  }

  const p1363 = new Uint8Array(componentBytes * 2);
  p1363.set(r, 0);
  p1363.set(s, componentBytes);
  return p1363;
}

export async function importCosePublicKey(parsed: ParsedCosePublicKey): Promise<CryptoKey> {
  if (parsed.kty === COSE_KTY_AKP) {
    const algName = ML_DSA_WEBCRYPTO_NAMES[parsed.alg];
    return await crypto.subtle.importKey(
      "raw-public" as "raw",
      parsed.pub,
      algName as AlgorithmIdentifier,
      true,
      ["verify"],
    );
  }
  if (parsed.kty === COSE_KTY_OKP) {
    return await crypto.subtle.importKey("raw", parsed.x, { name: "Ed25519" }, true, ["verify"]);
  }
  const uncompressed = new Uint8Array(65);
  uncompressed[0] = 0x04;
  uncompressed.set(parsed.x, 1);
  uncompressed.set(parsed.y, 33);
  return await crypto.subtle.importKey(
    "raw",
    uncompressed,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
}

export async function verifyCoseSignature(
  parsed: ParsedCosePublicKey,
  signature: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  const key = await importCosePublicKey(parsed);
  const ownedData = toOwnedBytes(data);
  if (parsed.kty === COSE_KTY_AKP) {
    const algName = ML_DSA_WEBCRYPTO_NAMES[parsed.alg];
    return await crypto.subtle.verify(
      algName as AlgorithmIdentifier,
      key,
      toOwnedBytes(signature),
      ownedData,
    );
  }
  if (parsed.kty === COSE_KTY_OKP) {
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toOwnedBytes(signature),
      ownedData,
    );
  }
  let p1363: Uint8Array<ArrayBuffer>;
  if (signature[0] === 0x30) {
    try {
      p1363 = derEcdsaSigToP1363(signature, 32);
    } catch {
      if (signature.byteLength !== 64) {
        throw new Error("Invalid DER ECDSA signature");
      }
      p1363 = toOwnedBytes(signature);
    }
  } else if (signature.byteLength === 64) {
    p1363 = toOwnedBytes(signature);
  } else {
    p1363 = derEcdsaSigToP1363(signature, 32);
  }
  return await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    p1363,
    ownedData,
  );
}
