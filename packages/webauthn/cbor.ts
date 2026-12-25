/**
 * Strict, minimal RFC 8949 CBOR encoder/decoder for WebAuthn attestation
 * objects and COSE public keys. Rejects indefinite lengths, excessive nesting,
 * and oversized inputs. Zero runtime dependencies and zero `node:*` imports.
 */

export type CborValue =
  | number
  | bigint
  | boolean
  | null
  | Uint8Array
  | string
  | CborValue[]
  | Map<CborValue, CborValue>;

export interface CborDecodeOptions {
  maxBytes?: number | undefined;
  maxDepth?: number | undefined;
}

const DEFAULT_MAX_BYTES = 65_536;
const DEFAULT_MAX_DEPTH = 8;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class CborReader {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;
  private readonly maxDepth: number;
  public offset = 0;

  constructor(bytes: Uint8Array, maxDepth: number) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.maxDepth = maxDepth;
  }

  private ensure(count: number): void {
    if (count < 0 || this.offset + count > this.bytes.byteLength) {
      throw new Error("CBOR input truncated");
    }
  }

  private readUint(additionalInfo: number): number | bigint {
    if (additionalInfo < 24) return additionalInfo;
    if (additionalInfo === 24) {
      this.ensure(1);
      const val = this.bytes[this.offset]!;
      this.offset += 1;
      return val;
    }
    if (additionalInfo === 25) {
      this.ensure(2);
      const val = this.view.getUint16(this.offset, false);
      this.offset += 2;
      return val;
    }
    if (additionalInfo === 26) {
      this.ensure(4);
      const val = this.view.getUint32(this.offset, false);
      this.offset += 4;
      return val;
    }
    if (additionalInfo === 27) {
      this.ensure(8);
      const val = this.view.getBigUint64(this.offset, false);
      this.offset += 8;
      if (val <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(val);
      return val;
    }
    if (additionalInfo === 31) {
      throw new Error("Indefinite-length CBOR items are not permitted");
    }
    throw new Error(`Invalid CBOR additional info: ${additionalInfo}`);
  }

  private readLength(additionalInfo: number): number {
    const raw = this.readUint(additionalInfo);
    if (typeof raw === "bigint" || raw < 0 || raw > this.bytes.byteLength) {
      throw new Error("CBOR length exceeds input size");
    }
    return raw;
  }

  readItem(depth: number): CborValue {
    if (depth > this.maxDepth) {
      throw new Error("CBOR nesting depth exceeded");
    }
    this.ensure(1);
    const initial = this.bytes[this.offset]!;
    this.offset += 1;
    const major = initial >> 5;
    const ai = initial & 0x1f;

    switch (major) {
      case 0: {
        return this.readUint(ai);
      }
      case 1: {
        const mag = this.readUint(ai);
        if (typeof mag === "bigint") return -1n - mag;
        const val = -1 - mag;
        if (!Number.isSafeInteger(val)) return -1n - BigInt(mag);
        return val;
      }
      case 2: {
        const len = this.readLength(ai);
        this.ensure(len);
        const slice = this.bytes.slice(this.offset, this.offset + len);
        this.offset += len;
        return slice;
      }
      case 3: {
        const len = this.readLength(ai);
        this.ensure(len);
        const slice = this.bytes.subarray(this.offset, this.offset + len);
        this.offset += len;
        return textDecoder.decode(slice);
      }
      case 4: {
        const len = this.readLength(ai);
        const arr: CborValue[] = [];
        for (let i = 0; i < len; i++) {
          arr.push(this.readItem(depth + 1));
        }
        return arr;
      }
      case 5: {
        const len = this.readLength(ai);
        const map = new Map<CborValue, CborValue>();
        for (let i = 0; i < len; i++) {
          const key = this.readItem(depth + 1);
          const value = this.readItem(depth + 1);
          if (map.has(key)) {
            throw new Error("Duplicate CBOR map key");
          }
          map.set(key, value);
        }
        return map;
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        throw new Error(`Unsupported CBOR simple/float value: ${ai}`);
      }
      default:
        throw new Error(`Unsupported CBOR major type: ${major}`);
    }
  }
}

export function decodeCborPrefix(
  bytes: Uint8Array,
  options?: CborDecodeOptions,
): { value: CborValue; bytesRead: number } {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_DEPTH;
  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    throw new Error("CBOR payload is empty or exceeds maximum allowed size");
  }
  const reader = new CborReader(bytes, maxDepth);
  const value = reader.readItem(0);
  return { value, bytesRead: reader.offset };
}

export function decodeCbor(bytes: Uint8Array, options?: CborDecodeOptions): CborValue {
  const { value, bytesRead } = decodeCborPrefix(bytes, options);
  if (bytesRead !== bytes.byteLength) {
    throw new Error("Unexpected trailing bytes after CBOR item");
  }
  return value;
}

function encodeHeader(major: number, value: number | bigint, out: number[]): void {
  const prefix = major << 5;
  const n = typeof value === "bigint" ? value : BigInt(value);
  if (n < 0n) {
    throw new Error("CBOR header value must be non-negative");
  }
  if (n < 24n) {
    out.push(prefix | Number(n));
  } else if (n <= 0xffn) {
    out.push(prefix | 24, Number(n));
  } else if (n <= 0xffffn) {
    const v = Number(n);
    out.push(prefix | 25, (v >> 8) & 0xff, v & 0xff);
  } else if (n <= 0xffffffffn) {
    const v = Number(n);
    out.push(
      prefix | 26,
      (v >>> 24) & 0xff,
      (v >>> 16) & 0xff,
      (v >>> 8) & 0xff,
      v & 0xff,
    );
  } else {
    out.push(prefix | 27);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((n >> shift) & 0xffn));
    }
  }
}

function encodeItem(value: CborValue, out: number[]): void {
  if (value === null) {
    out.push(0xf6);
    return;
  }
  if (typeof value === "boolean") {
    out.push(value ? 0xf5 : 0xf4);
    return;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error("CBOR encoder only supports safe integers");
    }
    if (value >= 0) {
      encodeHeader(0, value, out);
    } else {
      encodeHeader(1, -1 - value, out);
    }
    return;
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      encodeHeader(0, value, out);
    } else {
      encodeHeader(1, -1n - value, out);
    }
    return;
  }
  if (value instanceof Uint8Array) {
    encodeHeader(2, value.byteLength, out);
    for (let i = 0; i < value.byteLength; i++) out.push(value[i]!);
    return;
  }
  if (typeof value === "string") {
    const utf8 = textEncoder.encode(value);
    encodeHeader(3, utf8.byteLength, out);
    for (let i = 0; i < utf8.byteLength; i++) out.push(utf8[i]!);
    return;
  }
  if (Array.isArray(value)) {
    encodeHeader(4, value.length, out);
    for (const item of value) encodeItem(item, out);
    return;
  }
  if (value instanceof Map) {
    encodeHeader(5, value.size, out);
    for (const [k, v] of value.entries()) {
      encodeItem(k, out);
      encodeItem(v, out);
    }
    return;
  }
  throw new Error("Unsupported CBOR value type");
}

export function encodeCbor(value: CborValue): Uint8Array<ArrayBuffer> {
  const out: number[] = [];
  encodeItem(value, out);
  return new Uint8Array(out);
}
