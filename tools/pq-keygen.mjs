#!/usr/bin/env node
// Zero-dependency post-quantum key and pepper generator using Node >= 26 native
// WebCrypto (ML-DSA-65 / ML-KEM-768 / CSPRNG). Prints ONLY public metadata /
// JWK to stdout and pipes secret material directly to `wrangler secret put`
// stdin or an explicit 0600 file so raw seeds never touch terminal history or logs.
//
// Usage:
//   node tools/pq-keygen.mjs --type ml-dsa-65 --dry-run
//   node tools/pq-keygen.mjs --type ml-dsa-65 --kid dsa-v2 --wrangler
//   node tools/pq-keygen.mjs --type ml-kem-768 --kid kem-v2 --wrangler --env production
//   node tools/pq-keygen.mjs --type pepper --out-file ./pepper.secret
//   node tools/pq-keygen.mjs --self-test

import { spawnSync } from "node:child_process";
import { closeSync, constants, existsSync, fchmodSync, openSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const require = createRequire(import.meta.url);

const ML_DSA_65_SEED_BYTES = 32;
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const ML_KEM_768_SEED_BYTES = 64;
const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
const PEPPER_BYTES = 32;

const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const SECRET_NAME_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
const ENV_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

const TYPE_ALIASES = new Map([
  ["ml-dsa-65", "ml-dsa-65"],
  ["signing", "ml-dsa-65"],
  ["mldsa65", "ml-dsa-65"],
  ["ml-kem-768", "ml-kem-768"],
  ["kem", "ml-kem-768"],
  ["mlkem768", "ml-kem-768"],
  ["pepper", "pepper"],
  ["password-pepper", "pepper"],
]);

const DEFAULT_SECRET_NAMES = {
  "ml-dsa-65": "PQ_SIGNING_SEED_V2",
  "ml-kem-768": "PQ_KEM_PRIVATE_SEED_V1",
  pepper: "PASSWORD_PEPPER",
};

const KID_PREFIXES = {
  "ml-dsa-65": "dsa",
  "ml-kem-768": "kem",
  pepper: "pepper",
};

function bytesToBase64Url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

function isPqSupported() {
  const ctor = globalThis.SubtleCrypto;
  if (typeof ctor?.supports === "function") {
    try {
      return (
        ctor.supports("generateKey", "ML-DSA-65") &&
        ctor.supports("generateKey", "ML-KEM-768") &&
        ctor.supports("encapsulateBits", "ML-KEM-768")
      );
    } catch {
      return false;
    }
  }
  return (
    typeof crypto?.subtle?.generateKey === "function" &&
    typeof crypto?.subtle?.encapsulateBits === "function" &&
    typeof crypto?.subtle?.decapsulateBits === "function"
  );
}

function assertPqSupported() {
  if (!isPqSupported()) {
    throw new Error(
      "Native WebCrypto ML-DSA-65 and ML-KEM-768 are unavailable. Use Node.js >= 26.",
    );
  }
}

function defaultKid(type) {
  const datePart = new Date().toISOString().slice(0, 10).replaceAll("-", "");
  const suffix = new Uint8Array(4);
  crypto.getRandomValues(suffix);
  return `${KID_PREFIXES[type]}-${datePart}-${bytesToHex(suffix)}`;
}

function printHelp() {
  console.log(`Usage: node tools/pq-keygen.mjs [options]

Options:
  --type <type>          ml-dsa-65 (signing), ml-kem-768 (kem), or pepper (default: ml-dsa-65)
  --kid <kid>            Key ID matching /^[A-Za-z0-9_-]{1,64}$/
  --secret-name <NAME>   Cloudflare Worker secret name (default depends on --type)
  --wrangler             Pipe raw base64url secret directly to wrangler secret put stdin
  --wrangler-bin <bin>   Custom wrangler executable path (default: npx --no-install wrangler)
  --env <env>            Wrangler environment name passed as --env <env>
  --config <path>        Wrangler config path passed as --config <path>
  --out-file <path>      Write raw base64url secret to a new 0600 file (no overwrite/symlink)
  --dry-run              Emit public metadata JSON only; do not write files or invoke wrangler
  --self-test            Run in-memory WebCrypto round-trip and secret-redaction checks
  --help                 Show this help text`);
}

function parseArgs(argv) {
  const opts = {
    type: "ml-dsa-65",
    kid: null,
    secretName: null,
    wrangler: false,
    wranglerBin: null,
    env: null,
    config: null,
    outFile: null,
    dryRun: false,
    selfTest: false,
    help: false,
  };

  const requireValue = (flag, idx) => {
    const val = argv[idx + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`Missing value for ${flag}`);
    }
    return val;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--self-test") {
      opts.selfTest = true;
    } else if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--wrangler") {
      opts.wrangler = true;
    } else if (arg === "--type") {
      const raw = requireValue(arg, i).toLowerCase();
      i += 1;
      const canonical = TYPE_ALIASES.get(raw);
      if (!canonical) {
        throw new Error(`Unsupported --type "${raw}". Use ml-dsa-65, ml-kem-768, or pepper.`);
      }
      opts.type = canonical;
    } else if (arg === "--kid") {
      opts.kid = requireValue(arg, i);
      i += 1;
    } else if (arg === "--secret-name") {
      opts.secretName = requireValue(arg, i);
      i += 1;
    } else if (arg === "--wrangler-bin") {
      opts.wranglerBin = requireValue(arg, i);
      i += 1;
    } else if (arg === "--env") {
      opts.env = requireValue(arg, i);
      i += 1;
    } else if (arg === "--config") {
      opts.config = requireValue(arg, i);
      i += 1;
    } else if (arg === "--out-file") {
      opts.outFile = requireValue(arg, i);
      i += 1;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (opts.wrangler && opts.outFile) {
    throw new Error("Cannot combine --wrangler and --out-file.");
  }
  if (opts.kid !== null && !KID_PATTERN.test(opts.kid)) {
    throw new Error("Invalid --kid: must match /^[A-Za-z0-9_-]{1,64}$/.");
  }
  if (opts.secretName !== null && !SECRET_NAME_PATTERN.test(opts.secretName)) {
    throw new Error("Invalid --secret-name: must match /^[A-Z][A-Z0-9_]{0,63}$/.");
  }
  if (opts.env !== null && !ENV_NAME_PATTERN.test(opts.env)) {
    throw new Error("Invalid --env: must match /^[A-Za-z0-9_-]{1,64}$/.");
  }

  return opts;
}

function resolveWranglerEntrypoint() {
  try {
    const pkgPath = require.resolve("wrangler/package.json", { paths: [process.cwd()] });
    const entry = path.join(path.dirname(pkgPath), "bin", "wrangler.js");
    if (existsSync(entry)) return entry;
  } catch {
    // Fall through to local node_modules check.
  }
  const localEntry = path.resolve(process.cwd(), "node_modules", "wrangler", "bin", "wrangler.js");
  return existsSync(localEntry) ? localEntry : null;
}

function buildWranglerCommand(opts, secretName) {
  let cmd = opts.wranglerBin ?? "npx";
  let args;
  if (opts.wranglerBin) {
    args = ["secret", "put", secretName];
  } else if (process.platform === "win32") {
    // Avoid launching npx.cmd shims without a shell on Windows.
    const entry = resolveWranglerEntrypoint();
    if (!entry) {
      throw new Error(
        "Unable to locate wrangler/bin/wrangler.js on Windows. Install wrangler locally or pass --wrangler-bin.",
      );
    }
    cmd = process.execPath;
    args = [entry, "secret", "put", secretName];
  } else {
    args = ["--no-install", "wrangler", "secret", "put", secretName];
  }
  if (opts.env) args.push("--env", opts.env);
  if (opts.config) args.push("--config", opts.config);
  return { cmd, args };
}

function writeSecretFileAtomic(filePath, secretB64) {
  const resolved = path.resolve(filePath);
  const flags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(resolved, flags, 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeFileSync(fd, secretB64, { encoding: "utf8" });
  } finally {
    closeSync(fd);
  }
  return resolved;
}

function pipeSecretToWrangler(opts, secretName, secretB64) {
  const { cmd, args } = buildWranglerCommand(opts, secretName);
  const result = spawnSync(cmd, args, {
    input: secretB64,
    stdio: ["pipe", "pipe", "pipe"],
    encoding: "utf8",
  });
  if (result.error) {
    throw new Error(`Failed to execute wrangler command: ${result.error.message}`);
  }
  if (result.status !== 0) {
    // Do not echo arbitrary stderr/stdout that might accidentally reflect input.
    throw new Error(`wrangler secret put exited with status ${result.status ?? "unknown"}`);
  }
  return { cmd, args };
}

async function generateSecretMaterial(type, kid) {
  if (type === "pepper") {
    const seedBytes = new Uint8Array(PEPPER_BYTES);
    crypto.getRandomValues(seedBytes);
    try {
      return {
        secretB64: bytesToBase64Url(seedBytes),
        secretBytesLength: PEPPER_BYTES,
        publicJwk: null,
        publicSha256: null,
      };
    } finally {
      seedBytes.fill(0);
    }
  }

  assertPqSupported();

  if (type === "ml-dsa-65") {
    const pair = await crypto.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
    const seedBytes = new Uint8Array(await crypto.subtle.exportKey("raw-seed", pair.privateKey));
    const pubBytes = new Uint8Array(await crypto.subtle.exportKey("raw-public", pair.publicKey));
    try {
      if (seedBytes.byteLength !== ML_DSA_65_SEED_BYTES) {
        throw new Error(`Expected ${ML_DSA_65_SEED_BYTES}-byte ML-DSA-65 seed`);
      }
      if (pubBytes.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
        throw new Error(`Expected ${ML_DSA_65_PUBLIC_KEY_BYTES}-byte ML-DSA-65 public key`);
      }
      const pubB64 = bytesToBase64Url(pubBytes);
      return {
        secretB64: bytesToBase64Url(seedBytes),
        secretBytesLength: ML_DSA_65_SEED_BYTES,
        publicJwk: {
          kty: "AKP",
          alg: "ML-DSA-65",
          use: "sig",
          kid,
          pub: pubB64,
        },
        publicSha256: await sha256Hex(pubBytes),
      };
    } finally {
      seedBytes.fill(0);
    }
  }

  // ml-kem-768
  const pair = await crypto.subtle.generateKey("ML-KEM-768", true, [
    "encapsulateBits",
    "decapsulateBits",
  ]);
  const seedBytes = new Uint8Array(await crypto.subtle.exportKey("raw-seed", pair.privateKey));
  const pubBytes = new Uint8Array(await crypto.subtle.exportKey("raw-public", pair.publicKey));
  try {
    if (seedBytes.byteLength !== ML_KEM_768_SEED_BYTES) {
      throw new Error(`Expected ${ML_KEM_768_SEED_BYTES}-byte ML-KEM-768 seed`);
    }
    if (pubBytes.byteLength !== ML_KEM_768_PUBLIC_KEY_BYTES) {
      throw new Error(`Expected ${ML_KEM_768_PUBLIC_KEY_BYTES}-byte ML-KEM-768 public key`);
    }
    const pubB64 = bytesToBase64Url(pubBytes);
    return {
      secretB64: bytesToBase64Url(seedBytes),
      secretBytesLength: ML_KEM_768_SEED_BYTES,
      publicJwk: {
        kty: "AKP",
        alg: "ML-KEM-768",
        use: "enc",
        kid,
        pub: pubB64,
      },
      publicSha256: await sha256Hex(pubBytes),
    };
  } finally {
    seedBytes.fill(0);
  }
}

function buildPublicOutput({ type, kid, secretName, material, delivery, extra = {} }) {
  return {
    type,
    kid,
    secret_name: secretName,
    secret_bytes: material.secretBytesLength,
    public_jwk: material.publicJwk,
    public_sha256: material.publicSha256,
    delivery,
    ...extra,
  };
}

async function runSelfTest() {
  assertPqSupported();

  // 1. ML-DSA-65 seed round-trip + sign/verify
  const dsaMat = await generateSecretMaterial("ml-dsa-65", "selftest-dsa");
  const dsaSeed = Buffer.from(dsaMat.secretB64, "base64url");
  if (dsaSeed.byteLength !== ML_DSA_65_SEED_BYTES) {
    throw new Error("Self-test failed: ML-DSA-65 seed length mismatch");
  }
  const dsaPriv = await crypto.subtle.importKey("raw-seed", dsaSeed, "ML-DSA-65", false, ["sign"]);
  const dsaPub = await crypto.subtle.importKey(
    "jwk",
    { kty: "AKP", alg: "ML-DSA-65", pub: dsaMat.publicJwk.pub },
    "ML-DSA-65",
    true,
    ["verify"],
  );
  const msg = new TextEncoder().encode("pq-keygen-selftest");
  const sig = await crypto.subtle.sign("ML-DSA-65", dsaPriv, msg);
  const sigOk = await crypto.subtle.verify("ML-DSA-65", dsaPub, sig, msg);
  dsaSeed.fill(0);
  if (!sigOk) throw new Error("Self-test failed: ML-DSA-65 sign/verify mismatch");

  const dsaJson = JSON.stringify(
    buildPublicOutput({
      type: "ml-dsa-65",
      kid: "selftest-dsa",
      secretName: DEFAULT_SECRET_NAMES["ml-dsa-65"],
      material: dsaMat,
      delivery: "dry-run",
    }),
  );
  if (dsaJson.includes(dsaMat.secretB64) || dsaJson.includes('"priv"')) {
    throw new Error("Self-test failed: ML-DSA-65 public output leaked secret material");
  }

  // 2. ML-KEM-768 seed round-trip + encapsulate/decapsulate
  const kemMat = await generateSecretMaterial("ml-kem-768", "selftest-kem");
  const kemSeed = Buffer.from(kemMat.secretB64, "base64url");
  if (kemSeed.byteLength !== ML_KEM_768_SEED_BYTES) {
    throw new Error("Self-test failed: ML-KEM-768 seed length mismatch");
  }
  const kemPriv = await crypto.subtle.importKey("raw-seed", kemSeed, "ML-KEM-768", false, [
    "decapsulateBits",
  ]);
  const kemPub = await crypto.subtle.importKey(
    "jwk",
    { kty: "AKP", alg: "ML-KEM-768", pub: kemMat.publicJwk.pub },
    "ML-KEM-768",
    true,
    ["encapsulateBits"],
  );
  const enc = await crypto.subtle.encapsulateBits("ML-KEM-768", kemPub);
  const dec = await crypto.subtle.decapsulateBits("ML-KEM-768", kemPriv, enc.ciphertext);
  kemSeed.fill(0);
  if (!Buffer.from(enc.sharedKey).equals(Buffer.from(dec))) {
    throw new Error("Self-test failed: ML-KEM-768 shared secret mismatch");
  }

  const kemJson = JSON.stringify(
    buildPublicOutput({
      type: "ml-kem-768",
      kid: "selftest-kem",
      secretName: DEFAULT_SECRET_NAMES["ml-kem-768"],
      material: kemMat,
      delivery: "dry-run",
    }),
  );
  if (kemJson.includes(kemMat.secretB64) || kemJson.includes('"priv"')) {
    throw new Error("Self-test failed: ML-KEM-768 public output leaked secret material");
  }

  // 3. Pepper CSPRNG output contains zero secret material
  const pepMat = await generateSecretMaterial("pepper", "selftest-pepper");
  const pepBytes = Buffer.from(pepMat.secretB64, "base64url");
  if (pepBytes.byteLength !== PEPPER_BYTES) {
    throw new Error("Self-test failed: pepper length mismatch");
  }
  pepBytes.fill(0);
  const pepJson = JSON.stringify(
    buildPublicOutput({
      type: "pepper",
      kid: "selftest-pepper",
      secretName: DEFAULT_SECRET_NAMES.pepper,
      material: pepMat,
      delivery: "dry-run",
    }),
  );
  if (pepJson.includes(pepMat.secretB64) || pepMat.publicJwk !== null || pepMat.publicSha256 !== null) {
    throw new Error("Self-test failed: pepper public output leaked secret material");
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        checks: ["ml-dsa-65-roundtrip", "ml-kem-768-roundtrip", "pepper-redaction"],
      },
      null,
      2,
    ),
  );
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`pq-keygen: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    return;
  }

  if (opts.selfTest) {
    await runSelfTest();
    return;
  }

  const kid = opts.kid ?? defaultKid(opts.type);
  const secretName = opts.secretName ?? DEFAULT_SECRET_NAMES[opts.type];
  const material = await generateSecretMaterial(opts.type, kid);

  let delivery = "dry-run";
  const extra = {};

  if (opts.dryRun || (!opts.wrangler && !opts.outFile)) {
    delivery = "dry-run";
    if (opts.wrangler) {
      const { cmd, args } = buildWranglerCommand(opts, secretName);
      extra.wrangler_command = [cmd, ...args];
    }
    if (opts.outFile) {
      extra.out_file = path.resolve(opts.outFile);
    }
  } else if (opts.wrangler) {
    const { cmd, args } = pipeSecretToWrangler(opts, secretName, material.secretB64);
    delivery = "wrangler-stdin";
    extra.wrangler_command = [cmd, ...args];
  } else if (opts.outFile) {
    const writtenPath = writeSecretFileAtomic(opts.outFile, material.secretB64);
    delivery = "file-0600";
    extra.out_file = writtenPath;
  }

  const output = buildPublicOutput({
    type: opts.type,
    kid,
    secretName,
    material,
    delivery,
    extra,
  });

  // Final safety check before writing stdout.
  const serialized = JSON.stringify(output, null, 2);
  if (serialized.includes(material.secretB64)) {
    throw new Error("Refusing to emit output containing secret material");
  }
  console.log(serialized);
}

main().catch((err) => {
  console.error(`pq-keygen: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
