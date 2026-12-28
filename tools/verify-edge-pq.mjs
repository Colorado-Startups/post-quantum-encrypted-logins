#!/usr/bin/env node
// Zero-dependency edge diagnostics CLI verifying a deployed Worker's OIDC
// Discovery, public-only ML-DSA-65 (AKP) JWKS, RFC 9728 Protected Resource
// Metadata, security headers, and optional X25519MLKEM768 TLS status.
//
// Usage:
//   node tools/verify-edge-pq.mjs https://auth.example.org
//   node tools/verify-edge-pq.mjs --url https://auth.example.org/tenant --require-pq-tls
//   node tools/verify-edge-pq.mjs --dry-run https://auth.example.org
//   node tools/verify-edge-pq.mjs --self-test

import http from "node:http";

const MAX_RESPONSE_BYTES = 128 * 1024;
const MAX_JWKS_KEYS = 32;
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const EC_COORD_BYTES = 32;
const DEFAULT_TIMEOUT_MS = 10_000;

const KID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const PRIVATE_JWK_FIELDS = ["priv", "d", "p", "q", "dp", "dq", "qi"];
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const EXPECTED_PQ_TLS_HEADER = "pq:X25519MLKEM768";

const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function printHelp() {
  console.log(`Usage: node tools/verify-edge-pq.mjs [options] [baseUrl]

Options:
  --url <baseUrl>             Target Worker base URL (or pass as positional arg)
  --tls-endpoint <path>          Optional relative path probed for X-PQ-TLS-Status header
  --resource-metadata-path <p>   Override RFC 9728 metadata path (default: /.well-known/oauth-protected-resource)
  --require-pq-tls               Fail if X-PQ-TLS-Status is not pq:X25519MLKEM768
  --skip-protected-resource   Skip /.well-known/oauth-protected-resource probe
  --allow-http-loopback       Allow http:// URLs strictly on 127.0.0.1, localhost, or [::1]
  --timeout-ms <ms>           Per-request timeout in milliseconds (default: 10000)
  --dry-run                   Print JSON probe plan without network calls
  --self-test                 Run local loopback server verification (positive + negative)
  --help                      Show this help text`);
}

function parseArgs(argv) {
  const opts = {
    url: null,
    tlsEndpoint: null,
    resourceMetadataPath: null,
    requirePqTls: false,
    skipProtectedResource: false,
    allowHttpLoopback: false,
    timeoutMs: DEFAULT_TIMEOUT_MS,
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
    } else if (arg === "--require-pq-tls") {
      opts.requirePqTls = true;
    } else if (arg === "--skip-protected-resource") {
      opts.skipProtectedResource = true;
    } else if (arg === "--allow-http-loopback") {
      opts.allowHttpLoopback = true;
    } else if (arg === "--url") {
      opts.url = requireValue(arg, i);
      i += 1;
    } else if (arg === "--tls-endpoint") {
      opts.tlsEndpoint = requireValue(arg, i);
      i += 1;
    } else if (arg === "--resource-metadata-path") {
      opts.resourceMetadataPath = requireValue(arg, i);
      i += 1;
    } else if (arg === "--timeout-ms") {
      const raw = Number(requireValue(arg, i));
      i += 1;
      if (!Number.isInteger(raw) || raw < 100 || raw > 60_000) {
        throw new Error("--timeout-ms must be an integer between 100 and 60000");
      }
      opts.timeoutMs = raw;
    } else if (arg.startsWith("--")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (opts.url === null) {
      opts.url = arg;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }

  return opts;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasDangerousKeys(root) {
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== "object") continue;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
      continue;
    }
    for (const key of Object.keys(current)) {
      if (DANGEROUS_KEYS.has(key)) return true;
      stack.push(current[key]);
    }
  }
  return false;
}

function decodeCanonicalBase64Url(input) {
  if (typeof input !== "string" || !BASE64URL_PATTERN.test(input) || input.length % 4 === 1) {
    return null;
  }
  try {
    const bytes = Buffer.from(input, "base64url");
    if (bytes.toString("base64url") !== input) return null;
    return new Uint8Array(bytes);
  } catch {
    return null;
  }
}

function trimTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1;
  return value.slice(0, end);
}

function assertAllowedUrl(rawUrl, allowHttpLoopback) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("URL must not contain embedded credentials");
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (
    parsed.protocol === "http:" &&
    allowHttpLoopback &&
    LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())
  ) {
    return parsed;
  }
  throw new Error("URL must use HTTPS (or pass --allow-http-loopback for local loopback testing)");
}

function validateRelativePath(value, flag) {
  if (!value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) {
    throw new Error(`${flag} must be a relative path starting with a single /`);
  }
  return value;
}

function buildProbeUrls(baseUrl, opts) {
  const parsedBase = assertAllowedUrl(baseUrl, opts.allowHttpLoopback);
  const basePath = trimTrailingSlashes(parsedBase.pathname);
  const rootPrefix = basePath === "" || basePath === "/" ? "" : basePath;
  const origin = parsedBase.origin;
  const expectedIssuer = `${origin}${parsedBase.pathname === "/" && !baseUrl.endsWith("/") ? "" : parsedBase.pathname}`;
  const prmPath = opts.resourceMetadataPath
    ? validateRelativePath(opts.resourceMetadataPath, "--resource-metadata-path")
    : "/.well-known/oauth-protected-resource";

  const probes = {
    expectedIssuer,
    discovery: `${origin}${rootPrefix}/.well-known/openid-configuration`,
    jwks: `${origin}${rootPrefix}/.well-known/jwks.json`,
    protectedResource: opts.skipProtectedResource ? null : `${origin}${prmPath}`,
    tlsEndpoint: null,
  };

  if (opts.tlsEndpoint) {
    probes.tlsEndpoint = `${origin}${validateRelativePath(opts.tlsEndpoint, "--tls-endpoint")}`;
  }

  return probes;
}

async function fetchJsonCapped(url, opts) {
  assertAllowedUrl(url, opts.allowHttpLoopback);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs);
  try {
    const res = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent":
          "post-quantum-encrypted-logins-verify-edge (+https://github.com/Colorado-Startups/post-quantum-encrypted-logins)",
      },
      redirect: "error",
      signal: controller.signal,
    });

    const contentLength = res.headers.get("Content-Length");
    if (contentLength !== null) {
      const declared = Number(contentLength);
      if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
        throw new Error(`Response exceeds ${MAX_RESPONSE_BYTES} byte cap`);
      }
    }

    const reader = res.body?.getReader();
    const chunks = [];
    let total = 0;
    if (reader) {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new Error(`Response exceeds ${MAX_RESPONSE_BYTES} byte cap`);
        }
        chunks.push(value);
      }
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }

    let json = null;
    let parseError = null;
    try {
      json = JSON.parse(textDecoder.decode(bytes));
      if (hasDangerousKeys(json)) {
        parseError = "Response contains disallowed prototype key";
        json = null;
      }
    } catch {
      parseError = "Response body is not valid UTF-8 JSON";
    }

    return {
      url,
      status: res.status,
      headers: res.headers,
      json,
      parseError,
      byteLength: total,
    };
  } finally {
    clearTimeout(timer);
  }
}

function collectHeaderWarnings(headers, isHttps, label, warnings) {
  if (isHttps && !headers.get("Strict-Transport-Security")) {
    warnings.push(`${label}: missing Strict-Transport-Security header`);
  }
  const xcto = headers.get("X-Content-Type-Options");
  if (!xcto || xcto.toLowerCase() !== "nosniff") {
    warnings.push(`${label}: missing X-Content-Type-Options: nosniff`);
  }
}

function validatePqTlsHeader(headers, label, requirePqTls, errors, warnings) {
  const status = headers.get("X-PQ-TLS-Status");
  if (!status) {
    if (requirePqTls) {
      errors.push(`${label}: missing X-PQ-TLS-Status header (expected ${EXPECTED_PQ_TLS_HEADER})`);
    }
    return null;
  }
  if (status !== EXPECTED_PQ_TLS_HEADER) {
    const msg = `${label}: X-PQ-TLS-Status is "${status}" (expected ${EXPECTED_PQ_TLS_HEADER})`;
    if (requirePqTls) errors.push(msg);
    else warnings.push(msg);
  }
  return status;
}

async function validateJwks(doc) {
  const errors = [];
  let mlDsa65Count = 0;
  let es256Count = 0;
  const kids = [];

  if (!isPlainObject(doc) || !Array.isArray(doc.keys)) {
    return { errors: ["JWKS must be a JSON object with a keys array"], mlDsa65Count, es256Count, kids };
  }
  if (doc.keys.length === 0 || doc.keys.length > MAX_JWKS_KEYS) {
    errors.push(`JWKS keys count must be between 1 and ${MAX_JWKS_KEYS} (got ${doc.keys.length})`);
    return { errors, mlDsa65Count, es256Count, kids };
  }

  const seenKids = new Set();
  for (let i = 0; i < doc.keys.length; i++) {
    const key = doc.keys[i];
    if (!isPlainObject(key)) {
      errors.push(`JWKS key[${i}] must be a JSON object`);
      continue;
    }
    for (const privField of PRIVATE_JWK_FIELDS) {
      if (privField in key) {
        errors.push(`JWKS key[${i}] exposes forbidden private field "${privField}"`);
      }
    }
    if (key.use !== undefined && key.use !== "sig") {
      // Match federation importKeyringFromJwks: ignore non-signing keys for verification counts.
      continue;
    }
    if (typeof key.kid !== "string" || !KID_PATTERN.test(key.kid)) {
      errors.push(`JWKS key[${i}] has missing or invalid kid`);
      continue;
    }
    if (seenKids.has(key.kid)) {
      errors.push(`JWKS contains duplicate kid "${key.kid}"`);
      continue;
    }
    seenKids.add(key.kid);
    kids.push(key.kid);

    if (key.kty === "AKP" && key.alg === "ML-DSA-65") {
      const pubBytes = decodeCanonicalBase64Url(key.pub);
      if (!pubBytes || pubBytes.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
        errors.push(
          `JWKS ML-DSA-65 key "${key.kid}" must have canonical ${ML_DSA_65_PUBLIC_KEY_BYTES}-byte pub field`,
        );
        continue;
      }
      try {
        await crypto.subtle.importKey(
          "jwk",
          { kty: "AKP", alg: "ML-DSA-65", pub: key.pub },
          "ML-DSA-65",
          true,
          ["verify"],
        );
        mlDsa65Count += 1;
      } catch {
        errors.push(`JWKS ML-DSA-65 key "${key.kid}" failed WebCrypto importKey verification`);
      }
    } else if (key.kty === "EC" && key.crv === "P-256" && (key.alg === undefined || key.alg === "ES256")) {
      const xBytes = decodeCanonicalBase64Url(key.x);
      const yBytes = decodeCanonicalBase64Url(key.y);
      if (
        !xBytes ||
        xBytes.byteLength !== EC_COORD_BYTES ||
        !yBytes ||
        yBytes.byteLength !== EC_COORD_BYTES
      ) {
        errors.push(`JWKS ES256 key "${key.kid}" has invalid x/y coordinates`);
        continue;
      }
      es256Count += 1;
    }
  }

  if (mlDsa65Count === 0) {
    errors.push("JWKS must publish at least one valid AKP ML-DSA-65 signing key");
  }

  return { errors, mlDsa65Count, es256Count, kids };
}

async function verifyEdgePq(baseUrl, opts) {
  const probes = buildProbeUrls(baseUrl, opts);
  const isHttps = probes.discovery.startsWith("https:");
  const expectedOrigin = new URL(probes.discovery).origin;
  const errors = [];
  const warnings = [];
  const checks = {};

  // 1. OIDC Discovery
  const discRes = await fetchJsonCapped(probes.discovery, opts);
  const discErrors = [];
  let advertisedJwksUri = null;
  if (discRes.status !== 200) {
    discErrors.push(`Expected HTTP 200, got ${discRes.status}`);
  } else if (discRes.parseError || !isPlainObject(discRes.json)) {
    discErrors.push(discRes.parseError ?? "Discovery document must be a JSON object");
  } else {
    const doc = discRes.json;
    for (const field of ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"]) {
      if (typeof doc[field] !== "string" || doc[field].length === 0) {
        discErrors.push(`Missing required field "${field}"`);
      }
    }
    if (typeof doc.issuer === "string" && doc.issuer.length > 0 && doc.issuer !== probes.expectedIssuer) {
      discErrors.push(`issuer "${doc.issuer}" does not match expected "${probes.expectedIssuer}"`);
    }
    if (typeof doc.jwks_uri === "string" && doc.jwks_uri.length > 0) {
      try {
        const parsedJwks = new URL(doc.jwks_uri);
        if (parsedJwks.origin !== expectedOrigin) {
          discErrors.push(
            `jwks_uri origin (${parsedJwks.origin}) does not match discovery origin (${expectedOrigin})`,
          );
        } else {
          advertisedJwksUri = doc.jwks_uri;
          if (advertisedJwksUri !== probes.jwks) {
            warnings.push(
              `discovery jwks_uri (${advertisedJwksUri}) differs from probed ${probes.jwks}`,
            );
          }
        }
      } catch {
        discErrors.push(`Invalid jwks_uri "${doc.jwks_uri}"`);
      }
    }
    if (
      !Array.isArray(doc.id_token_signing_alg_values_supported) ||
      !doc.id_token_signing_alg_values_supported.includes("ML-DSA-65")
    ) {
      discErrors.push("id_token_signing_alg_values_supported must include ML-DSA-65");
    }
    if (
      !Array.isArray(doc.code_challenge_methods_supported) ||
      !doc.code_challenge_methods_supported.includes("S256")
    ) {
      discErrors.push("code_challenge_methods_supported must include S256");
    }
  }
  const discCacheControl = discRes.headers.get("Cache-Control");
  if (!discCacheControl) {
    discErrors.push("Missing Cache-Control header");
  }
  collectHeaderWarnings(discRes.headers, isHttps, "discovery", warnings);
  const discTls = validatePqTlsHeader(
    discRes.headers,
    "discovery",
    opts.requirePqTls && !probes.tlsEndpoint,
    discErrors,
    warnings,
  );
  checks.discovery = {
    url: probes.discovery,
    status: discRes.status,
    cache_control: discCacheControl,
    pq_tls_status: discTls,
    ok: discErrors.length === 0,
    errors: discErrors,
  };
  errors.push(...discErrors.map((e) => `discovery: ${e}`));

  // 2. JWKS
  const jwksTarget = advertisedJwksUri ?? probes.jwks;
  const jwksRes = await fetchJsonCapped(jwksTarget, opts);
  const jwksErrors = [];
  let jwksMeta = { mlDsa65Count: 0, es256Count: 0, kids: [] };
  if (jwksRes.status !== 200) {
    jwksErrors.push(`Expected HTTP 200, got ${jwksRes.status}`);
  } else if (jwksRes.parseError || !isPlainObject(jwksRes.json)) {
    jwksErrors.push(jwksRes.parseError ?? "JWKS document must be a JSON object");
  } else {
    const validated = await validateJwks(jwksRes.json);
    jwksErrors.push(...validated.errors);
    jwksMeta = {
      mlDsa65Count: validated.mlDsa65Count,
      es256Count: validated.es256Count,
      kids: validated.kids,
    };
  }
  const jwksCacheControl = jwksRes.headers.get("Cache-Control");
  if (!jwksCacheControl || !/max-age=\d+/i.test(jwksCacheControl)) {
    jwksErrors.push("Cache-Control must include max-age=<seconds>");
  }
  collectHeaderWarnings(jwksRes.headers, isHttps, "jwks", warnings);
  checks.jwks = {
    url: jwksTarget,
    status: jwksRes.status,
    cache_control: jwksCacheControl,
    ml_dsa_65_keys: jwksMeta.mlDsa65Count,
    es256_keys: jwksMeta.es256Count,
    kids: jwksMeta.kids,
    ok: jwksErrors.length === 0,
    errors: jwksErrors,
  };
  errors.push(...jwksErrors.map((e) => `jwks: ${e}`));

  // 3. RFC 9728 Protected Resource Metadata (optional)
  if (probes.protectedResource) {
    const prmRes = await fetchJsonCapped(probes.protectedResource, opts);
    const prmErrors = [];
    if (prmRes.status !== 200) {
      prmErrors.push(`Expected HTTP 200, got ${prmRes.status}`);
    } else if (prmRes.parseError || !isPlainObject(prmRes.json)) {
      prmErrors.push(prmRes.parseError ?? "Protected resource metadata must be a JSON object");
    } else {
      const doc = prmRes.json;
      if (typeof doc.resource !== "string" || doc.resource.length === 0) {
        prmErrors.push('Missing required field "resource"');
      }
      if (
        !Array.isArray(doc.authorization_servers) ||
        doc.authorization_servers.length === 0
      ) {
        prmErrors.push("authorization_servers must be a non-empty array");
      }
      if (
        !Array.isArray(doc.bearer_methods_supported) ||
        !doc.bearer_methods_supported.includes("header")
      ) {
        prmErrors.push('bearer_methods_supported must include "header"');
      }
      if (!Array.isArray(doc.scopes_supported) || doc.scopes_supported.length === 0) {
        prmErrors.push("scopes_supported must be a non-empty array");
      }
    }
    const prmCacheControl = prmRes.headers.get("Cache-Control");
    if (!prmCacheControl) {
      prmErrors.push("Missing Cache-Control header");
    }
    collectHeaderWarnings(prmRes.headers, isHttps, "protected_resource", warnings);
    checks.protected_resource = {
      url: probes.protectedResource,
      status: prmRes.status,
      cache_control: prmCacheControl,
      ok: prmErrors.length === 0,
      errors: prmErrors,
    };
    errors.push(...prmErrors.map((e) => `protected_resource: ${e}`));
  }

  // 4. Optional PQ TLS diagnostic endpoint
  if (probes.tlsEndpoint) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs);
    try {
      const tlsRes = await fetch(probes.tlsEndpoint, {
        headers: {
          Accept: "application/json",
          "User-Agent": "post-quantum-encrypted-logins-verify-edge",
        },
        redirect: "error",
        signal: controller.signal,
      });
      const tlsErrors = [];
      if (tlsRes.status >= 500) {
        tlsErrors.push(`TLS diagnostic endpoint returned HTTP ${tlsRes.status}`);
      }
      const tlsStatus = validatePqTlsHeader(
        tlsRes.headers,
        "tls_endpoint",
        true,
        tlsErrors,
        warnings,
      );
      collectHeaderWarnings(tlsRes.headers, isHttps, "tls_endpoint", warnings);
      checks.tls_endpoint = {
        url: probes.tlsEndpoint,
        status: tlsRes.status,
        pq_tls_status: tlsStatus,
        ok: tlsErrors.length === 0,
        errors: tlsErrors,
      };
      errors.push(...tlsErrors.map((e) => `tls_endpoint: ${e}`));
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  return {
    ok: errors.length === 0,
    base_url: baseUrl,
    checks,
    warnings,
    errors,
  };
}

async function runSelfTest() {
  const pair = await crypto.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  const pubBytes = new Uint8Array(await crypto.subtle.exportKey("raw-public", pair.publicKey));
  const pubB64 = Buffer.from(pubBytes).toString("base64url");

  let mode = "valid";
  let origin = "";

  const server = http.createServer((req, res) => {
    const baseHeaders = {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "X-PQ-TLS-Status":
        mode === "classical-tls" ? "classical:X25519" : EXPECTED_PQ_TLS_HEADER,
    };

    if (req.url === "/.well-known/openid-configuration") {
      res.writeHead(200, { ...baseHeaders, "Cache-Control": "public, max-age=300" });
      res.end(
        JSON.stringify({
          issuer: origin,
          authorization_endpoint: `${origin}/api/federation/authorize`,
          token_endpoint: `${origin}/api/federation/token`,
          jwks_uri: `${origin}/.well-known/jwks.json`,
          id_token_signing_alg_values_supported: ["ML-DSA-65"],
          code_challenge_methods_supported: ["S256"],
        }),
      );
      return;
    }

    if (req.url === "/.well-known/jwks.json") {
      res.writeHead(200, { ...baseHeaders, "Cache-Control": "public, max-age=300" });
      if (mode === "leaked-priv") {
        res.end(
          JSON.stringify({
            keys: [
              {
                kty: "AKP",
                alg: "ML-DSA-65",
                use: "sig",
                kid: "test-1",
                pub: pubB64,
                priv: "MUST_BE_REJECTED",
              },
            ],
          }),
        );
        return;
      }
      if (mode === "missing-mldsa") {
        res.end(JSON.stringify({ keys: [] }));
        return;
      }
      res.end(
        JSON.stringify({
          keys: [{ kty: "AKP", alg: "ML-DSA-65", use: "sig", kid: "test-1", pub: pubB64 }],
        }),
      );
      return;
    }

    if (req.url === "/.well-known/oauth-protected-resource") {
      res.writeHead(200, { ...baseHeaders, "Cache-Control": "public, max-age=300" });
      res.end(
        JSON.stringify({
          resource: `${origin}/mcp`,
          authorization_servers: [origin],
          bearer_methods_supported: ["header"],
          scopes_supported: ["mcp:read"],
        }),
      );
      return;
    }

    if (req.url === "/api/tls-check") {
      res.writeHead(200, { ...baseHeaders, "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    res.writeHead(404, baseHeaders);
    res.end(JSON.stringify({ error: "not_found" }));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  origin = `http://127.0.0.1:${addr.port}`;

  const testOpts = {
    tlsEndpoint: "/api/tls-check",
    requirePqTls: true,
    skipProtectedResource: false,
    allowHttpLoopback: true,
    timeoutMs: 5000,
  };

  try {
    mode = "valid";
    const okRes = await verifyEdgePq(origin, testOpts);
    if (!okRes.ok) {
      throw new Error(`Expected valid loopback check to pass: ${JSON.stringify(okRes.errors)}`);
    }

    mode = "leaked-priv";
    const privRes = await verifyEdgePq(origin, testOpts);
    if (privRes.ok || !privRes.errors.some((e) => e.includes('forbidden private field "priv"'))) {
      throw new Error("Expected leaked priv field in JWKS to fail");
    }

    mode = "missing-mldsa";
    const missRes = await verifyEdgePq(origin, testOpts);
    if (
      missRes.ok ||
      !missRes.errors.some((e) => e.includes("ML-DSA-65") || e.includes("keys count"))
    ) {
      throw new Error("Expected missing ML-DSA-65 key to fail");
    }

    mode = "classical-tls";
    const tlsRes = await verifyEdgePq(origin, testOpts);
    if (tlsRes.ok || !tlsRes.errors.some((e) => e.includes("X-PQ-TLS-Status"))) {
      throw new Error("Expected classical X-PQ-TLS-Status to fail under --require-pq-tls");
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          checks: ["valid-edge", "reject-leaked-priv", "reject-missing-mldsa", "reject-classical-tls"],
        },
        null,
        2,
      ),
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`verify-edge-pq: ${err instanceof Error ? err.message : String(err)}`);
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

  if (!opts.url) {
    console.error("verify-edge-pq: missing target <baseUrl>. Pass --help for usage.");
    process.exit(2);
  }

  let probes;
  try {
    probes = buildProbeUrls(opts.url, opts);
  } catch (err) {
    console.error(`verify-edge-pq: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          ok: true,
          dry_run: true,
          base_url: opts.url,
          require_pq_tls: opts.requirePqTls,
          probes,
        },
        null,
        2,
      ),
    );
    return;
  }

  const report = await verifyEdgePq(opts.url, opts);
  console.log(JSON.stringify(report, null, 2));
  if (!report.ok) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`verify-edge-pq: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
