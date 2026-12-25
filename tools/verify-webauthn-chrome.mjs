#!/usr/bin/env node
// Local end-to-end WebAuthn Level 3 verification harness using Google Chrome's
// CDP WebAuthn virtual authenticator (WebAuthn.enable + addVirtualAuthenticator).
//
// Usage:
//   npm run build && node tools/verify-webauthn-chrome.mjs
//   node tools/verify-webauthn-chrome.mjs --serve-only --port 4399

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import {
  createAuthenticationOptions,
  createRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "../dist/packages/webauthn/index.js";

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].filter(Boolean);

function findChrome() {
  for (const candidate of CHROME_CANDIDATES) {
    if (candidate && existsSync(candidate)) return candidate;
  }
  throw new Error(
    "Chrome/Chromium binary not found. Set CHROME_PATH or install Google Chrome.",
  );
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function startHarnessServer(port = 0) {
  const challenges = new Map();
  const credentials = new Map();
  let origin = "";
  let rpId = "localhost";

  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>PQ WebAuthn L3 Harness</title></head>
<body>
  <h1>WebAuthn L3 Verification Harness</h1>
  <p id="status">Ready</p>
  <button id="run">Run Register + Authenticate</button>
  <pre id="out"></pre>
  <script>
    const b64uToBuf = (s) => {
      const p = s.replaceAll("-", "+").replaceAll("_", "/");
      const bin = atob(p + "=".repeat((4 - (p.length % 4)) % 4));
      return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
    };
    const bufToB64u = (buf) => {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    };
    window.runWebAuthnRoundTrip = async () => {
      const regOptsRes = await fetch("/register/options", { method: "POST" });
      const regOpts = await regOptsRes.json();
      const pubCred = await navigator.credentials.create({
        publicKey: {
          ...regOpts,
          challenge: b64uToBuf(regOpts.challenge),
          user: { ...regOpts.user, id: b64uToBuf(regOpts.user.id) },
        },
      });
      const regPayload = {
        id: pubCred.id,
        rawId: bufToB64u(pubCred.rawId),
        type: pubCred.type,
        response: {
          clientDataJSON: bufToB64u(pubCred.response.clientDataJSON),
          attestationObject: bufToB64u(pubCred.response.attestationObject),
          transports: pubCred.response.getTransports ? pubCred.response.getTransports() : [],
        },
      };
      const regVerifyRes = await fetch("/register/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: regOpts.challenge, response: regPayload }),
      });
      const regVerify = await regVerifyRes.json();

      const authOptsRes = await fetch("/authenticate/options", { method: "POST" });
      const authOpts = await authOptsRes.json();
      const assertion = await navigator.credentials.get({
        publicKey: {
          ...authOpts,
          challenge: b64uToBuf(authOpts.challenge),
        },
      });
      const authPayload = {
        id: assertion.id,
        rawId: bufToB64u(assertion.rawId),
        type: assertion.type,
        response: {
          clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
          authenticatorData: bufToB64u(assertion.response.authenticatorData),
          signature: bufToB64u(assertion.response.signature),
        },
      };
      const authVerifyRes = await fetch("/authenticate/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: authOpts.challenge, response: authPayload }),
      });
      const authVerify = await authVerifyRes.json();
      const summary = {
        advertisedAlgs: regOpts.pubKeyCredParams.map((p) => p.alg),
        residentKey: regOpts.authenticatorSelection?.residentKey,
        allowCredentialsCount: authOpts.allowCredentials?.length ?? 0,
        registration: regVerify,
        authentication: authVerify,
      };
      document.getElementById("status").textContent =
        regVerify.ok && authVerify.ok ? "PASS" : "FAIL";
      document.getElementById("out").textContent = JSON.stringify(summary, null, 2);
      return summary;
    };
    document.getElementById("run").addEventListener("click", () => {
      window.runWebAuthnRoundTrip().catch((err) => {
        document.getElementById("status").textContent = "ERROR";
        document.getElementById("out").textContent = String(err);
      });
    });
  </script>
</body>
</html>`;

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === "GET" && req.url === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        res.end(html);
        return;
      }
      if (req.method === "POST" && req.url === "/register/options") {
        const opts = createRegistrationOptions({
          rpId,
          rpName: "PQ WebAuthn Harness",
          userId: "harness-user-1",
          userName: "harness@example.org",
          userDisplayName: "Harness User",
          residentKey: "required",
        });
        challenges.set(opts.challenge, "registration");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(opts));
        return;
      }
      if (req.method === "POST" && req.url === "/register/verify") {
        const body = await readJson(req);
        if (challenges.get(body.challenge) !== "registration") {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, code: "INVALID_CHALLENGE" }));
          return;
        }
        challenges.delete(body.challenge);
        const result = await verifyRegistrationResponse({
          response: body.response,
          expectedChallenge: body.challenge,
          expectedOrigin: origin,
          expectedRpId: rpId,
          requireUserVerification: true,
        });
        if (result.ok) {
          credentials.set(result.credentialId, {
            publicKeyCose: result.publicKeyCose,
            signCount: result.signCount,
            coseAlg: result.coseAlg,
          });
        }
        res.writeHead(result.ok ? 200 : 400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify(
            result.ok
              ? {
                  ok: true,
                  credentialId: result.credentialId,
                  coseAlg: result.coseAlg,
                  isPostQuantum: result.isPostQuantum,
                  signCount: result.signCount,
                }
              : result,
          ),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/authenticate/options") {
        const opts = createAuthenticationOptions({ rpId });
        challenges.set(opts.challenge, "authentication");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(opts));
        return;
      }
      if (req.method === "POST" && req.url === "/authenticate/verify") {
        const body = await readJson(req);
        if (challenges.get(body.challenge) !== "authentication") {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, code: "INVALID_CHALLENGE" }));
          return;
        }
        challenges.delete(body.challenge);
        const stored = credentials.get(body.response?.id);
        if (!stored) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, code: "CREDENTIAL_NOT_FOUND" }));
          return;
        }
        const result = await verifyAuthenticationResponse({
          response: body.response,
          expectedChallenge: body.challenge,
          expectedOrigin: origin,
          expectedRpId: rpId,
          storedPublicKeyCose: stored.publicKeyCose,
          storedSignCount: stored.signCount,
          requireUserVerification: true,
        });
        if (result.ok) stored.signCount = result.signCount;
        res.writeHead(result.ok ? 200 : 400, { "Content-Type": "application/json" });
        res.end(JSON.stringify(result));
        return;
      }
      res.writeHead(404);
      res.end("Not found");
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    }
  });

  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      origin = `http://localhost:${addr.port}`;
      resolve({ server, origin, rpId });
    });
  });
}

async function connectCdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let seq = 0;
  const pending = new Map();
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result);
    }
  });
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  return { ws, send };
}

async function main() {
  const args = process.argv.slice(2);
  const serveOnly = args.includes("--serve-only");
  const portIdx = args.indexOf("--port");
  const port = portIdx >= 0 ? Number(args[portIdx + 1]) : 0;

  const { server, origin } = await startHarnessServer(port);
  if (serveOnly) {
    console.log(`HARNESS_URL=${origin}`);
    return;
  }

  const chromePath = findChrome();
  const profileDir = mkdtempSync(path.join(os.tmpdir(), "pq-webauthn-chrome-"));
  const chrome = spawn(
    chromePath,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--remote-debugging-port=0",
      `--user-data-dir=${profileDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  try {
    const cdpPort = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for Chrome CDP port")), 15000);
      let stderr = "";
      chrome.stderr.on("data", (chunk) => {
        stderr += String(chunk);
        const match = stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
        if (match) {
          clearTimeout(timer);
          resolve(Number(match[1]));
        }
      });
      chrome.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Chrome exited early (${code}): ${stderr}`));
      });
    });

    const version = await (await fetch(`http://127.0.0.1:${cdpPort}/json/version`)).json();
    const target = await (
      await fetch(`http://127.0.0.1:${cdpPort}/json/new?${encodeURIComponent(origin)}`, {
        method: "PUT",
      })
    ).json();

    const cdp = await connectCdp(target.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });

    await new Promise((r) => setTimeout(r, 500));
    const evalRes = await cdp.send("Runtime.evaluate", {
      expression: "window.runWebAuthnRoundTrip()",
      awaitPromise: true,
      returnByValue: true,
    });
    if (evalRes.exceptionDetails) {
      throw new Error(`Browser exception: ${JSON.stringify(evalRes.exceptionDetails)}`);
    }
    const result = evalRes.result.value;
    console.log(
      JSON.stringify(
        {
          chrome: version.Browser,
          authenticatorId,
          origin,
          result,
        },
        null,
        2,
      ),
    );
    if (
      result?.residentKey !== "required" ||
      result?.allowCredentialsCount !== 0 ||
      !result?.registration?.ok ||
      !result?.authentication?.ok
    ) {
      process.exitCode = 1;
    }
    cdp.ws.close();
  } finally {
    const exited = new Promise((resolve) => chrome.once("exit", resolve));
    chrome.kill("SIGTERM");
    await Promise.race([exited, new Promise((r) => setTimeout(r, 2000))]);
    server.close();
    try {
      rmSync(profileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Best-effort temp profile cleanup.
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
