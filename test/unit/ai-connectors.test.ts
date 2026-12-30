import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  detectInstalledClients,
  removeClientConfig,
  resolveClientConfigPath,
  runConnectCli,
  writeClientConfig,
} from "@colorado-startups/ai-application-connectors/connect";
import {
  AI_CLIENTS as CANONICAL_AI_CLIENTS,
  AI_CLIENT_IDS as CANONICAL_AI_CLIENT_IDS,
  CONFIG_PLATFORMS,
  getClient,
  renderClientRecipe,
} from "@colorado-startups/ai-application-connectors/registry";
import { describe, expect, it } from "vitest";

import {
  AI_CLIENT_IDS,
  AI_CLIENTS,
  AI_CONNECTOR_D1_TABLES,
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
  buildWwwAuthenticateHeader,
  DEFAULT_AI_CONNECTOR_SCOPES,
  fetchCimdClientMetadata,
  generatePairingCode,
  hasRequiredScopes,
  hashPairingCode,
  isAiClientId,
  isCimdClientId,
  isSafePublicHttpsUrl,
  isValidOAuth21RedirectUri,
  matchesRegisteredRedirectUri,
  MAX_CIMD_BODY_BYTES,
  normalizePairingCode,
  normalizeResourceUrl,
  parseScopeString,
  resolveAiClientId,
  resourceMatches,
  validateRequestedScopes,
} from "../../packages/ai-connectors/index.js";
import { ISOLATED_TENANT_TABLES } from "../../packages/core/types.js";

describe("ai-connectors registry and metadata", () => {
  it("contains exactly 23 unique canonical AI apps, open-source first, with zero alias duplicates", () => {
    expect(AI_CLIENT_IDS).toHaveLength(23);
    expect(new Set(AI_CLIENT_IDS).size).toBe(23);
    expect(AI_CLIENTS[AI_CLIENT_IDS[0]!].oss).toBe(true);
    expect(AI_CLIENTS[AI_CLIENT_IDS[0]!].localOpenWeight).toBe(true);

    const seen = new Set<string>();
    for (const id of AI_CLIENT_IDS) {
      const meta = AI_CLIENTS[id];
      expect(meta.id).toBe(id);
      expect(meta.authModes).toContain("pairing_code");
      expect(meta.docUrl.startsWith("https://")).toBe(true);
      expect(seen.has(id)).toBe(false);
      seen.add(id);
      for (const alias of meta.aliases) {
        expect(seen.has(alias.toLowerCase())).toBe(false);
        seen.add(alias.toLowerCase());
        expect(resolveAiClientId(alias.toUpperCase())).toBe(id);
      }
    }

    expect(resolveAiClientId("claude-code")).toBe("claude");
    expect(resolveAiClientId("gemini")).toBe("gemini");
    expect(resolveAiClientId("gemini-cli")).toBe("gemini");
    expect(resolveAiClientId("gemini-desktop")).toBe("gemini");
    expect(resolveAiClientId("windsurf")).toBe("antigravity");
    expect(resolveAiClientId("agy")).toBe("antigravity");
    expect(resolveAiClientId("cursor")).toBe("grok");
    expect(resolveAiClientId("vibe")).toBe("mistral-vibe");
    expect(resolveAiClientId("kilocode")).toBe("kilo");
    expect(resolveAiClientId("cline-cli")).toBe("cline");
    expect(resolveAiClientId("kiro-cli")).toBe("kiro");
    expect(resolveAiClientId("codex")).toBe("openai");
    expect(resolveAiClientId("unknown-ai-app")).toBeNull();
    expect(resolveAiClientId("a".repeat(65))).toBeNull();
    expect(isAiClientId(" CLAUDE ")).toBe(false);

    // Exact parity with canonical @colorado-startups/ai-application-connectors/registry
    expect(AI_CLIENT_IDS).toEqual(CANONICAL_AI_CLIENT_IDS);
    expect(DEFAULT_AI_CONNECTOR_SCOPES).toEqual([
      "mcp:read",
      "mcp:tools",
      "mcp:write",
      "profile:read",
    ]);
    for (const entry of CANONICAL_AI_CLIENTS) {
      const projected = AI_CLIENTS[entry.id as (typeof AI_CLIENT_IDS)[number]];
      expect(projected).toEqual({
        id: entry.id,
        aliases: entry.aliases,
        name: entry.name,
        tier: entry.tier,
        oss: entry.oss,
        localOpenWeight: entry.localOpenWeight,
        authModes: entry.authModes,
        recommendedOAuthProvider: entry.recommendedOAuthProvider,
        fallbackOAuthProviders: entry.fallbackOAuthProviders,
        defaultScopes: entry.defaultScopes,
        docUrl: entry.docUrl,
      });
      expect(Object.keys(projected).sort()).toEqual([
        "aliases",
        "authModes",
        "defaultScopes",
        "docUrl",
        "fallbackOAuthProviders",
        "id",
        "localOpenWeight",
        "name",
        "oss",
        "recommendedOAuthProvider",
        "tier",
      ]);
    }

    for (const isolated of ISOLATED_TENANT_TABLES) {
      expect(AI_CONNECTOR_D1_TABLES).not.toContain(isolated);
    }

    const cfg = { slug: "demo", name: "Demo", mcpUrl: "https://demo.example.org/mcp" };
    expect(getClient("gemini")?.remoteConfigKind).toBe("geminiHttpUrl");
    const geminiConfig = JSON.parse(renderClientRecipe("gemini", cfg).remoteConfig);
    expect(geminiConfig).toEqual({ mcpServers: { demo: { httpUrl: cfg.mcpUrl } } });
    expect(Object.hasOwn(geminiConfig.mcpServers.demo, "url")).toBe(false);

    expect(getClient("cline")?.remoteConfigKind).toBe("clineStreamableHttp");
    const clineConfig = JSON.parse(renderClientRecipe("cline", cfg).remoteConfig);
    expect(clineConfig).toEqual({
      mcpServers: { demo: { type: "streamableHttp", url: cfg.mcpUrl } },
    });

    // v0.3.2 fixes (#49, #50): mcpServersHttp for jan and claude-code, kilo.jsonc default path
    expect(getClient("jan")?.remoteConfigKind).toBe("mcpServersHttp");
    const janConfig = JSON.parse(renderClientRecipe("jan", cfg).remoteConfig);
    expect(janConfig).toEqual({
      mcpServers: { demo: { type: "http", url: cfg.mcpUrl } },
    });
    const claudeCodeConfig = JSON.parse(renderClientRecipe("claude-code", cfg).remoteConfig);
    expect(claudeCodeConfig).toEqual({
      mcpServers: { demo: { type: "http", url: cfg.mcpUrl } },
    });
    expect(getClient("kilo")?.configPath).toBe("~/.config/kilo/kilo.jsonc");

    // PR #47 docUrl fixes on AI clients
    expect(AI_CLIENTS.kilo.docUrl).toBe("https://kilo.ai/docs/automate/mcp/using-in-kilo-code");
    expect(AI_CLIENTS.boodlebox.docUrl).toBe("https://help.boodlebox.ai/article/connect-mcp-server");

    // AAC-9 per-OS configPaths metadata
    expect([...CONFIG_PLATFORMS]).toEqual(["darwin", "linux", "win32"]);
    const claudePaths = getClient("claude")?.configPaths;
    expect(typeof claudePaths?.darwin).toBe("string");
    expect(typeof claudePaths?.linux).toBe("string");
    expect(typeof claudePaths?.win32).toBe("string");
    expect(getClient("boodlebox")?.configPaths).toBeNull();
  });

  it("exercises AAC-9/AAC-10 path resolution, symlink-safe detection, and stdio/dryRun helpers", () => {
    expect(
      resolveClientConfigPath("claude", { platform: "darwin", homeDir: "/Users/demo" }),
    ).toBe("/Users/demo/Library/Application Support/Claude/claude_desktop_config.json");
    expect(
      resolveClientConfigPath("boodlebox", { platform: "linux", homeDir: "/home/demo" }),
    ).toBeNull();

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-aac-connect-"));
    try {
      const homeDir = path.join(dir, "home");
      const env = { XDG_CONFIG_HOME: path.join(dir, "xdg-config") };
      const hermesConfig = path.join(homeDir, ".hermes", "config.yaml");
      fs.mkdirSync(path.dirname(hermesConfig), { recursive: true });
      fs.writeFileSync(hermesConfig, "mcp_servers: {}\n");

      const claudeConfig = resolveClientConfigPath("claude", {
        platform: "darwin",
        homeDir,
        env,
      });
      expect(claudeConfig).not.toBeNull();
      fs.mkdirSync(path.dirname(claudeConfig!), { recursive: true });
      const target = path.join(dir, "real-claude.json");
      fs.writeFileSync(target, "{}");
      fs.symlinkSync(target, claudeConfig!);

      const detected = detectInstalledClients({
        platform: "darwin",
        homeDir,
        env,
        clientIds: ["hermes", "claude", "goose", "boodlebox"],
        includeMissing: true,
      });
      const byId = new Map(detected.map((entry) => [entry.id, entry]));
      expect(byId.get("hermes")?.installed).toBe(true);
      expect(byId.get("hermes")?.reason).toBe("config_file");
      expect(byId.get("claude")?.installed).toBe(false);
      expect(byId.get("claude")?.symlinkRefused).toBe(true);
      expect(byId.get("claude")?.reason).toBe("symlink_refused");
      expect(byId.get("goose")?.installed).toBe(false);
      expect(byId.get("goose")?.reason).toBe("missing");
      expect(byId.get("boodlebox")?.installed).toBe(false);
      expect(byId.get("boodlebox")?.reason).toBe("portal_only");

      const stdioFile = path.join(dir, "stdio-claude.json");
      const dryWrite = writeClientConfig({
        filePath: stdioFile,
        clientId: "claude",
        slug: "demo-mcp",
        name: "Demo MCP",
        transport: "stdio",
        stdioPackage: "@example/demo-mcp",
        dryRun: true,
      });
      expect(dryWrite.changed).toBe(true);
      expect(dryWrite.transport).toBe("stdio");
      expect(dryWrite.backupPath).toBeNull();
      expect(JSON.parse(dryWrite.preview).mcpServers["demo-mcp"]).toEqual({
        command: "npx",
        args: ["-y", "@example/demo-mcp"],
      });
      expect(fs.existsSync(stdioFile)).toBe(false);

      const realWrite = writeClientConfig({
        filePath: stdioFile,
        clientId: "claude",
        slug: "demo-mcp",
        name: "Demo MCP",
        transport: "stdio",
        stdioPackage: "@example/demo-mcp",
      });
      expect(realWrite.changed).toBe(true);
      expect(fs.statSync(stdioFile).mode & 0o777).toBe(0o600);

      const dryRm = removeClientConfig({
        filePath: stdioFile,
        clientId: "claude",
        slug: "demo-mcp",
        dryRun: true,
      });
      expect(dryRm.changed).toBe(true);
      expect(dryRm.backupPath).toBeNull();
      expect(dryRm.preview).not.toBeNull();
      expect(Object.hasOwn(JSON.parse(dryRm.preview!).mcpServers, "demo-mcp")).toBe(false);
      expect(Object.hasOwn(JSON.parse(fs.readFileSync(stdioFile, "utf8")).mcpServers, "demo-mcp")).toBe(true);

      const realRm = removeClientConfig({
        filePath: stdioFile,
        clientId: "claude",
        slug: "demo-mcp",
      });
      expect(realRm.changed).toBe(true);
      expect(Object.hasOwn(JSON.parse(fs.readFileSync(stdioFile, "utf8")).mcpServers, "demo-mcp")).toBe(false);

      // v0.3.2: remote claude-code and jan emit type: "http", kilo prefers kilo.jsonc with kilo.json fallback
      const httpUrl = "https://demo.example.org/mcp";
      const platform: "darwin" | "linux" | "win32" =
        process.platform === "win32"
          ? "win32"
          : process.platform === "darwin"
            ? "darwin"
            : "linux";
      const cliOpts = { platform, homeDir, env };
      const codeDry = runConnectCli(
        [
          "connect",
          "--client",
          "claude-code",
          "--slug",
          "demo-mcp",
          "--name",
          "Demo MCP",
          "--url",
          httpUrl,
          "--dry-run",
        ],
        cliOpts,
      );
      expect(codeDry.command).toBe("connect");
      expect("preview" in codeDry).toBe(true);
      if (codeDry.command === "connect" && "preview" in codeDry) {
        expect(codeDry.remoteConfigKind).toBe("mcpServersHttp");
        expect(JSON.parse(codeDry.preview)).toEqual({
          mcpServers: { "demo-mcp": { type: "http", url: httpUrl } },
        });
      }
      const janDry = runConnectCli(
        [
          "connect",
          "--client",
          "jan",
          "--slug",
          "demo-mcp",
          "--name",
          "Demo MCP",
          "--url",
          httpUrl,
          "--dry-run",
        ],
        cliOpts,
      );
      expect(janDry.command).toBe("connect");
      expect("preview" in janDry).toBe(true);
      if (janDry.command === "connect" && "preview" in janDry) {
        expect(janDry.remoteConfigKind).toBe("mcpServersHttp");
        expect(JSON.parse(janDry.preview)).toEqual({
          mcpServers: { "demo-mcp": { type: "http", url: httpUrl } },
        });
      }
      if (process.platform !== "win32") {
        const kiloDir =
          platform === "darwin"
            ? path.join(homeDir, ".config", "kilo")
            : path.join(env.XDG_CONFIG_HOME, "kilo");
        const kiloJsonc = path.join(kiloDir, "kilo.jsonc");
        const kiloJson = path.join(kiloDir, "kilo.json");
        fs.mkdirSync(kiloDir, { recursive: true });
        expect(resolveClientConfigPath("kilo", cliOpts)).toBe(kiloJsonc);
        fs.writeFileSync(kiloJson, "{}");
        expect(resolveClientConfigPath("kilo", cliOpts)).toBe(kiloJson);
        fs.writeFileSync(kiloJsonc, "{}");
        expect(resolveClientConfigPath("kilo", cliOpts)).toBe(kiloJsonc);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("builds RFC 9728 PRM, RFC 8414 AS metadata (S256-only), and escaped WWW-Authenticate", () => {
    const prm = buildProtectedResourceMetadata({
      resource: "https://auth.example.org/mcp",
      authorizationServers: ["https://auth.example.org"],
      scopesSupported: DEFAULT_AI_CONNECTOR_SCOPES,
      resourceName: "Example MCP",
    });
    expect(prm.bearer_methods_supported).toEqual(["header"]);
    expect(prm.resource).toBe("https://auth.example.org/mcp");

    const asMeta = buildAuthorizationServerMetadata({
      issuer: "https://auth.example.org",
      authorizationEndpoint: "https://auth.example.org/api/ai-oauth/authorize",
      tokenEndpoint: "https://auth.example.org/api/ai-oauth/token",
      registrationEndpoint: "https://auth.example.org/api/ai-oauth/register",
      revocationEndpoint: "https://auth.example.org/api/ai-oauth/revoke",
      scopesSupported: DEFAULT_AI_CONNECTOR_SCOPES,
    });
    expect(asMeta.code_challenge_methods_supported).toEqual(["S256"]);
    expect(asMeta.token_endpoint_auth_methods_supported).toEqual(["none"]);
    expect(asMeta.client_id_metadata_document_supported).toBe(true);

    const hdr = buildWwwAuthenticateHeader({
      resourceMetadataUrl: "https://auth.example.org/.well-known/oauth-protected-resource",
      error: "invalid_token",
      errorDescription: 'Bad "token"\r\nX-Injected: 1',
      scope: "mcp:read",
    });
    expect(hdr).not.toMatch(/[\r\n]/);
    expect(hdr).toContain('error="invalid_token"');
    expect(hdr).toContain('Bad \\"token\\"');
  });

  it("validates OAuth 2.1 redirect URIs and RFC 8252 loopback port matching", () => {
    expect(isValidOAuth21RedirectUri("https://client.example.org/callback")).toBe(true);
    expect(isValidOAuth21RedirectUri("http://127.0.0.1:43210/callback")).toBe(true);
    expect(isValidOAuth21RedirectUri("http://[::1]:5000/callback")).toBe(true);
    expect(isValidOAuth21RedirectUri("goose://oauth/callback")).toBe(true);

    expect(isValidOAuth21RedirectUri("http://evil.example.org/callback")).toBe(false);
    expect(isValidOAuth21RedirectUri("https://client.example.org/cb#frag")).toBe(false);
    expect(isValidOAuth21RedirectUri("https://client.example.org/*")).toBe(false);
    expect(isValidOAuth21RedirectUri("https://user:pass@client.example.org/cb")).toBe(false);
    expect(isValidOAuth21RedirectUri("javascript:alert(1)")).toBe(false);

    expect(
      matchesRegisteredRedirectUri("http://127.0.0.1:59123/cb", ["http://127.0.0.1/cb"]),
    ).toBe(true);
    expect(
      matchesRegisteredRedirectUri("http://127.0.0.1:59123/other", ["http://127.0.0.1/cb"]),
    ).toBe(false);
    expect(
      matchesRegisteredRedirectUri("https://client.example.org/cb?a=1", [
        "https://client.example.org/cb",
      ]),
    ).toBe(false);
  });

  it("parses scopes and generates/normalizes/hashes pairing codes", async () => {
    expect(parseScopeString("mcp:read  mcp:tools mcp:read")).toEqual(["mcp:read", "mcp:tools"]);
    expect(validateRequestedScopes(["mcp:read"], DEFAULT_AI_CONNECTOR_SCOPES)).toEqual({
      ok: true,
      scopes: ["mcp:read"],
    });
    expect(validateRequestedScopes(["admin:root"], DEFAULT_AI_CONNECTOR_SCOPES).ok).toBe(false);
    expect(hasRequiredScopes(["mcp:read", "mcp:tools"], ["mcp:read"])).toBe(true);
    expect(hasRequiredScopes(["mcp:read"], ["mcp:write"])).toBe(false);

    const code = generatePairingCode();
    expect(code).toMatch(/^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/);
    const normalized = normalizePairingCode(` ${code.toLowerCase()} `);
    expect(normalized).toHaveLength(12);
    expect(await hashPairingCode(code, "pepper")).toBe(await hashPairingCode(normalized, "pepper"));
    expect(await hashPairingCode(code, "pepper-a")).not.toBe(
      await hashPairingCode(code, "pepper-b"),
    );
  });

  it("validates CIMD URLs safely against SSRF and rejects unsafe fetches", async () => {
    expect(isCimdClientId("https://demo-mcp.example/oauth/client-metadata.json")).toBe(true);
    expect(isSafePublicHttpsUrl("https://demo-mcp.example/")).not.toBeNull();

    const blocked = [
      "http://demo-mcp.example/oauth/client-metadata.json",
      "https://localhost/client.json",
      "https://sub.localhost/client.json",
      "https://service.local/client.json",
      "https://api.internal/client.json",
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://router.home.arpa/client.json",
      "https://box.localdomain/client.json",
      "https://127.0.0.1/client.json",
      "https://169.254.169.254/latest/meta-data/",
      "https://10.0.0.1/client.json",
      "https://192.168.1.1/client.json",
      "https://[::1]/client.json",
      "https://[fc00::1]/client.json",
      "https://2130706433/client.json",
      "https://0x7f000001/client.json",
      "https://0177.0.0.1/client.json",
      "https://demo-mcp.example:8443/client.json",
      "https://user:pass@demo-mcp.example/client.json",
      "https://demo-mcp.example/client.json#frag",
      "https://demo-mcp.example/",
      "https://demo-mcp.example",
      "https://demo-mcp.example/../admin.json",
      "https://demo-mcp.example/a\\..\\b",
      "https://demo-mcp.example/./client.json",
      "https://demo-mcp.example/%2e%2e/admin.json",
      "https://demo-mcp.example./client.json",
      "https://intranet/client.json",
    ];
    for (const url of blocked) {
      expect(isCimdClientId(url), url).toBe(false);
    }

    const clientId = "https://demo-mcp.example/oauth/client-metadata.json";
    const okRes = await fetchCimdClientMetadata(clientId, {
      fetchFn: async (input, init) => {
        expect(String(input)).toBe(clientId);
        expect(init?.redirect).toBe("manual");
        expect(init?.credentials).toBe("omit");
        return new Response(
          JSON.stringify({
            client_id: clientId,
            client_name: "Demo MCP App",
            client_uri: "https://demo-mcp.example",
            redirect_uris: ["http://127.0.0.1:43123/callback"],
            token_endpoint_auth_method: "none",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            scope: "mcp:read mcp:tools",
          }),
          { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } },
        );
      },
    });
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.metadata.clientName).toBe("Demo MCP App");
      expect(okRes.metadata.clientHost).toBe("demo-mcp.example");
      expect(okRes.metadata.allowedScopes).toEqual(["mcp:read", "mcp:tools"]);
    }

    const redir = await fetchCimdClientMetadata(clientId, {
      fetchFn: async () =>
        new Response(null, { status: 302, headers: { Location: "https://evil.example/meta.json" } }),
    });
    expect(redir).toEqual({ ok: false, code: "cimd_fetch_failed" });

    const html = await fetchCimdClientMetadata(clientId, {
      fetchFn: async () =>
        new Response("{}", { status: 200, headers: { "Content-Type": "text/html" } }),
    });
    expect(html).toEqual({ ok: false, code: "invalid_client_metadata" });

    const big = await fetchCimdClientMetadata(clientId, {
      fetchFn: async () =>
        new Response("x".repeat(MAX_CIMD_BODY_BYTES + 100), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    expect(big).toEqual({ ok: false, code: "invalid_client_metadata" });

    const mismatch = await fetchCimdClientMetadata(clientId, {
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            client_id: "https://other.example/meta.json",
            redirect_uris: ["http://127.0.0.1/cb"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });
    expect(mismatch).toEqual({ ok: false, code: "invalid_client_metadata" });

    const confidential = await fetchCimdClientMetadata(clientId, {
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            client_id: clientId,
            token_endpoint_auth_method: "client_secret_basic",
            redirect_uris: ["http://127.0.0.1/cb"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });
    expect(confidential).toEqual({ ok: false, code: "invalid_client_metadata" });
  });

  it("canonicalizes HTTP(S) resource URLs and matches subpaths safely", () => {
    expect(normalizeResourceUrl("HTTPS://AUTH.EXAMPLE.ORG:443/mcp")).toBe(
      "https://auth.example.org/mcp",
    );
    expect(normalizeResourceUrl("HTTP://LOCALHOST:80/mcp")).toBe("http://localhost/mcp");
    expect(normalizeResourceUrl("https://MCP.EXAMPLE.ORG:443/")).toBe("https://mcp.example.org");
    expect(normalizeResourceUrl("https://mcp.example.org")).toBe("https://mcp.example.org");
    expect(normalizeResourceUrl("https://auth.example.org:8443/mcp?v=1")).toBe(
      "https://auth.example.org:8443/mcp?v=1",
    );
    expect(normalizeResourceUrl("https://user:pass@auth.example.org/mcp")).toBeNull();
    expect(normalizeResourceUrl("https://auth.example.org/mcp#frag")).toBeNull();
    expect(normalizeResourceUrl("ftp://auth.example.org/mcp")).toBeNull();
    expect(normalizeResourceUrl("   ")).toBeNull();

    expect(
      resourceMatches("https://AUTH.EXAMPLE.ORG:443/mcp", "https://auth.example.org/mcp"),
    ).toBe(true);
    expect(
      resourceMatches("https://auth.example.org/mcp", "https://auth.example.org/mcp/alpha"),
    ).toBe(true);
    expect(
      resourceMatches("https://auth.example.org/mcp/", "https://auth.example.org/mcp"),
    ).toBe(true);
    expect(
      resourceMatches("https://auth.example.org/mcp/alpha", "https://auth.example.org/mcp/beta"),
    ).toBe(false);
    expect(
      resourceMatches("https://auth.example.org/mcp", "https://auth.example.org/other"),
    ).toBe(false);
    expect(
      resourceMatches("https://auth.example.org/mcp", "https://evil.example/mcp"),
    ).toBe(false);
    expect(
      resourceMatches("https://auth.example.org/mcp?x=1", "https://auth.example.org/mcp/alpha"),
    ).toBe(false);
    expect(
      resourceMatches("https://auth.example.org/mcp", "https://auth.example.org/mcp/alpha#frag"),
    ).toBe(false);
  });
});
