import {
  AI_CLIENTS as CANONICAL_AI_CLIENTS,
  AI_CLIENT_IDS as CANONICAL_AI_CLIENT_IDS,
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
  generatePairingCode,
  hasRequiredScopes,
  hashPairingCode,
  isAiClientId,
  isValidOAuth21RedirectUri,
  matchesRegisteredRedirectUri,
  normalizePairingCode,
  parseScopeString,
  resolveAiClientId,
  validateRequestedScopes,
} from "../../packages/ai-connectors/index.js";
import { ISOLATED_TENANT_TABLES } from "../../packages/core/types.js";

describe("ai-connectors registry and metadata", () => {
  it("contains exactly 20 unique canonical AI apps, open-source first, with zero alias duplicates", () => {
    expect(AI_CLIENT_IDS).toHaveLength(20);
    expect(new Set(AI_CLIENT_IDS).size).toBe(20);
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
    expect(resolveAiClientId("gemini")).toBe("antigravity");
    expect(resolveAiClientId("gemini-cli")).toBe("antigravity");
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
});
