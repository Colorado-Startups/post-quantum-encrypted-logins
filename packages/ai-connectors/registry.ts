/**
 * Canonical registry of 23 supported AI desktop and CLI applications
 * (open-source and local open-weight clients first).
 *
 * Runtime client metadata and alias resolution are derived from
 * `@colorado-startups/ai-application-connectors/registry` (zero `node:*`
 * imports, zero client secrets, zero product branding, `workerd`-compatible).
 * PQ-specific connector scopes stay defined in this adapter layer.
 */

import {
  AI_CLIENTS as CANONICAL_AI_CLIENTS,
  AI_CLIENT_IDS as CANONICAL_AI_CLIENT_IDS,
  resolveClientId as resolveCanonicalAiClientId,
  type AiClientAuthMode,
  type AiClientEntry,
  type ClientTier,
} from "@colorado-startups/ai-application-connectors/registry";

export type AiClientId =
  | "hermes"
  | "goose"
  | "openclaw"
  | "openhands"
  | "opencode"
  | "mistral-vibe"
  | "kilo"
  | "cline"
  | "jan"
  | "zed"
  | "anythingllm"
  | "ollama"
  | "lmstudio"
  | "boodlebox"
  | "claude"
  | "gemini"
  | "antigravity"
  | "openai"
  | "grok"
  | "devin"
  | "github-copilot"
  | "m365-copilot"
  | "kiro";

export type AiClientTier = ClientTier;

export type { AiClientAuthMode };

export const AI_CLIENT_IDS = CANONICAL_AI_CLIENT_IDS as readonly AiClientId[];

export const DEFAULT_AI_CONNECTOR_SCOPES = [
  "mcp:read",
  "mcp:tools",
  "mcp:write",
  "profile:read",
] as const;

export type AiConnectorScope = (typeof DEFAULT_AI_CONNECTOR_SCOPES)[number];

export interface AiClientMeta {
  id: AiClientId;
  aliases: readonly string[];
  name: string;
  tier: AiClientTier;
  oss: boolean;
  localOpenWeight: boolean;
  authModes: readonly AiClientAuthMode[];
  recommendedOAuthProvider: string | null;
  fallbackOAuthProviders: readonly string[];
  defaultScopes: readonly string[];
  docUrl: string;
}

function toAiClientMeta(entry: AiClientEntry): AiClientMeta {
  return Object.freeze({
    id: entry.id as AiClientId,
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
}

export const AI_CLIENTS: Readonly<Record<AiClientId, AiClientMeta>> = Object.freeze(
  Object.fromEntries(
    CANONICAL_AI_CLIENTS.map((entry) => [entry.id, toAiClientMeta(entry)]),
  ) as Record<AiClientId, AiClientMeta>,
);

const AI_CLIENT_ID_SET: ReadonlySet<string> = new Set(AI_CLIENT_IDS);

export function isAiClientId(value: string): value is AiClientId {
  return AI_CLIENT_ID_SET.has(value);
}

/**
 * Resolves a canonical AI client ID or known alias (case-insensitive, trimmed)
 * to its canonical `AiClientId`, or returns `null` if unknown.
 */
export function resolveAiClientId(value: string | null | undefined): AiClientId | null {
  if (!value) return null;
  const normalized = value.trim().toLowerCase();
  if (!normalized || normalized.length > 64) return null;
  const resolved = resolveCanonicalAiClientId(normalized);
  return resolved && isAiClientId(resolved) ? resolved : null;
}

export function getAiClientMeta(value: string | null | undefined): AiClientMeta | null {
  const id = resolveAiClientId(value);
  return id ? AI_CLIENTS[id] : null;
}

export function listAiClients(): readonly AiClientMeta[] {
  return AI_CLIENT_IDS.map((id) => AI_CLIENTS[id]);
}
