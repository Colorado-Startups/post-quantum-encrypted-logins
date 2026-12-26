/**
 * Canonical registry of 20 supported AI desktop and CLI applications
 * (open-source and local open-weight clients first).
 *
 * Zero runtime dependencies, zero client secrets, zero product branding.
 */

export const AI_CLIENT_IDS = [
  "hermes",
  "goose",
  "openclaw",
  "openhands",
  "opencode",
  "jan",
  "anythingllm",
  "ollama",
  "zed",
  "lmstudio",
  "boodlebox",
  "claude",
  "antigravity",
  "openai",
  "m365-copilot",
  "grok",
  "devin",
  "github-copilot",
  "cursor",
  "windsurf",
] as const;

export type AiClientId = (typeof AI_CLIENT_IDS)[number];

export type AiClientTier = "oss-team" | "oss-local" | "everyday" | "ide";

export type AiClientAuthMode = "oauth21_dcr" | "pairing_code";

export const DEFAULT_AI_CONNECTOR_SCOPES = [
  "mcp:read",
  "mcp:tools",
  "mcp:write",
  "profile:read",
] as const;

export type AiConnectorScope = (typeof DEFAULT_AI_CONNECTOR_SCOPES)[number];

const DEFAULT_CLIENT_SCOPES: readonly string[] = ["mcp:read", "mcp:tools"];
const DEFAULT_FALLBACK_PROVIDERS: readonly string[] = ["github", "huggingface", "google"];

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

export const AI_CLIENTS: Readonly<Record<AiClientId, AiClientMeta>> = {
  hermes: {
    id: "hermes",
    aliases: ["hermes-agent", "hermes-desktop"],
    name: "Hermes Desktop",
    tier: "oss-team",
    oss: true,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://hermes-agent.org/docs",
  },
  goose: {
    id: "goose",
    aliases: [],
    name: "Goose",
    tier: "oss-team",
    oss: true,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://block.github.io/goose/docs/getting-started/using-extensions",
  },
  openclaw: {
    id: "openclaw",
    aliases: ["openclaw-desktop"],
    name: "OpenClaw Desktop",
    tier: "oss-team",
    oss: true,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://openclaw.ai/docs/mcp",
  },
  openhands: {
    id: "openhands",
    aliases: ["agent-canvas"],
    name: "OpenHands Desktop (Agent Canvas)",
    tier: "oss-team",
    oss: true,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://docs.openhands.dev",
  },
  opencode: {
    id: "opencode",
    aliases: [],
    name: "OpenCode",
    tier: "oss-team",
    oss: true,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://opencode.ai/docs/mcp-servers",
  },
  jan: {
    id: "jan",
    aliases: ["jan-desktop"],
    name: "Jan Desktop",
    tier: "oss-local",
    oss: true,
    localOpenWeight: true,
    authModes: ["pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://jan.ai/docs",
  },
  anythingllm: {
    id: "anythingllm",
    aliases: ["anythingllm-desktop"],
    name: "AnythingLLM",
    tier: "oss-local",
    oss: true,
    localOpenWeight: true,
    authModes: ["pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://docs.anythingllm.com/mcp-compatibility/overview",
  },
  ollama: {
    id: "ollama",
    aliases: ["ollmcp"],
    name: "Ollama",
    tier: "oss-local",
    oss: true,
    localOpenWeight: true,
    authModes: ["pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://ollama.com",
  },
  zed: {
    id: "zed",
    aliases: [],
    name: "Zed",
    tier: "ide",
    oss: true,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "github",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://zed.dev/docs/ai/mcp",
  },
  lmstudio: {
    id: "lmstudio",
    aliases: [],
    name: "LM Studio",
    tier: "ide",
    oss: false,
    localOpenWeight: true,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://lmstudio.ai/docs/app/plugins/mcp",
  },
  boodlebox: {
    id: "boodlebox",
    aliases: [],
    name: "BoodleBox",
    tier: "everyday",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://boodlebox.ai/kb/how-to-connect-an-mcp-server",
  },
  claude: {
    id: "claude",
    aliases: ["claude-desktop", "claude-code", "cowork"],
    name: "Claude Desktop / Cowork / Code",
    tier: "everyday",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "claude",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://support.claude.com",
  },
  antigravity: {
    id: "antigravity",
    aliases: ["gemini", "gemini-cli", "agy"],
    name: "Antigravity / Gemini",
    tier: "everyday",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "google",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://antigravity.google/docs",
  },
  openai: {
    id: "openai",
    aliases: ["chatgpt", "codex"],
    name: "OpenAI ChatGPT / Codex CLI",
    tier: "everyday",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "chatgpt",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://developers.openai.com/codex/mcp",
  },
  "m365-copilot": {
    id: "m365-copilot",
    aliases: ["copilot"],
    name: "Microsoft 365 Copilot",
    tier: "everyday",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "microsoft",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://learn.microsoft.com/microsoft-365-copilot/extensibility/",
  },
  grok: {
    id: "grok",
    aliases: ["grok-build"],
    name: "xAI Grok Build",
    tier: "everyday",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "x",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://docs.x.ai",
  },
  devin: {
    id: "devin",
    aliases: [],
    name: "Devin Desktop",
    tier: "ide",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://docs.devin.ai",
  },
  "github-copilot": {
    id: "github-copilot",
    aliases: ["vscode", "copilot-vscode"],
    name: "GitHub Copilot",
    tier: "ide",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: "github",
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://code.visualstudio.com/docs/copilot/chat/mcp-servers",
  },
  cursor: {
    id: "cursor",
    aliases: [],
    name: "Cursor",
    tier: "ide",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://docs.cursor.com/context/model-context-protocol",
  },
  windsurf: {
    id: "windsurf",
    aliases: [],
    name: "Windsurf",
    tier: "ide",
    oss: false,
    localOpenWeight: false,
    authModes: ["oauth21_dcr", "pairing_code"],
    recommendedOAuthProvider: null,
    fallbackOAuthProviders: DEFAULT_FALLBACK_PROVIDERS,
    defaultScopes: DEFAULT_CLIENT_SCOPES,
    docUrl: "https://docs.windsurf.com/windsurf/mcp",
  },
};

const AI_CLIENT_ID_SET: ReadonlySet<string> = new Set(AI_CLIENT_IDS);
const AI_CLIENT_ALIAS_MAP: ReadonlyMap<string, AiClientId> = (() => {
  const map = new Map<string, AiClientId>();
  for (const id of AI_CLIENT_IDS) {
    if (map.has(id)) {
      throw new Error(`Duplicate AI client id: ${id}`);
    }
    map.set(id, id);
    for (const alias of AI_CLIENTS[id].aliases) {
      const normalized = alias.trim().toLowerCase();
      if (map.has(normalized)) {
        throw new Error(`Duplicate AI client alias: ${normalized}`);
      }
      map.set(normalized, id);
    }
  }
  return map;
})();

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
  return AI_CLIENT_ALIAS_MAP.get(normalized) ?? null;
}

export function getAiClientMeta(value: string | null | undefined): AiClientMeta | null {
  const id = resolveAiClientId(value);
  return id ? AI_CLIENTS[id] : null;
}

export function listAiClients(): readonly AiClientMeta[] {
  return AI_CLIENT_IDS.map((id) => AI_CLIENTS[id]);
}
