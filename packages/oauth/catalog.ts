/**
 * Catalog and endpoint configuration for the 15 zero-dependency WebCrypto
 * OAuth 2.0 / OIDC identity providers.
 *
 * Static provider metadata, tier groupings, and endpoint URLs are derived from
 * `@colorado-startups/ai-application-connectors/registry`. `D1AuthEnv`
 * secret-binding resolution and `APPLE_AUDIENCE` remain strictly in this
 * package.
 */

import {
  OAUTH_PROVIDERS as CANONICAL_OAUTH_PROVIDERS,
  OAUTH_PROVIDER_IDS as CANONICAL_OAUTH_PROVIDER_IDS,
  groupOAuthProvidersByTier,
  type OAuthClientAuthMethod,
  type OAuthProviderEntry,
  type OAuthProviderTier,
} from "@colorado-startups/ai-application-connectors/registry";

import type { D1AuthEnv } from "../cloudflare-d1/index.js";
import { APPLE_AUDIENCE } from "./crypto.js";

export type { OAuthClientAuthMethod, OAuthProviderTier };

export type OAuthProviderId =
  | "huggingface"
  | "apple"
  | "github"
  | "claude"
  | "chatgpt"
  | "google"
  | "microsoft"
  | "x"
  | "civitai"
  | "discord"
  | "gitlab"
  | "kaggle"
  | "linkedin"
  | "slack"
  | "orcid";

export const OAUTH_PROVIDER_IDS = CANONICAL_OAUTH_PROVIDER_IDS as readonly OAuthProviderId[];

const OAUTH_PROVIDER_SET: ReadonlySet<string> = new Set(OAUTH_PROVIDER_IDS);

export function isOAuthProviderId(value: string): value is OAuthProviderId {
  return OAUTH_PROVIDER_SET.has(value);
}

export interface OAuthProviderMeta {
  id: OAuthProviderId;
  label: string;
  tier: OAuthProviderTier;
  shortNote: string;
}

function toOAuthProviderMeta(entry: OAuthProviderEntry): OAuthProviderMeta {
  return Object.freeze({
    id: entry.id as OAuthProviderId,
    label: entry.label,
    tier: entry.tier,
    shortNote: entry.shortNote,
  });
}

export const OAUTH_PROVIDERS: Readonly<Record<OAuthProviderId, OAuthProviderMeta>> = Object.freeze(
  Object.fromEntries(
    CANONICAL_OAUTH_PROVIDERS.map((entry) => [entry.id, toOAuthProviderMeta(entry)]),
  ) as Record<OAuthProviderId, OAuthProviderMeta>,
);

const OAUTH_PROVIDER_GROUPS = groupOAuthProvidersByTier(CANONICAL_OAUTH_PROVIDERS);

export const FEATURED_PROVIDER_IDS: readonly OAuthProviderId[] = Object.freeze(
  OAUTH_PROVIDER_GROUPS.featured.map((provider) => provider.id as OAuthProviderId),
);

export const AI_APP_PROVIDER_IDS: readonly OAuthProviderId[] = Object.freeze(
  OAUTH_PROVIDER_GROUPS["ai-app"].map((provider) => provider.id as OAuthProviderId),
);

export const AI_COMMUNITY_PROVIDER_IDS: readonly OAuthProviderId[] = Object.freeze(
  OAUTH_PROVIDER_GROUPS.community.map((provider) => provider.id as OAuthProviderId),
);

export interface OAuthProviderConfig {
  id: OAuthProviderId;
  authorizeUrl: string;
  tokenUrl: string;
  userinfoUrl?: string;
  jwksUrl?: string;
  issuer?: string;
  scope: string;
  pkce: boolean;
  oidc: boolean;
  responseMode?: "form_post";
  clientAuth: OAuthClientAuthMethod;
  extraAuthorizeParams?: Readonly<Record<string, string>>;
}

function toOAuthProviderConfig(entry: OAuthProviderEntry): OAuthProviderConfig {
  const issuer = entry.id === "apple" ? APPLE_AUDIENCE : entry.issuer;
  return Object.freeze({
    id: entry.id as OAuthProviderId,
    authorizeUrl: entry.authorizeUrl,
    tokenUrl: entry.tokenUrl,
    ...(entry.userinfoUrl !== null ? { userinfoUrl: entry.userinfoUrl } : {}),
    ...(entry.jwksUrl !== null ? { jwksUrl: entry.jwksUrl } : {}),
    ...(issuer !== null ? { issuer } : {}),
    scope: entry.scope,
    pkce: entry.pkce,
    oidc: entry.oidc,
    ...(entry.responseMode !== null ? { responseMode: entry.responseMode } : {}),
    clientAuth: entry.clientAuth,
  });
}

export const PROVIDER_CONFIGS: Readonly<Record<OAuthProviderId, OAuthProviderConfig>> =
  Object.freeze(
    Object.fromEntries(
      CANONICAL_OAUTH_PROVIDERS.map((entry) => [entry.id, toOAuthProviderConfig(entry)]),
    ) as Record<OAuthProviderId, OAuthProviderConfig>,
  );

export interface OAuthProviderCredentials {
  clientId: string;
  clientSecret?: string | undefined;
  appleTeamId?: string | undefined;
  appleKeyId?: string | undefined;
  applePrivateKey?: string | Uint8Array | undefined;
}

export interface OAuthEnv extends D1AuthEnv {
  OAUTH_STATE_SECRET?: string | undefined;
  HUGGINGFACE_CLIENT_ID?: string | undefined;
  HUGGINGFACE_CLIENT_SECRET?: string | undefined;
  APPLE_CLIENT_ID?: string | undefined;
  APPLE_TEAM_ID?: string | undefined;
  APPLE_KEY_ID?: string | undefined;
  APPLE_PRIVATE_KEY?: string | undefined;
  GITHUB_OAUTH_CLIENT_ID?: string | undefined;
  GITHUB_OAUTH_CLIENT_SECRET?: string | undefined;
  CLAUDE_CLIENT_ID?: string | undefined;
  CLAUDE_CLIENT_SECRET?: string | undefined;
  OPENAI_CLIENT_ID?: string | undefined;
  OPENAI_CLIENT_SECRET?: string | undefined;
  GOOGLE_OAUTH_CLIENT_ID?: string | undefined;
  GOOGLE_OAUTH_CLIENT_SECRET?: string | undefined;
  MICROSOFT_OAUTH_CLIENT_ID?: string | undefined;
  MICROSOFT_OAUTH_CLIENT_SECRET?: string | undefined;
  X_OAUTH_CLIENT_ID?: string | undefined;
  X_OAUTH_CLIENT_SECRET?: string | undefined;
  CIVITAI_CLIENT_ID?: string | undefined;
  CIVITAI_CLIENT_SECRET?: string | undefined;
  DISCORD_CLIENT_ID?: string | undefined;
  DISCORD_CLIENT_SECRET?: string | undefined;
  GITLAB_CLIENT_ID?: string | undefined;
  GITLAB_CLIENT_SECRET?: string | undefined;
  KAGGLE_CLIENT_ID?: string | undefined;
  KAGGLE_CLIENT_SECRET?: string | undefined;
  LINKEDIN_OAUTH_CLIENT_ID?: string | undefined;
  LINKEDIN_OAUTH_CLIENT_SECRET?: string | undefined;
  SLACK_OAUTH_CLIENT_ID?: string | undefined;
  SLACK_OAUTH_CLIENT_SECRET?: string | undefined;
  ORCID_CLIENT_ID?: string | undefined;
  ORCID_CLIENT_SECRET?: string | undefined;
}

export function getOAuthProviderLabel(id: string | null | undefined): string {
  if (!id) return "your provider";
  if (isOAuthProviderId(id)) return OAUTH_PROVIDERS[id].label;
  return id;
}

export function getOAuthSigningSecret(env: OAuthEnv): string | null {
  return env.OAUTH_STATE_SECRET || env.PASSWORD_PEPPER || null;
}

export function getProviderCredentials(
  provider: OAuthProviderId,
  env: OAuthEnv,
): OAuthProviderCredentials | null {
  switch (provider) {
    case "huggingface":
      return env.HUGGINGFACE_CLIENT_ID && env.HUGGINGFACE_CLIENT_SECRET
        ? { clientId: env.HUGGINGFACE_CLIENT_ID, clientSecret: env.HUGGINGFACE_CLIENT_SECRET }
        : null;
    case "apple":
      return env.APPLE_CLIENT_ID && env.APPLE_TEAM_ID && env.APPLE_KEY_ID && env.APPLE_PRIVATE_KEY
        ? {
            clientId: env.APPLE_CLIENT_ID,
            appleTeamId: env.APPLE_TEAM_ID,
            appleKeyId: env.APPLE_KEY_ID,
            applePrivateKey: env.APPLE_PRIVATE_KEY,
          }
        : null;
    case "github":
      return env.GITHUB_OAUTH_CLIENT_ID && env.GITHUB_OAUTH_CLIENT_SECRET
        ? { clientId: env.GITHUB_OAUTH_CLIENT_ID, clientSecret: env.GITHUB_OAUTH_CLIENT_SECRET }
        : null;
    case "claude":
      return env.CLAUDE_CLIENT_ID && env.CLAUDE_CLIENT_SECRET
        ? { clientId: env.CLAUDE_CLIENT_ID, clientSecret: env.CLAUDE_CLIENT_SECRET }
        : null;
    case "chatgpt":
      return env.OPENAI_CLIENT_ID && env.OPENAI_CLIENT_SECRET
        ? { clientId: env.OPENAI_CLIENT_ID, clientSecret: env.OPENAI_CLIENT_SECRET }
        : null;
    case "google":
      return env.GOOGLE_OAUTH_CLIENT_ID && env.GOOGLE_OAUTH_CLIENT_SECRET
        ? { clientId: env.GOOGLE_OAUTH_CLIENT_ID, clientSecret: env.GOOGLE_OAUTH_CLIENT_SECRET }
        : null;
    case "microsoft":
      return env.MICROSOFT_OAUTH_CLIENT_ID && env.MICROSOFT_OAUTH_CLIENT_SECRET
        ? { clientId: env.MICROSOFT_OAUTH_CLIENT_ID, clientSecret: env.MICROSOFT_OAUTH_CLIENT_SECRET }
        : null;
    case "x":
      return env.X_OAUTH_CLIENT_ID && env.X_OAUTH_CLIENT_SECRET
        ? { clientId: env.X_OAUTH_CLIENT_ID, clientSecret: env.X_OAUTH_CLIENT_SECRET }
        : null;
    case "civitai":
      return env.CIVITAI_CLIENT_ID && env.CIVITAI_CLIENT_SECRET
        ? { clientId: env.CIVITAI_CLIENT_ID, clientSecret: env.CIVITAI_CLIENT_SECRET }
        : null;
    case "discord":
      return env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET
        ? { clientId: env.DISCORD_CLIENT_ID, clientSecret: env.DISCORD_CLIENT_SECRET }
        : null;
    case "gitlab":
      return env.GITLAB_CLIENT_ID && env.GITLAB_CLIENT_SECRET
        ? { clientId: env.GITLAB_CLIENT_ID, clientSecret: env.GITLAB_CLIENT_SECRET }
        : null;
    case "kaggle":
      return env.KAGGLE_CLIENT_ID
        ? { clientId: env.KAGGLE_CLIENT_ID, clientSecret: env.KAGGLE_CLIENT_SECRET }
        : null;
    case "linkedin":
      return env.LINKEDIN_OAUTH_CLIENT_ID && env.LINKEDIN_OAUTH_CLIENT_SECRET
        ? { clientId: env.LINKEDIN_OAUTH_CLIENT_ID, clientSecret: env.LINKEDIN_OAUTH_CLIENT_SECRET }
        : null;
    case "slack":
      return env.SLACK_OAUTH_CLIENT_ID && env.SLACK_OAUTH_CLIENT_SECRET
        ? { clientId: env.SLACK_OAUTH_CLIENT_ID, clientSecret: env.SLACK_OAUTH_CLIENT_SECRET }
        : null;
    case "orcid":
      return env.ORCID_CLIENT_ID && env.ORCID_CLIENT_SECRET
        ? { clientId: env.ORCID_CLIENT_ID, clientSecret: env.ORCID_CLIENT_SECRET }
        : null;
  }
}

export function isProviderConfigured(provider: OAuthProviderId, env: OAuthEnv): boolean {
  return Boolean(getOAuthSigningSecret(env) && getProviderCredentials(provider, env));
}

export function listConfiguredProviders(env: OAuthEnv): Record<OAuthProviderId, boolean> {
  const out = {} as Record<OAuthProviderId, boolean>;
  for (const id of OAUTH_PROVIDER_IDS) {
    out[id] = isProviderConfigured(id, env);
  }
  return out;
}
