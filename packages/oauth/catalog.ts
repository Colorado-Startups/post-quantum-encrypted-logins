/**
 * Catalog and endpoint configuration for the 15 zero-dependency WebCrypto
 * OAuth 2.0 / OIDC identity providers.
 *
 * Zero runtime dependencies, zero product branding, zero committed secrets.
 */

import type { D1AuthEnv } from "../cloudflare-d1/index.js";
import { APPLE_AUDIENCE } from "./crypto.js";

export const OAUTH_PROVIDER_IDS = [
  "huggingface",
  "apple",
  "github",
  "claude",
  "chatgpt",
  "google",
  "microsoft",
  "x",
  "civitai",
  "discord",
  "gitlab",
  "kaggle",
  "linkedin",
  "slack",
  "orcid",
] as const;

export type OAuthProviderId = (typeof OAUTH_PROVIDER_IDS)[number];

const OAUTH_PROVIDER_SET: ReadonlySet<string> = new Set(OAUTH_PROVIDER_IDS);

export function isOAuthProviderId(value: string): value is OAuthProviderId {
  return OAUTH_PROVIDER_SET.has(value);
}

export type OAuthProviderTier = "featured" | "ai-app" | "community";

export interface OAuthProviderMeta {
  id: OAuthProviderId;
  label: string;
  tier: OAuthProviderTier;
  shortNote: string;
}

export const OAUTH_PROVIDERS: Readonly<Record<OAuthProviderId, OAuthProviderMeta>> = {
  huggingface: {
    id: "huggingface",
    label: "Hugging Face",
    tier: "featured",
    shortNote: "Open models, datasets & Spaces",
  },
  apple: {
    id: "apple",
    label: "Apple",
    tier: "featured",
    shortNote: "Sign in with Apple",
  },
  github: {
    id: "github",
    label: "GitHub",
    tier: "featured",
    shortNote: "Code, open source & Zed",
  },
  claude: {
    id: "claude",
    label: "Claude",
    tier: "ai-app",
    shortNote: "Sign in with Claude (OIDC)",
  },
  chatgpt: {
    id: "chatgpt",
    label: "ChatGPT",
    tier: "ai-app",
    shortNote: "Sign in with ChatGPT (OIDC)",
  },
  google: {
    id: "google",
    label: "Google",
    tier: "ai-app",
    shortNote: "Antigravity & Gemini",
  },
  microsoft: {
    id: "microsoft",
    label: "Microsoft",
    tier: "ai-app",
    shortNote: "Copilot & Entra / Outlook",
  },
  x: {
    id: "x",
    label: "X",
    tier: "ai-app",
    shortNote: "Grok Build / X OAuth 2.0",
  },
  civitai: {
    id: "civitai",
    label: "CivitAI",
    tier: "community",
    shortNote: "Open image & LoRA models",
  },
  discord: {
    id: "discord",
    label: "Discord",
    tier: "community",
    shortNote: "AI builder servers",
  },
  gitlab: {
    id: "gitlab",
    label: "GitLab",
    tier: "community",
    shortNote: "Open-source repositories",
  },
  kaggle: {
    id: "kaggle",
    label: "Kaggle",
    tier: "community",
    shortNote: "Competitions & datasets",
  },
  linkedin: {
    id: "linkedin",
    label: "LinkedIn",
    tier: "community",
    shortNote: "Founder & builder profile",
  },
  slack: {
    id: "slack",
    label: "Slack",
    tier: "community",
    shortNote: "Workspace OpenID Connect",
  },
  orcid: {
    id: "orcid",
    label: "ORCID",
    tier: "community",
    shortNote: "AI & academic research ID",
  },
};

export const FEATURED_PROVIDER_IDS = [
  "huggingface",
  "apple",
  "github",
] as const satisfies readonly OAuthProviderId[];

export const AI_APP_PROVIDER_IDS = [
  "claude",
  "chatgpt",
  "google",
  "microsoft",
  "x",
] as const satisfies readonly OAuthProviderId[];

export const AI_COMMUNITY_PROVIDER_IDS = [
  "civitai",
  "discord",
  "gitlab",
  "kaggle",
  "linkedin",
  "slack",
  "orcid",
] as const satisfies readonly OAuthProviderId[];

export type OAuthClientAuthMethod =
  | "client_secret_post"
  | "client_secret_basic"
  | "apple_client_secret_jwt"
  | "pkce_public_or_basic";

export interface OAuthProviderConfig {
  id: OAuthProviderId;
  authorizeUrl: string;
  tokenUrl: string;
  userinfoUrl?: string;
  jwksUrl?: string;
  issuer?: string;
  scope: string;
  pkce: boolean;
  responseMode?: "form_post";
  clientAuth: OAuthClientAuthMethod;
  extraAuthorizeParams?: Readonly<Record<string, string>>;
}

export const PROVIDER_CONFIGS: Readonly<Record<OAuthProviderId, OAuthProviderConfig>> = {
  huggingface: {
    id: "huggingface",
    authorizeUrl: "https://huggingface.co/oauth/authorize",
    tokenUrl: "https://huggingface.co/oauth/token",
    userinfoUrl: "https://huggingface.co/oauth/userinfo",
    scope: "openid profile email",
    pkce: true,
    clientAuth: "client_secret_basic",
  },
  apple: {
    id: "apple",
    authorizeUrl: "https://appleid.apple.com/auth/authorize",
    tokenUrl: "https://appleid.apple.com/auth/token",
    jwksUrl: "https://appleid.apple.com/auth/keys",
    issuer: APPLE_AUDIENCE,
    scope: "name email",
    pkce: true,
    responseMode: "form_post",
    clientAuth: "apple_client_secret_jwt",
  },
  github: {
    id: "github",
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    userinfoUrl: "https://api.github.com/user",
    scope: "read:user user:email",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  claude: {
    id: "claude",
    authorizeUrl: "https://auth.claude.com/oauth/authorize",
    tokenUrl: "https://auth.claude.com/v1/oauth/token",
    userinfoUrl: "https://auth.claude.com/v1/oauth/userinfo",
    jwksUrl: "https://identity.anthropic.com/users/jwks.json",
    issuer: "https://identity.anthropic.com/users",
    scope: "openid profile email",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  chatgpt: {
    id: "chatgpt",
    authorizeUrl: "https://auth.openai.com/api/accounts/authorize",
    tokenUrl: "https://auth.openai.com/api/accounts/oauth/token",
    jwksUrl: "https://auth.openai.com/.well-known/jwks.json",
    issuer: "https://auth.openai.com",
    scope: "openid profile email",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  google: {
    id: "google",
    authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    userinfoUrl: "https://openidconnect.googleapis.com/v1/userinfo",
    scope: "openid profile email",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  microsoft: {
    id: "microsoft",
    authorizeUrl: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    tokenUrl: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    userinfoUrl: "https://graph.microsoft.com/v1.0/me",
    jwksUrl: "https://login.microsoftonline.com/common/discovery/v2.0/keys",
    scope: "openid profile email User.Read",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  x: {
    id: "x",
    authorizeUrl: "https://x.com/i/oauth2/authorize",
    tokenUrl: "https://api.x.com/2/oauth2/token",
    userinfoUrl: "https://api.x.com/2/users/me",
    scope: "users.read tweet.read",
    pkce: true,
    clientAuth: "client_secret_basic",
  },
  civitai: {
    id: "civitai",
    authorizeUrl: "https://auth.civitai.com/api/auth/oauth/authorize",
    tokenUrl: "https://auth.civitai.com/api/auth/oauth/token",
    userinfoUrl: "https://auth.civitai.com/api/auth/oauth/userinfo",
    scope: "UserRead",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  discord: {
    id: "discord",
    authorizeUrl: "https://discord.com/oauth2/authorize",
    tokenUrl: "https://discord.com/api/oauth2/token",
    userinfoUrl: "https://discord.com/api/users/@me",
    scope: "identify email",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  gitlab: {
    id: "gitlab",
    authorizeUrl: "https://gitlab.com/oauth/authorize",
    tokenUrl: "https://gitlab.com/oauth/token",
    userinfoUrl: "https://gitlab.com/oauth/userinfo",
    scope: "openid profile email",
    pkce: true,
    clientAuth: "client_secret_post",
  },
  kaggle: {
    id: "kaggle",
    authorizeUrl: "https://www.kaggle.com/api/v1/oauth2/authorize",
    tokenUrl: "https://www.kaggle.com/api/v1/oauth2/token",
    scope: "datasets.get:*",
    pkce: true,
    clientAuth: "pkce_public_or_basic",
  },
  linkedin: {
    id: "linkedin",
    authorizeUrl: "https://www.linkedin.com/oauth/v2/authorization",
    tokenUrl: "https://www.linkedin.com/oauth/v2/accessToken",
    userinfoUrl: "https://api.linkedin.com/v2/userinfo",
    scope: "openid profile email",
    pkce: false,
    clientAuth: "client_secret_post",
  },
  slack: {
    id: "slack",
    authorizeUrl: "https://slack.com/openid/connect/authorize",
    tokenUrl: "https://slack.com/api/openid.connect.token",
    userinfoUrl: "https://slack.com/api/openid.connect.userInfo",
    scope: "openid profile email",
    pkce: false,
    clientAuth: "client_secret_post",
  },
  orcid: {
    id: "orcid",
    authorizeUrl: "https://orcid.org/oauth/authorize",
    tokenUrl: "https://orcid.org/oauth/token",
    userinfoUrl: "https://orcid.org/oauth/userinfo",
    scope: "openid",
    pkce: false,
    clientAuth: "client_secret_post",
  },
};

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
