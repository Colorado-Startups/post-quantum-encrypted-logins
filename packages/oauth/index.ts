export {
  AI_APP_PROVIDER_IDS,
  AI_COMMUNITY_PROVIDER_IDS,
  FEATURED_PROVIDER_IDS,
  OAUTH_PROVIDERS,
  OAUTH_PROVIDER_IDS,
  PROVIDER_CONFIGS,
  getOAuthProviderLabel,
  getOAuthSigningSecret,
  getProviderCredentials,
  isOAuthProviderId,
  isProviderConfigured,
  listConfiguredProviders,
  type OAuthClientAuthMethod,
  type OAuthEnv,
  type OAuthProviderConfig,
  type OAuthProviderCredentials,
  type OAuthProviderId,
  type OAuthProviderMeta,
  type OAuthProviderTier,
} from "./catalog.js";

export {
  APPLE_AUDIENCE,
  DEFAULT_OAUTH_FETCH_TIMEOUT_MS,
  MAX_JWKS_BYTES,
  MAX_STATE_TOKEN_BYTES,
  createPkce,
  fetchWithTimeout,
  signAppleClientSecretJwt,
  signHmacStateToken,
  verifyHmacStateToken,
  verifyOidcIdToken,
  verifyPkceS256,
  type AppleClientSecretInput,
  type FetchLike,
  type IdTokenClaims,
  type VerifyOidcIdTokenOptions,
} from "./crypto.js";

export {
  MICROSOFT_MSA_TENANT_ID,
  OAUTH_USER_AGENT,
  buildAuthorizeUrl,
  exchangeCodeAndFetchProfile,
  type OAuthProfile,
} from "./engine.js";

export {
  DEFAULT_VERIFY_RESEND_COOLDOWN_SECONDS,
  completePendingOAuthSignup,
  findOAuthIdentity,
  listMemberOAuthIdentities,
  resendPendingOAuthVerification,
  resolveOAuthCallbackIdentity,
  unlinkOAuthIdentity,
  type MemberOAuthIdentityRow,
  type OAuthIntent,
  type ResolveOAuthCallbackResult,
} from "./store.js";

export {
  MAX_RETURN_PATH_LENGTH,
  OAUTH_PENDING_COOKIE,
  OAUTH_PENDING_TTL_SECONDS,
  OAUTH_STATE_COOKIE,
  OAUTH_STATE_TTL_SECONDS,
  createOAuthHandlers,
  sanitizeReturnPath,
  type OAuthHandlerOptions,
} from "./handlers.js";
