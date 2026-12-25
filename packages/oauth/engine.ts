/**
 * Zero-dependency WebCrypto OAuth 2.0 / OIDC authorization URL builder and
 * authorization-code exchange engine for all 15 identity providers.
 *
 * Security invariants:
 * - Provider access tokens and refresh tokens are used ephemerally inside
 *   the exchange call and are never returned, persisted, or logged.
 * - Microsoft multi-tenant `/common` sign-ins enforce `nOAuth` protection:
 *   email is read strictly from a signature-verified `id_token` and trusted
 *   only for the personal MSA tenant or when `xms_edov === true`.
 * - GitHub email verification strictly checks `/user/emails`.
 */

import { isValidEmail, normalizeEmail, singleLine } from "../cloudflare-d1/index.js";
import {
  PROVIDER_CONFIGS,
  type OAuthProviderCredentials,
  type OAuthProviderId,
} from "./catalog.js";
import {
  fetchWithTimeout,
  signAppleClientSecretJwt,
  verifyOidcIdToken,
  type FetchLike,
} from "./crypto.js";

export const OAUTH_USER_AGENT =
  "post-quantum-encrypted-logins (+https://github.com/Colorado-Startups/post-quantum-encrypted-logins)";
export const MICROSOFT_MSA_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad";

export interface OAuthProfile {
  provider: OAuthProviderId;
  subject: string;
  email: string | null;
  emailVerified: boolean;
  displayName: string | null;
  username: string | null;
}

interface TokenResponse {
  access_token?: string;
  id_token?: string;
  user_id?: string | number;
  username?: string;
  orcid?: string;
  name?: string;
  ok?: boolean;
}

function cleanOptionalText(raw: unknown, maxLen: number): string | null {
  if (typeof raw !== "string") return null;
  const cleaned = singleLine(raw).slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function parseBoolClaim(raw: unknown): boolean {
  return raw === true || raw === "true";
}

function cleanNormalizedEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const normalized = normalizeEmail(raw);
  return isValidEmail(normalized) ? normalized : null;
}

function parseAppleUserName(rawUserJson: string | null | undefined): string | null {
  if (!rawUserJson) return null;
  try {
    const parsed = JSON.parse(rawUserJson) as {
      name?: { firstName?: unknown; lastName?: unknown };
    };
    const first = cleanOptionalText(parsed.name?.firstName, 60) ?? "";
    const last = cleanOptionalText(parsed.name?.lastName, 60) ?? "";
    const combined = `${first} ${last}`.trim().slice(0, 120);
    return combined.length > 0 ? combined : null;
  } catch {
    return null;
  }
}

async function fetchJsonRecord(
  url: string,
  accessToken: string,
  fetchImpl?: FetchLike,
): Promise<Record<string, unknown>> {
  const res = await fetchWithTimeout(
    url,
    {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json",
        "User-Agent": OAUTH_USER_AGENT,
      },
    },
    { fetchImpl },
  );
  if (!res.ok) throw new Error(`Userinfo failed (${res.status})`);
  const data: unknown = await res.json();
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("Invalid userinfo JSON");
  }
  return data as Record<string, unknown>;
}

export function buildAuthorizeUrl(
  provider: OAuthProviderId,
  credentials: OAuthProviderCredentials,
  params: {
    redirectUri: string;
    state: string;
    codeChallenge: string;
    nonce: string;
  },
): string {
  const cfg = PROVIDER_CONFIGS[provider];
  const url = new URL(cfg.authorizeUrl);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", credentials.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("scope", cfg.scope);
  url.searchParams.set("state", params.state);
  if (cfg.pkce) {
    url.searchParams.set("code_challenge", params.codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
  }
  if (cfg.responseMode) {
    url.searchParams.set("response_mode", cfg.responseMode);
  }
  if (cfg.jwksUrl || cfg.scope.split(" ").includes("openid")) {
    url.searchParams.set("nonce", params.nonce);
  }
  if (cfg.extraAuthorizeParams) {
    for (const [k, v] of Object.entries(cfg.extraAuthorizeParams)) {
      url.searchParams.set(k, v);
    }
  }
  return url.toString();
}

export async function exchangeCodeAndFetchProfile(
  provider: OAuthProviderId,
  credentials: OAuthProviderCredentials,
  opts: {
    code: string;
    redirectUri: string;
    codeVerifier: string;
    nonce: string;
    appleUserJson?: string | null | undefined;
    now?: Date | undefined;
    fetchImpl?: FetchLike | undefined;
  },
): Promise<OAuthProfile> {
  const cfg = PROVIDER_CONFIGS[provider];
  const form = new URLSearchParams();
  form.set("grant_type", "authorization_code");
  form.set("code", opts.code);
  form.set("redirect_uri", opts.redirectUri);
  if (cfg.pkce) {
    form.set("code_verifier", opts.codeVerifier);
  }

  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
    "User-Agent": OAUTH_USER_AGENT,
  });

  if (cfg.clientAuth === "client_secret_basic") {
    const basic = btoa(`${credentials.clientId}:${credentials.clientSecret ?? ""}`);
    headers.set("Authorization", `Basic ${basic}`);
  } else if (cfg.clientAuth === "pkce_public_or_basic") {
    if (credentials.clientSecret) {
      const basic = btoa(`${credentials.clientId}:${credentials.clientSecret}`);
      headers.set("Authorization", `Basic ${basic}`);
    } else {
      form.set("client_id", credentials.clientId);
    }
  } else if (cfg.clientAuth === "apple_client_secret_jwt") {
    if (!credentials.appleTeamId || !credentials.appleKeyId || !credentials.applePrivateKey) {
      throw new Error("Missing Apple OAuth signing credentials");
    }
    const appleSecret = await signAppleClientSecretJwt(
      {
        clientId: credentials.clientId,
        teamId: credentials.appleTeamId,
        keyId: credentials.appleKeyId,
        privateKey: credentials.applePrivateKey,
      },
      opts.now,
    );
    form.set("client_id", credentials.clientId);
    form.set("client_secret", appleSecret);
  } else {
    form.set("client_id", credentials.clientId);
    if (credentials.clientSecret) {
      form.set("client_secret", credentials.clientSecret);
    }
  }

  const tokenRes = await fetchWithTimeout(
    cfg.tokenUrl,
    {
      method: "POST",
      headers,
      body: form.toString(),
    },
    { fetchImpl: opts.fetchImpl },
  );
  if (!tokenRes.ok) {
    throw new Error(`Token exchange failed for ${provider} (${tokenRes.status})`);
  }
  const tokens = (await tokenRes.json()) as TokenResponse;
  if (provider === "slack" && tokens.ok === false) {
    throw new Error("Slack token exchange returned ok=false");
  }

  // OIDC id_token providers (Apple, ChatGPT).
  if (provider === "apple" || provider === "chatgpt") {
    if (!tokens.id_token || !cfg.jwksUrl || !cfg.issuer) {
      throw new Error(`Missing id_token for ${provider}`);
    }
    const claims = await verifyOidcIdToken(tokens.id_token, {
      jwksUrl: cfg.jwksUrl,
      issuer: cfg.issuer,
      audience: credentials.clientId,
      nonce: opts.nonce,
      now: opts.now,
      fetchImpl: opts.fetchImpl,
    });
    const email = cleanNormalizedEmail(claims.email);
    const emailVerified = email !== null && parseBoolClaim(claims.email_verified);
    const displayName =
      provider === "apple"
        ? (parseAppleUserName(opts.appleUserJson) ?? cleanOptionalText(claims.name, 120))
        : cleanOptionalText(claims.name, 120);
    return {
      provider,
      subject: String(claims.sub),
      email,
      emailVerified,
      displayName,
      username: cleanOptionalText(claims.preferred_username, 80),
    };
  }

  // Kaggle returns user_id / username directly on the token response.
  if (provider === "kaggle") {
    const subject =
      tokens.user_id !== undefined
        ? String(tokens.user_id)
        : cleanOptionalText(tokens.username, 120);
    if (!subject) throw new Error("Missing Kaggle user identifier");
    const username = cleanOptionalText(tokens.username, 80);
    return {
      provider,
      subject,
      email: null,
      emailVerified: false,
      displayName: username,
      username,
    };
  }

  // Claude supports signed id_token with fallback to userinfo endpoint.
  if (provider === "claude" && tokens.id_token && cfg.jwksUrl && cfg.issuer) {
    const claims = await verifyOidcIdToken(tokens.id_token, {
      jwksUrl: cfg.jwksUrl,
      issuer: cfg.issuer,
      audience: credentials.clientId,
      nonce: opts.nonce,
      now: opts.now,
      fetchImpl: opts.fetchImpl,
    });
    const email = cleanNormalizedEmail(claims.email);
    const emailVerified = email !== null && parseBoolClaim(claims.email_verified);
    return {
      provider,
      subject: String(claims.sub),
      email,
      emailVerified,
      displayName: cleanOptionalText(claims.name, 120),
      username: cleanOptionalText(claims.preferred_username, 80),
    };
  }

  const accessToken = tokens.access_token;
  if (!accessToken || !cfg.userinfoUrl) {
    throw new Error(`Missing access_token or userinfoUrl for ${provider}`);
  }

  // GitHub requires /user + /user/emails to confirm verified primary email.
  if (provider === "github") {
    const user = await fetchJsonRecord(cfg.userinfoUrl, accessToken, opts.fetchImpl);
    const subject = user["id"] !== undefined ? String(user["id"]) : "";
    if (!subject) throw new Error("Missing GitHub user id");
    let email: string | null = null;
    let emailVerified = false;
    try {
      const emailsRes = await fetchWithTimeout(
        "https://api.github.com/user/emails",
        {
          headers: {
            Authorization: `Bearer ${accessToken}`,
            Accept: "application/vnd.github+json",
            "User-Agent": OAUTH_USER_AGENT,
          },
        },
        { fetchImpl: opts.fetchImpl },
      );
      if (emailsRes.ok) {
        const list = (await emailsRes.json()) as Array<{
          email?: string;
          primary?: boolean;
          verified?: boolean;
        }>;
        if (Array.isArray(list)) {
          const primaryVerified = list.find((e) => e.primary === true && e.verified === true && e.email);
          const anyVerified = primaryVerified ?? list.find((e) => e.verified === true && e.email);
          if (anyVerified?.email) {
            email = cleanNormalizedEmail(anyVerified.email);
            emailVerified = email !== null;
          }
        }
      }
    } catch {
      // Leave email unverified if /user/emails is unreachable.
    }
    return {
      provider,
      subject,
      email,
      emailVerified,
      displayName: cleanOptionalText(user["name"], 120) ?? cleanOptionalText(user["login"], 120),
      username: cleanOptionalText(user["login"], 80),
    };
  }

  // X OAuth 2.0 returns { data: { id, name, username } } without email.
  if (provider === "x") {
    const body = await fetchJsonRecord(cfg.userinfoUrl, accessToken, opts.fetchImpl);
    const data =
      body["data"] && typeof body["data"] === "object" && !Array.isArray(body["data"])
        ? (body["data"] as Record<string, unknown>)
        : body;
    const subject = cleanOptionalText(data["id"], 128);
    if (!subject) throw new Error("Missing X user id");
    return {
      provider,
      subject,
      email: null,
      emailVerified: false,
      displayName: cleanOptionalText(data["name"], 120) ?? cleanOptionalText(data["username"], 120),
      username: cleanOptionalText(data["username"], 80),
    };
  }

  // Microsoft multi-tenant /common nOAuth defense:
  // Email is sourced strictly from verified id_token claims.email and trusted
  // ONLY for personal MSA tenant or when xms_edov === true.
  // Never merge Graph /v1.0/me mail or userPrincipalName into emailVerified.
  if (provider === "microsoft") {
    const info = await fetchJsonRecord(cfg.userinfoUrl, accessToken, opts.fetchImpl);
    const subject = cleanOptionalText(info["id"], 128);
    if (!subject) throw new Error("Missing Microsoft user id");
    let email: string | null = null;
    let emailVerified = false;
    let displayName = cleanOptionalText(info["displayName"], 120);
    if (tokens.id_token && cfg.jwksUrl) {
      const claims = await verifyOidcIdToken(tokens.id_token, {
        jwksUrl: cfg.jwksUrl,
        issuer: (iss, c) =>
          typeof c.tid === "string" &&
          c.tid.length > 0 &&
          iss === `https://login.microsoftonline.com/${c.tid}/v2.0`,
        audience: credentials.clientId,
        nonce: opts.nonce,
        now: opts.now,
        fetchImpl: opts.fetchImpl,
      });
      email = cleanNormalizedEmail(claims.email);
      displayName = displayName ?? cleanOptionalText(claims.name, 120);
      const isPersonalMsa = claims.tid === MICROSOFT_MSA_TENANT_ID;
      emailVerified = email !== null && (isPersonalMsa || parseBoolClaim(claims.xms_edov));
    }
    return {
      provider,
      subject,
      email,
      emailVerified,
      displayName,
      username: cleanOptionalText(info["userPrincipalName"], 80),
    };
  }

  // Discord returns email + verified boolean.
  if (provider === "discord") {
    const info = await fetchJsonRecord(cfg.userinfoUrl, accessToken, opts.fetchImpl);
    const subject = cleanOptionalText(info["id"], 128);
    if (!subject) throw new Error("Missing Discord user id");
    const email = cleanNormalizedEmail(info["email"]);
    const emailVerified = email !== null && parseBoolClaim(info["verified"]);
    return {
      provider,
      subject,
      email,
      emailVerified,
      displayName:
        cleanOptionalText(info["global_name"], 120) ?? cleanOptionalText(info["username"], 120),
      username: cleanOptionalText(info["username"], 80),
    };
  }

  // Standard OIDC / OAuth userinfo providers:
  // Hugging Face, Claude fallback, Google, CivitAI, GitLab, LinkedIn, Slack, ORCID.
  const info = await fetchJsonRecord(cfg.userinfoUrl, accessToken, opts.fetchImpl);
  if (provider === "slack" && info["ok"] === false) {
    throw new Error("Slack userinfo returned ok=false");
  }
  const subject =
    cleanOptionalText(info["sub"], 128) ??
    cleanOptionalText(info["id"], 128) ??
    (typeof info["id"] === "number" ? String(info["id"]) : null) ??
    cleanOptionalText(tokens.orcid, 64);
  if (!subject) throw new Error(`Missing user subject for ${provider}`);

  const email = cleanNormalizedEmail(info["email"]);
  const rawEmailVerified = info["email_verified"] ?? info["emailVerified"];
  const emailVerified = email !== null && parseBoolClaim(rawEmailVerified);

  return {
    provider,
    subject,
    email,
    emailVerified,
    displayName:
      cleanOptionalText(info["name"], 120) ??
      cleanOptionalText(info["preferred_username"], 120) ??
      cleanOptionalText(info["username"], 120) ??
      cleanOptionalText(tokens.name, 120),
    username:
      cleanOptionalText(info["preferred_username"], 80) ??
      cleanOptionalText(info["username"], 80) ??
      (provider === "orcid" ? subject : null),
  };
}
