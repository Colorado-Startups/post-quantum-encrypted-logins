/**
 * Structural Cloudflare D1, rate-limiting, member, and HTTP handler types
 * for `@colorado-startups/post-quantum-encrypted-logins/cloudflare-d1`.
 *
 * Zero runtime dependencies and zero `node:*` imports.
 */

export interface D1LikeMeta {
  changes?: number;
}

export interface D1LikeResult<T = unknown> {
  success?: boolean;
  results?: T[];
  meta: D1LikeMeta;
}

export interface D1LikePreparedStatement {
  bind(...values: unknown[]): D1LikePreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  run<T = Record<string, unknown>>(): Promise<D1LikeResult<T>>;
  all<T = Record<string, unknown>>(): Promise<D1LikeResult<T>>;
}

export interface D1LikeDatabase {
  prepare(query: string): D1LikePreparedStatement;
  batch<T = unknown>(statements: D1LikePreparedStatement[]): Promise<D1LikeResult<T>[]>;
}

export interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export type AuthTokenPurpose = "verify_email" | "magic_login" | "password_reset";

export interface MemberRow {
  id: string;
  email: string;
  password_hash: string | null;
  display_name: string | null;
  company: string | null;
  role: string | null;
  region: string | null;
  bio: string | null;
  website_url: string | null;
  linkedin_url: string | null;
  email_verified_at: string | null;
  consent_terms_at: string | null;
  consent_privacy_at: string | null;
  consent_version: string | null;
  resend_contact_id: string | null;
  resend_synced: number;
  resend_sync_status: string;
  resend_synced_at: string | null;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
}

export interface SafeMember {
  id: string;
  email: string;
  display_name: string | null;
  company: string | null;
  role: string | null;
  region: string | null;
  bio: string | null;
  website_url: string | null;
  linkedin_url: string | null;
  email_verified: boolean;
  email_verified_at: string | null;
  has_password: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface SessionMember extends MemberRow {
  token_hash: string;
  session_created_at: string;
  session_expires_at: string;
}

export interface JoinMemberInput {
  email: string;
  password?: string | undefined;
  displayName?: string | null | undefined;
  company?: string | null | undefined;
  role?: string | null | undefined;
  region?: string | null | undefined;
  websiteUrl?: string | null | undefined;
  linkedinUrl?: string | null | undefined;
  newsletterOptIn?: boolean | undefined;
  consentTerms?: boolean | undefined;
  consentPrivacy?: boolean | undefined;
  consentVersion?: string | undefined;
  sourceChannel?: string | undefined;
  sourceDetail?: string | null | undefined;
  completedQuests?: readonly string[] | undefined;
}

export type JoinMemberResult =
  | {
      created: true;
      neutral: false;
      memberId: string;
      email: string;
      displayName: string | null;
      suppressed: boolean;
      newsletterOptIn: boolean;
      tokenPurpose: "verify_email" | "magic_login";
      token: string;
      tokenExpiresAt: string;
    }
  | {
      created: false;
      neutral: true;
    };

export interface AuthEmailDispatch {
  purpose: AuthTokenPurpose;
  email: string;
  memberId: string;
  displayName: string | null;
  token: string;
  expiresAt: string;
}

export interface D1AuthEnv {
  DB: D1LikeDatabase;
  PASSWORD_PEPPER?: string | undefined;
  AUTH_RATE_LIMIT?: RateLimitBinding | undefined;
}

export interface D1AuthHandlerOptions {
  /** Base path used in rate-limit keys. Defaults to "/api/auth". */
  routePrefix?: string | undefined;
  /** Session lifetime in seconds. Defaults to 30 days (2,592,000s). */
  sessionTtlSeconds?: number | undefined;
  /** Single-use auth token lifetime in seconds. Defaults to 1 hour (3,600s). */
  tokenTtlSeconds?: number | undefined;
  /** Consent version recorded on join. Defaults to "2026-12-25". */
  consentVersion?: string | undefined;
  /** Cookie names (host-only). Defaults to HOST_ONLY_COOKIES. */
  sessionCookieName?: string | undefined;
  loggedInCookieName?: string | undefined;
  /** Whether cookies set `Secure` (defaults to true; set false only for plain HTTP loopback tests). */
  secureCookies?: boolean | undefined;
  /** Maximum JSON request body size in bytes. Defaults to 16,384. */
  maxJsonBytes?: number | undefined;
  /** Set true to fail closed (429/503) if the rate limiter throws. Defaults to false (fail open). */
  rateLimitFailClosed?: boolean | undefined;
  /** Time provider for deterministic tests. */
  now?: (() => Date) | undefined;
  /**
   * Outbound email hook for verify_email, magic_login, and password_reset.
   * Raw tokens are passed exclusively to this callback and never returned in HTTP bodies.
   */
  onSendAuthEmail?: ((dispatch: AuthEmailDispatch) => Promise<void> | void) | undefined;
}
