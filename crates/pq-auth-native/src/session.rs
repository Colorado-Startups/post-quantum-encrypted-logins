//! Native session lifecycle coordinator combining [`SecretStore`],
//! [`AuthorizationSession`] (PKCE `S256` / `state` / `nonce`), [`LoopbackServer`],
//! and FIPS 204 `ML-DSA-65` assertion/ID-token verification.
//!
//! Only non-secret [`SessionSummary`] values leave the manager for UI layers.
//! Verified access tokens are returned exclusively as [`Zeroizing<String>`] for
//! in-process Rust consumers such as the allowlisted Tauri proxy.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::loopback::{LoopbackConfig, LoopbackError, LoopbackServer};
use crate::passkey::{SystemBrowserAuth, SystemBrowserAuthOptions, SystemBrowserAuthRequest};
use crate::pkce::{AuthorizationSession, AuthorizeUrlParams, PkceError, build_authorize_url};
use crate::secret_store::{
    STORED_SESSION_SCHEMA_VERSION, SecretStore, SecretStoreError, StoredSession,
    validate_account_id,
};
use crate::verifier::{
    DEFAULT_CLOCK_SKEW_SECONDS, DEFAULT_MAX_LIFETIME_SECONDS, DEFAULT_MAX_TOKEN_BYTES,
    MlDsa65Keyring, VerifiedAssertion, VerifyAssertionOptions, VerifyError, VerifyIdTokenOptions,
    verify_oidc_id_token, verify_v2_assertion,
};

/// Default refresh leeway before `expires_at` (seconds).
pub const DEFAULT_REFRESH_LEEWAY_SECONDS: i64 = 60;

/// Default secret-store account identifier.
pub const DEFAULT_ACCOUNT_ID: &str = "default";

/// Non-secret session status safe to serialize across IPC and WebView boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub authenticated: bool,
    pub member_id: Option<String>,
    pub display_name: Option<String>,
    pub email_verified: bool,
    pub expires_at: Option<i64>,
}

impl SessionSummary {
    /// Returns an unauthenticated summary containing no member data.
    #[must_use]
    pub fn unauthenticated() -> Self {
        Self {
            authenticated: false,
            member_id: None,
            display_name: None,
            email_verified: false,
            expires_at: None,
        }
    }

    /// Builds a non-secret summary from a verified [`StoredSession`].
    #[must_use]
    pub fn from_stored(session: &StoredSession, now_seconds: i64) -> Self {
        if session.expires_at <= now_seconds {
            return Self::unauthenticated();
        }
        Self {
            authenticated: true,
            member_id: Some(session.member_id.clone()),
            display_name: session.display_name.clone(),
            email_verified: session.email_verified,
            expires_at: Some(session.expires_at),
        }
    }
}

/// Errors produced by [`SessionManager`].
///
/// Variants never embed raw tokens, authorization codes, verifiers, or emails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// Invalid [`SessionConfig`] parameter.
    InvalidConfig(String),
    /// PKCE, state, nonce, or authorize URL error.
    Pkce(PkceError),
    /// RFC 8252 loopback callback listener error.
    Loopback(LoopbackError),
    /// System browser launcher failed.
    BrowserLaunchFailed(String),
    /// Token or revocation HTTP transport error.
    TransportFailed(String),
    /// Authorization server returned a malformed token response.
    InvalidTokenResponse(String),
    /// Cryptographic `ML-DSA-65` assertion or ID token verification failed.
    VerificationFailed(VerifyError),
    /// Secret store read, write, or delete error.
    SecretStore(SecretStoreError),
    /// Operation requires an active authenticated session.
    NotAuthenticated,
    /// Session cannot be refreshed because no refresh token is stored.
    RefreshUnavailable,
    /// Refreshed assertion or ID token subject did not match the active member.
    SubjectChanged,
    /// An in-flight login was invalidated by a concurrent logout.
    LoginCancelled,
    /// Clock could not produce a valid Unix timestamp.
    ClockUnavailable,
    /// Internal synchronization lock was poisoned.
    PoisonedLock,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid session config: {msg}"),
            Self::Pkce(err) => write!(f, "PKCE error: {err}"),
            Self::Loopback(err) => write!(f, "loopback callback error: {err}"),
            Self::BrowserLaunchFailed(msg) => write!(f, "browser launch failed: {msg}"),
            Self::TransportFailed(msg) => write!(f, "auth transport failed: {msg}"),
            Self::InvalidTokenResponse(msg) => write!(f, "invalid token response: {msg}"),
            Self::VerificationFailed(err) => write!(f, "token verification failed: {err}"),
            Self::SecretStore(err) => write!(f, "secret store error: {err}"),
            Self::NotAuthenticated => write!(f, "no active authenticated session"),
            Self::RefreshUnavailable => write!(f, "no refresh token available"),
            Self::SubjectChanged => write!(f, "token subject does not match active session"),
            Self::LoginCancelled => write!(f, "login was cancelled by logout"),
            Self::ClockUnavailable => write!(f, "system clock unavailable"),
            Self::PoisonedLock => write!(f, "session manager lock poisoned"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<PkceError> for SessionError {
    fn from(value: PkceError) -> Self {
        Self::Pkce(value)
    }
}

impl From<LoopbackError> for SessionError {
    fn from(value: LoopbackError) -> Self {
        Self::Loopback(value)
    }
}

impl From<VerifyError> for SessionError {
    fn from(value: VerifyError) -> Self {
        Self::VerificationFailed(value)
    }
}

impl From<SecretStoreError> for SessionError {
    fn from(value: SecretStoreError) -> Self {
        Self::SecretStore(value)
    }
}

/// Configuration for [`SessionManager`].
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    pub client_id: String,
    pub audience: String,
    pub scopes: Vec<String>,
    pub account_id: String,
    pub loopback: LoopbackConfig,
    pub require_email_verified: bool,
    pub refresh_leeway_seconds: i64,
    pub clock_skew_seconds: i64,
    pub max_token_bytes: usize,
    pub max_lifetime_seconds: i64,
    /// Permit `http://` endpoints strictly for loopback hosts in local dev / tests.
    pub allow_http_loopback: bool,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "[::1]" | "localhost")
}

fn has_ws_or_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f) || s.chars().any(char::is_whitespace)
}

fn validate_endpoint_url(
    raw: &str,
    name: &str,
    allow_http_loopback: bool,
) -> Result<(), SessionError> {
    if raw.is_empty() || has_ws_or_control(raw) || raw.contains('#') {
        return Err(SessionError::InvalidConfig(format!("{name} is invalid")));
    }
    let url =
        Url::parse(raw).map_err(|_| SessionError::InvalidConfig(format!("{name} is malformed")))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(SessionError::InvalidConfig(format!(
            "{name} must not contain credentials or fragments"
        )));
    }
    let Some(host) = url.host_str() else {
        return Err(SessionError::InvalidConfig(format!("{name} missing host")));
    };
    let allowed = match url.scheme() {
        "https" => !host.is_empty(),
        "http" => allow_http_loopback && is_loopback_host(host),
        _ => false,
    };
    if !allowed {
        return Err(SessionError::InvalidConfig(format!("{name} must use HTTPS")));
    }
    Ok(())
}

impl SessionConfig {
    /// Creates a strict HTTPS configuration with repository default limits.
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        authorization_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        client_id: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            authorization_endpoint: authorization_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            revocation_endpoint: None,
            client_id: client_id.into(),
            audience: audience.into(),
            scopes: vec!["openid".to_owned(), "profile".to_owned(), "email".to_owned()],
            account_id: DEFAULT_ACCOUNT_ID.to_owned(),
            loopback: LoopbackConfig::default(),
            require_email_verified: true,
            refresh_leeway_seconds: DEFAULT_REFRESH_LEEWAY_SECONDS,
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            max_lifetime_seconds: DEFAULT_MAX_LIFETIME_SECONDS,
            allow_http_loopback: false,
        }
    }

    /// Validates all endpoints, identifiers, scopes, and numeric limits.
    pub fn validate(&self) -> Result<(), SessionError> {
        validate_endpoint_url(&self.issuer, "issuer", self.allow_http_loopback)?;
        validate_endpoint_url(
            &self.authorization_endpoint,
            "authorization_endpoint",
            self.allow_http_loopback,
        )?;
        validate_endpoint_url(&self.token_endpoint, "token_endpoint", self.allow_http_loopback)?;
        if let Some(ref rev) = self.revocation_endpoint {
            validate_endpoint_url(rev, "revocation_endpoint", self.allow_http_loopback)?;
        }
        if self.client_id.is_empty() || has_ws_or_control(&self.client_id) {
            return Err(SessionError::InvalidConfig("client_id is invalid".to_owned()));
        }
        if self.audience.is_empty() || has_ws_or_control(&self.audience) {
            return Err(SessionError::InvalidConfig("audience is invalid".to_owned()));
        }
        if self.scopes.is_empty()
            || self.scopes.iter().any(|s| s.is_empty() || has_ws_or_control(s))
        {
            return Err(SessionError::InvalidConfig("scopes are invalid".to_owned()));
        }
        validate_account_id(&self.account_id)?;
        if self.refresh_leeway_seconds < 0 {
            return Err(SessionError::InvalidConfig(
                "refresh_leeway_seconds must be non-negative".to_owned(),
            ));
        }
        if self.clock_skew_seconds < 0 {
            return Err(SessionError::InvalidConfig(
                "clock_skew_seconds must be non-negative".to_owned(),
            ));
        }
        if self.max_token_bytes == 0 || self.max_lifetime_seconds <= 0 {
            return Err(SessionError::InvalidConfig(
                "token byte and lifetime limits must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Request parameters for an OAuth 2.0 authorization-code exchange.
pub struct TokenExchangeRequest<'a> {
    pub token_endpoint: &'a str,
    pub client_id: &'a str,
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub code_verifier: &'a str,
}

impl fmt::Debug for TokenExchangeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeRequest")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

/// Request parameters for a silent refresh-token grant.
///
/// Per RFC 6749 Section 6, `scopes` defaults to `None` to renew the original
/// grant without requesting ungranted scopes.
pub struct TokenRefreshRequest<'a> {
    pub token_endpoint: &'a str,
    pub client_id: &'a str,
    pub refresh_token: &'a str,
    pub scopes: Option<&'a [String]>,
}

impl fmt::Debug for TokenRefreshRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRefreshRequest")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("refresh_token", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Request parameters for server-side session revocation during logout.
pub struct TokenRevokeRequest<'a> {
    pub revocation_endpoint: &'a str,
    pub client_id: &'a str,
    pub access_token: &'a str,
    pub refresh_token: Option<&'a str>,
}

impl fmt::Debug for TokenRevokeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRevokeRequest")
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("client_id", &self.client_id)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &self.refresh_token.map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Token endpoint response with all sensitive token values wrapped in [`Zeroizing<String>`].
pub struct TokenEndpointResponse {
    pub access_token: Zeroizing<String>,
    pub token_type: String,
    pub expires_in: Option<i64>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub id_token: Option<Zeroizing<String>>,
    pub scope: Option<String>,
}

impl fmt::Debug for TokenEndpointResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpointResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "[REDACTED]"))
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("scope", &self.scope)
            .finish()
    }
}

/// HTTP transport contract for OAuth token exchange, refresh, and revocation.
pub trait AuthHttpTransport: Send + Sync {
    fn exchange_code(
        &self,
        request: &TokenExchangeRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError>;

    fn refresh_token(
        &self,
        request: &TokenRefreshRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError>;

    fn revoke_session(&self, request: &TokenRevokeRequest<'_>) -> Result<(), SessionError>;
}

/// System browser launcher used during interactive RFC 8252 loopback sign-in.
pub trait BrowserLauncher: Send + Sync {
    fn open_authorize_url(&self, url: &str) -> Result<(), SessionError>;
}

/// Clock source enabling deterministic unit tests without sleeping.
pub trait Clock: Send + Sync {
    fn now_seconds(&self) -> Result<i64, SessionError>;
}

/// Production clock backed by [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_seconds(&self) -> Result<i64, SessionError> {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SessionError::ClockUnavailable)?;
        i64::try_from(dur.as_secs()).map_err(|_| SessionError::ClockUnavailable)
    }
}

/// Coordinates interactive login, `ML-DSA-65` assertion verification, silent
/// refresh, secret-store persistence, and logout.
pub struct SessionManager<S, T, B, C = SystemClock> {
    config: SessionConfig,
    store: S,
    transport: T,
    browser: B,
    clock: C,
    keyring: RwLock<MlDsa65Keyring>,
    op_lock: Mutex<()>,
    session_generation: AtomicU64,
}

impl<S, T, B, C> fmt::Debug for SessionManager<S, T, B, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionManager")
            .field("issuer", &self.config.issuer)
            .field("client_id", &self.config.client_id)
            .field("audience", &self.config.audience)
            .field("account_id", &self.config.account_id)
            .finish()
    }
}

impl<S, T, B, C> SessionManager<S, T, B, C>
where
    S: SecretStore,
    T: AuthHttpTransport,
    B: BrowserLauncher,
    C: Clock,
{
    /// Creates a new validated [`SessionManager`] with an explicit [`Clock`].
    pub fn with_clock(
        config: SessionConfig,
        keyring: MlDsa65Keyring,
        store: S,
        transport: T,
        browser: B,
        clock: C,
    ) -> Result<Self, SessionError> {
        config.validate()?;
        Ok(Self {
            config,
            store,
            transport,
            browser,
            clock,
            keyring: RwLock::new(keyring),
            op_lock: Mutex::new(()),
            session_generation: AtomicU64::new(0),
        })
    }

    /// Returns a shared reference to the underlying [`SecretStore`].
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Replaces the active `ML-DSA-65` verification keyring (e.g. after JWKS rotation).
    pub fn update_keyring(&self, keyring: MlDsa65Keyring) -> Result<(), SessionError> {
        let mut guard = self.keyring.write().map_err(|_| SessionError::PoisonedLock)?;
        *guard = keyring;
        Ok(())
    }

    /// Runs the full RFC 8252 loopback PKCE `S256` login flow, verifies the
    /// returned `ML-DSA-65` assertion (and OIDC ID token), persists the
    /// session inside [`SecretStore`], and returns only a non-secret [`SessionSummary`].
    pub fn start_login(&self) -> Result<SessionSummary, SessionError> {
        // Advance generation on each login attempt (and on logout) so only the
        // newest attempt may exchange a code or commit a session, while never
        // blocking concurrent session_status, logout, or proxy calls.
        let start_gen = self.session_generation.fetch_add(1, Ordering::SeqCst) + 1;

        let auth = AuthorizationSession::generate()?;
        let server = LoopbackServer::bind(self.config.loopback.clone())?;
        let redirect_uri = server.redirect_uri();
        let scope_refs: Vec<&str> = self.config.scopes.iter().map(String::as_str).collect();

        let authorize_url = build_authorize_url(&AuthorizeUrlParams {
            authorization_endpoint: &self.config.authorization_endpoint,
            client_id: &self.config.client_id,
            redirect_uri: &redirect_uri,
            scopes: &scope_refs,
            code_challenge: auth.code_challenge(),
            state: auth.state(),
            nonce: Some(auth.nonce()),
            extra_params: &[],
            allow_http_loopback: self.config.allow_http_loopback,
        })?;

        self.browser.open_authorize_url(&authorize_url)?;
        let callback = server.wait_for_callback(auth.state())?;

        // Check cancellation BEFORE calling exchange_code so a late callback
        // never triggers server-side token issuance.
        if self.session_generation.load(Ordering::SeqCst) != start_gen {
            return Err(SessionError::LoginCancelled);
        }

        let response = self.transport.exchange_code(&TokenExchangeRequest {
            token_endpoint: &self.config.token_endpoint,
            client_id: &self.config.client_id,
            code: callback.code(),
            redirect_uri: &redirect_uri,
            code_verifier: auth.code_verifier(),
        })?;

        let _op = self.op_lock.lock().map_err(|_| SessionError::PoisonedLock)?;
        if self.session_generation.load(Ordering::SeqCst) != start_gen {
            return Err(SessionError::LoginCancelled);
        }
        let now = self.clock.now_seconds()?;
        let stored = self.verify_and_build_session(&response, None, Some(auth.nonce()), now)?;
        self.store.store_session(&self.config.account_id, &stored)?;
        Ok(SessionSummary::from_stored(&stored, now))
    }

    /// Runs interactive login using any [`SystemBrowserAuth`] implementation
    /// (desktop loopback listener, iOS `ASWebAuthenticationSession`, or test
    /// double), preserving generation-counter cancellation, PKCE `S256`,
    /// `state`/`nonce` binding, `ML-DSA-65` verification, and `SecretStore`
    /// persistence.
    pub fn start_login_with_browser_auth<A: SystemBrowserAuth>(
        &self,
        browser_auth: &A,
        options: SystemBrowserAuthOptions,
    ) -> Result<SessionSummary, SessionError> {
        let start_gen = self.session_generation.fetch_add(1, Ordering::SeqCst) + 1;

        let auth = AuthorizationSession::generate()?;
        let callback = browser_auth.authorize(&SystemBrowserAuthRequest {
            authorization_endpoint: self.config.authorization_endpoint.clone(),
            client_id: self.config.client_id.clone(),
            scopes: self.config.scopes.clone(),
            code_challenge: auth.code_challenge().to_owned(),
            state: Zeroizing::new(auth.state().to_owned()),
            nonce: Some(Zeroizing::new(auth.nonce().to_owned())),
            allow_http_loopback: self.config.allow_http_loopback,
            options,
        })?;

        if !auth.verify_state(callback.state()) {
            return Err(SessionError::Loopback(LoopbackError::StateMismatch));
        }
        if self.session_generation.load(Ordering::SeqCst) != start_gen {
            return Err(SessionError::LoginCancelled);
        }

        let response = self.transport.exchange_code(&TokenExchangeRequest {
            token_endpoint: &self.config.token_endpoint,
            client_id: &self.config.client_id,
            code: callback.code(),
            redirect_uri: callback.redirect_uri(),
            code_verifier: auth.code_verifier(),
        })?;

        let _op = self.op_lock.lock().map_err(|_| SessionError::PoisonedLock)?;
        if self.session_generation.load(Ordering::SeqCst) != start_gen {
            return Err(SessionError::LoginCancelled);
        }
        let now = self.clock.now_seconds()?;
        let stored = self.verify_and_build_session(&response, None, Some(auth.nonce()), now)?;
        self.store.store_session(&self.config.account_id, &stored)?;
        Ok(SessionSummary::from_stored(&stored, now))
    }

    /// Returns the non-secret status of the current session.
    ///
    /// Performs a silent refresh when within `refresh_leeway_seconds` and a
    /// refresh token is available, and always cryptographically re-verifies
    /// the stored `ML-DSA-65` assertion before returning `authenticated: true`.
    pub fn session_status(&self) -> Result<SessionSummary, SessionError> {
        let _op = self.op_lock.lock().map_err(|_| SessionError::PoisonedLock)?;
        let now = self.clock.now_seconds()?;
        match self.load_and_maybe_refresh(now, false) {
            Ok(Some((stored, fresh_now))) => Ok(SessionSummary::from_stored(&stored, fresh_now)),
            Ok(None) => Ok(SessionSummary::unauthenticated()),
            Err(_) => Ok(SessionSummary::unauthenticated()),
        }
    }

    /// Explicitly refreshes the active session using its stored refresh token,
    /// enforcing that the refreshed token subject matches the active member.
    pub fn refresh_session(&self) -> Result<SessionSummary, SessionError> {
        let _op = self.op_lock.lock().map_err(|_| SessionError::PoisonedLock)?;
        let existing = self
            .store
            .load_session(&self.config.account_id)?
            .ok_or(SessionError::NotAuthenticated)?;
        let (refreshed, refreshed_now) = self.perform_refresh(&existing)?;
        Ok(SessionSummary::from_stored(&refreshed, refreshed_now))
    }

    /// Revokes the session server-side (when `revocation_endpoint` is configured)
    /// and **unconditionally** clears local secret storage.
    pub fn logout(&self) -> Result<(), SessionError> {
        let _op = self.op_lock.lock().map_err(|_| SessionError::PoisonedLock)?;
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        let existing = self.store.load_session(&self.config.account_id).ok().flatten();

        let revoke_err = match (self.config.revocation_endpoint.as_deref(), existing.as_ref()) {
            (Some(endpoint), Some(session)) => self
                .transport
                .revoke_session(&TokenRevokeRequest {
                    revocation_endpoint: endpoint,
                    client_id: &self.config.client_id,
                    access_token: &session.access_token,
                    refresh_token: session.refresh_token.as_deref(),
                })
                .err(),
            _ => None,
        };

        let clear_res = self.store.clear_session(&self.config.account_id);
        clear_res?;
        if let Some(err) = revoke_err {
            return Err(err);
        }
        Ok(())
    }

    /// Returns a cryptographically verified `ML-DSA-65` access token wrapped in
    /// [`Zeroizing<String>`] for in-process Rust consumers (e.g. an allowlisted proxy).
    pub fn verified_access_token(&self) -> Result<Zeroizing<String>, SessionError> {
        let _op = self.op_lock.lock().map_err(|_| SessionError::PoisonedLock)?;
        let now = self.clock.now_seconds()?;
        let Some((stored, _fresh_now)) = self.load_and_maybe_refresh(now, true)? else {
            return Err(SessionError::NotAuthenticated);
        };
        Ok(Zeroizing::new(stored.access_token.clone()))
    }

    fn load_and_maybe_refresh(
        &self,
        now: i64,
        propagate_verify_error: bool,
    ) -> Result<Option<(StoredSession, i64)>, SessionError> {
        let Some(existing) = self.store.load_session(&self.config.account_id)? else {
            return Ok(None);
        };

        let needs_refresh =
            existing.expires_at <= now.saturating_add(self.config.refresh_leeway_seconds);
        if needs_refresh && existing.refresh_token.is_some() {
            match self.perform_refresh(&existing) {
                Ok(pair) => return Ok(Some(pair)),
                Err(SessionError::TransportFailed(msg)) => {
                    // Use a fresh clock read after the failed network call so an
                    // assertion that expired during the call is not accepted.
                    let fallback_now = self.clock.now_seconds()?;
                    if self
                        .verify_assertion_token(
                            &existing.access_token,
                            Some(&existing.member_id),
                            fallback_now,
                        )
                        .is_ok()
                    {
                        return Ok(Some((existing, fallback_now)));
                    }
                    if propagate_verify_error {
                        return Err(SessionError::TransportFailed(msg));
                    }
                    return Ok(None);
                }
                Err(err) => {
                    // Fail closed on SubjectChanged, VerificationFailed, etc.
                    if propagate_verify_error {
                        return Err(err);
                    }
                    return Ok(None);
                }
            }
        }

        match self.verify_assertion_token(&existing.access_token, Some(&existing.member_id), now) {
            Ok(_) => Ok(Some((existing, now))),
            Err(err) => {
                if propagate_verify_error {
                    Err(err)
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn perform_refresh(
        &self,
        existing: &StoredSession,
    ) -> Result<(StoredSession, i64), SessionError> {
        let refresh_token =
            existing.refresh_token.as_deref().ok_or(SessionError::RefreshUnavailable)?;
        let response = self.transport.refresh_token(&TokenRefreshRequest {
            token_endpoint: &self.config.token_endpoint,
            client_id: &self.config.client_id,
            refresh_token,
            // Omit `scope` per RFC 6749 Section 6 so refresh renews the original grant.
            scopes: None,
        })?;
        // Read the clock AFTER the transport returns so a rotated assertion issued
        // during the refresh call is never falsely rejected as TokenFromFuture.
        let refreshed_now = self.clock.now_seconds()?;
        let stored =
            self.verify_and_build_session(&response, Some(existing), None, refreshed_now)?;
        self.store.store_session(&self.config.account_id, &stored)?;
        Ok((stored, refreshed_now))
    }

    fn verify_assertion_token(
        &self,
        token: &str,
        expected_sub: Option<&str>,
        now: i64,
    ) -> Result<VerifiedAssertion, SessionError> {
        let keyring = self.keyring.read().map_err(|_| SessionError::PoisonedLock)?;
        let expected_aud = [self.config.audience.as_str()];
        let mut opts = VerifyAssertionOptions::new(&self.config.issuer, &expected_aud);
        opts.expected_sub = expected_sub;
        opts.require_email_verified = self.config.require_email_verified;
        opts.now_seconds = Some(now);
        opts.clock_skew_seconds = self.config.clock_skew_seconds;
        opts.max_token_bytes = self.config.max_token_bytes;
        opts.max_lifetime_seconds = self.config.max_lifetime_seconds;
        Ok(verify_v2_assertion(token, &keyring, &opts)?)
    }

    fn verify_and_build_session(
        &self,
        response: &TokenEndpointResponse,
        existing: Option<&StoredSession>,
        expected_nonce: Option<&str>,
        now: i64,
    ) -> Result<StoredSession, SessionError> {
        if response.access_token.is_empty() {
            return Err(SessionError::InvalidTokenResponse("missing access_token".to_owned()));
        }
        if !response.token_type.eq_ignore_ascii_case("Bearer") {
            return Err(SessionError::InvalidTokenResponse("unsupported token_type".to_owned()));
        }

        let expected_sub = existing.map(|s| s.member_id.as_str());
        let verified_assertion =
            match self.verify_assertion_token(response.access_token.as_str(), expected_sub, now) {
                Ok(v) => v,
                Err(SessionError::VerificationFailed(VerifyError::SubjectMismatch))
                    if existing.is_some() =>
                {
                    return Err(SessionError::SubjectChanged);
                }
                Err(err) => return Err(err),
            };

        let mut id_display_name: Option<String> = None;
        let mut id_email: Option<String> = None;
        if expected_nonce.is_some() && response.id_token.is_none() {
            return Err(SessionError::InvalidTokenResponse(
                "missing id_token for nonce verification".to_owned(),
            ));
        }
        if let Some(ref id_token) = response.id_token {
            let keyring = self.keyring.read().map_err(|_| SessionError::PoisonedLock)?;
            let mut id_opts =
                VerifyIdTokenOptions::new(&self.config.issuer, &self.config.client_id);
            id_opts.expected_nonce = expected_nonce;
            id_opts.require_email_verified = self.config.require_email_verified;
            id_opts.now_seconds = Some(now);
            id_opts.clock_skew_seconds = self.config.clock_skew_seconds;
            id_opts.max_token_bytes = self.config.max_token_bytes;
            id_opts.max_lifetime_seconds = self.config.max_lifetime_seconds;
            let verified_id = verify_oidc_id_token(id_token.as_str(), &keyring, &id_opts)?;
            if verified_id.claims.sub != verified_assertion.claims.sub {
                return Err(SessionError::SubjectChanged);
            }
            id_display_name = verified_id.claims.name;
            id_email = verified_id.claims.email;
        }

        let scopes = if !verified_assertion.claims.scopes.is_empty() {
            verified_assertion.claims.scopes
        } else if let Some(ref scope_str) = response.scope {
            scope_str.split_whitespace().map(ToOwned::to_owned).collect()
        } else if let Some(prev) = existing {
            prev.scopes.clone()
        } else {
            self.config.scopes.clone()
        };

        let refresh_token = response
            .refresh_token
            .as_ref()
            .map(|rt| rt.as_str().to_owned())
            .or_else(|| existing.and_then(|s| s.refresh_token.clone()));

        Ok(StoredSession {
            schema_version: STORED_SESSION_SCHEMA_VERSION,
            member_id: verified_assertion.claims.sub,
            access_token: response.access_token.as_str().to_owned(),
            refresh_token,
            id_token: response.id_token.as_ref().map(|t| t.as_str().to_owned()),
            token_type: "Bearer".to_owned(),
            expires_at: verified_assertion.claims.exp,
            email: verified_assertion
                .claims
                .email
                .or(id_email)
                .or_else(|| existing.and_then(|s| s.email.clone())),
            display_name: verified_assertion
                .claims
                .display_name
                .or(id_display_name)
                .or_else(|| existing.and_then(|s| s.display_name.clone())),
            email_verified: verified_assertion.claims.email_verified,
            scopes,
            issuer: self.config.issuer.clone(),
            audience: self.config.audience.clone(),
        })
    }
}

impl<S, T, B> SessionManager<S, T, B, SystemClock>
where
    S: SecretStore,
    T: AuthHttpTransport,
    B: BrowserLauncher,
{
    /// Creates a new validated [`SessionManager`] backed by [`SystemClock`].
    pub fn new(
        config: SessionConfig,
        keyring: MlDsa65Keyring,
        store: S,
        transport: T,
        browser: B,
    ) -> Result<Self, SessionError> {
        Self::with_clock(config, keyring, store, transport, browser, SystemClock)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use ml_dsa::{Keypair, MlDsa65, Seed, Signer, SigningKey};
    use serde_json::json;

    use super::*;
    use crate::encode_base64url;
    use crate::secret_store::InMemorySecretStore;
    use crate::verifier::MlDsa65PublicKey;

    const ISSUER: &str = "https://auth.example.org";
    const AUDIENCE: &str = "https://api.example.org";
    const CLIENT_ID: &str = "desktop-client";
    const KID: &str = "session-k1";
    const START_TIME: i64 = 1_766_700_000;

    fn test_keypair() -> (SigningKey<MlDsa65>, MlDsa65Keyring) {
        let seed = Seed::from([42u8; 32]);
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let pk_bytes = sk.verifying_key().encode();
        let pk = MlDsa65PublicKey::from_raw_bytes(pk_bytes.as_slice()).unwrap();
        let mut keyring = MlDsa65Keyring::new();
        keyring.insert(KID, pk).unwrap();
        (sk, keyring)
    }

    fn sign_assertion(sk: &SigningKey<MlDsa65>, sub: &str, iat: i64, exp: i64) -> String {
        let payload = json!({
            "sub": sub,
            "iss": ISSUER,
            "aud": AUDIENCE,
            "emailVerified": true,
            "email": "ada@example.org",
            "displayName": "Ada Lovelace",
            "scopes": ["openid", "profile", "email"],
            "jti": format!("jti-{iat}"),
            "iat": iat,
            "exp": exp
        });
        let payload_b64 = encode_base64url(serde_json::to_string(&payload).unwrap().as_bytes());
        let input = format!("v2.{KID}.{payload_b64}");
        let sig = sk.sign(input.as_bytes()).encode();
        format!("{input}.{}", encode_base64url(sig.as_slice()))
    }

    fn sign_id_token(
        sk: &SigningKey<MlDsa65>,
        sub: &str,
        nonce: Option<&str>,
        iat: i64,
        exp: i64,
    ) -> String {
        let header = json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": KID });
        let mut payload = json!({
            "iss": ISSUER,
            "sub": sub,
            "aud": CLIENT_ID,
            "email_verified": true,
            "email": "ada@example.org",
            "name": "Ada Lovelace",
            "iat": iat,
            "exp": exp
        });
        if let Some(n) = nonce {
            payload["nonce"] = json!(n);
        }
        let header_b64 = encode_base64url(serde_json::to_string(&header).unwrap().as_bytes());
        let payload_b64 = encode_base64url(serde_json::to_string(&payload).unwrap().as_bytes());
        let input = format!("{header_b64}.{payload_b64}");
        let sig = sk.sign(input.as_bytes()).encode();
        format!("{input}.{}", encode_base64url(sig.as_slice()))
    }

    #[derive(Clone)]
    struct ManualClock(Arc<Mutex<i64>>);

    impl ManualClock {
        fn new(ts: i64) -> Self {
            Self(Arc::new(Mutex::new(ts)))
        }
        fn set(&self, ts: i64) {
            *self.0.lock().unwrap() = ts;
        }
    }

    impl Clock for ManualClock {
        fn now_seconds(&self) -> Result<i64, SessionError> {
            Ok(*self.0.lock().unwrap())
        }
    }

    #[derive(Clone, Default)]
    struct LoopbackBrowser {
        captured_nonce: Arc<Mutex<Option<String>>>,
    }

    impl BrowserLauncher for LoopbackBrowser {
        fn open_authorize_url(&self, url: &str) -> Result<(), SessionError> {
            let parsed = Url::parse(url).unwrap();
            let mut redirect_uri = None;
            let mut state = None;
            let mut nonce = None;
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "redirect_uri" => redirect_uri = Some(v.into_owned()),
                    "state" => state = Some(v.into_owned()),
                    "nonce" => nonce = Some(v.into_owned()),
                    _ => {}
                }
            }
            *self.captured_nonce.lock().unwrap() = nonce;
            let redirect = Url::parse(&redirect_uri.unwrap()).unwrap();
            let port = redirect.port().unwrap();
            let path = redirect.path().to_owned();
            let state = state.unwrap();
            std::thread::spawn(move || {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                let req = format!(
                    "GET {path}?code=auth-code-123&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).unwrap();
                stream.flush().unwrap();
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
            });
            Ok(())
        }
    }

    struct MockTransport {
        sk: SigningKey<MlDsa65>,
        clock: ManualClock,
        browser: LoopbackBrowser,
        override_exchange_sub: Option<String>,
        override_id_nonce: Option<String>,
        override_id_sub: Option<String>,
        override_refresh_sub: Option<String>,
        fail_revoke: bool,
        refresh_count: Arc<Mutex<usize>>,
        revoke_count: Arc<Mutex<usize>>,
        forge_exchange_sig: bool,
    }

    impl AuthHttpTransport for MockTransport {
        fn exchange_code(
            &self,
            _request: &TokenExchangeRequest<'_>,
        ) -> Result<TokenEndpointResponse, SessionError> {
            let now = self.clock.now_seconds()?;
            let sub = self.override_exchange_sub.as_deref().unwrap_or("member_42");
            let mut access = sign_assertion(&self.sk, sub, now, now + 300);
            if self.forge_exchange_sig {
                access.pop();
                access.push(if access.ends_with('A') { 'B' } else { 'A' });
            }
            let nonce = self
                .override_id_nonce
                .clone()
                .or_else(|| self.browser.captured_nonce.lock().unwrap().clone());
            let id_sub = self.override_id_sub.as_deref().unwrap_or(sub);
            let id_token = sign_id_token(&self.sk, id_sub, nonce.as_deref(), now, now + 300);
            Ok(TokenEndpointResponse {
                access_token: Zeroizing::new(access),
                token_type: "Bearer".to_owned(),
                expires_in: Some(300),
                refresh_token: Some(Zeroizing::new("refresh-v1".to_owned())),
                id_token: Some(Zeroizing::new(id_token)),
                scope: Some("openid profile email".to_owned()),
            })
        }

        fn refresh_token(
            &self,
            _request: &TokenRefreshRequest<'_>,
        ) -> Result<TokenEndpointResponse, SessionError> {
            *self.refresh_count.lock().unwrap() += 1;
            let now = self.clock.now_seconds()?;
            let sub = self.override_refresh_sub.as_deref().unwrap_or("member_42");
            Ok(TokenEndpointResponse {
                access_token: Zeroizing::new(sign_assertion(&self.sk, sub, now, now + 300)),
                token_type: "Bearer".to_owned(),
                expires_in: Some(300),
                refresh_token: Some(Zeroizing::new("refresh-v2".to_owned())),
                id_token: Some(Zeroizing::new(sign_id_token(&self.sk, sub, None, now, now + 300))),
                scope: Some("openid profile email".to_owned()),
            })
        }

        fn revoke_session(&self, _request: &TokenRevokeRequest<'_>) -> Result<(), SessionError> {
            *self.revoke_count.lock().unwrap() += 1;
            if self.fail_revoke {
                return Err(SessionError::TransportFailed("revocation offline".to_owned()));
            }
            Ok(())
        }
    }

    fn base_config() -> SessionConfig {
        let mut cfg = SessionConfig::new(
            ISSUER,
            "https://auth.example.org/api/federation/authorize",
            "https://auth.example.org/api/federation/token",
            CLIENT_ID,
            AUDIENCE,
        );
        cfg.revocation_endpoint = Some("https://auth.example.org/api/federation/revoke".to_owned());
        cfg.loopback.timeout = Duration::from_secs(5);
        cfg
    }

    #[test]
    fn full_login_reload_silent_refresh_and_logout_lifecycle() {
        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let refresh_count = Arc::new(Mutex::new(0usize));
        let revoke_count = Arc::new(Mutex::new(0usize));
        let store = InMemorySecretStore::new();
        let transport = MockTransport {
            sk,
            clock: clock.clone(),
            browser: browser.clone(),
            override_exchange_sub: None,
            override_id_nonce: None,
            override_id_sub: None,
            override_refresh_sub: None,
            fail_revoke: false,
            refresh_count: refresh_count.clone(),
            revoke_count: revoke_count.clone(),
            forge_exchange_sig: false,
        };
        let mgr = SessionManager::with_clock(
            base_config(),
            keyring,
            store,
            transport,
            browser,
            clock.clone(),
        )
        .unwrap();

        assert!(!mgr.session_status().unwrap().authenticated);

        let summary = mgr.start_login().unwrap();
        assert!(summary.authenticated);
        assert_eq!(summary.member_id.as_deref(), Some("member_42"));
        assert_eq!(summary.display_name.as_deref(), Some("Ada Lovelace"));
        assert!(summary.email_verified);
        assert_eq!(summary.expires_at, Some(START_TIME + 300));
        assert!(mgr.store().contains(DEFAULT_ACCOUNT_ID));

        // Reload within validity window does not trigger refresh.
        clock.set(START_TIME + 120);
        let status = mgr.session_status().unwrap();
        assert!(status.authenticated);
        assert_eq!(*refresh_count.lock().unwrap(), 0);

        // Entering refresh leeway triggers silent refresh and rotates refresh token.
        clock.set(START_TIME + 250);
        let refreshed = mgr.session_status().unwrap();
        assert!(refreshed.authenticated);
        assert_eq!(refreshed.expires_at, Some(START_TIME + 550));
        assert_eq!(*refresh_count.lock().unwrap(), 1);
        let stored_after = mgr.store().load_session(DEFAULT_ACCOUNT_ID).unwrap().unwrap();
        assert_eq!(stored_after.refresh_token.as_deref(), Some("refresh-v2"));

        // Explicit refresh also succeeds.
        clock.set(START_TIME + 260);
        let explicit = mgr.refresh_session().unwrap();
        assert_eq!(explicit.expires_at, Some(START_TIME + 560));
        assert_eq!(*refresh_count.lock().unwrap(), 2);

        // Verified access token is available in Rust.
        let token = mgr.verified_access_token().unwrap();
        assert!(token.starts_with("v2.session-k1."));

        // Logout revokes and clears store.
        mgr.logout().unwrap();
        assert_eq!(*revoke_count.lock().unwrap(), 1);
        assert!(!mgr.store().contains(DEFAULT_ACCOUNT_ID));
        assert!(!mgr.session_status().unwrap().authenticated);
        assert_eq!(mgr.verified_access_token().unwrap_err(), SessionError::NotAuthenticated);
    }

    #[test]
    fn rejects_forged_assertion_bad_nonce_subject_swap_and_tampered_store() {
        // Forged access assertion on login.
        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let mgr = SessionManager::with_clock(
            base_config(),
            keyring.clone(),
            InMemorySecretStore::new(),
            MockTransport {
                sk: sk.clone(),
                clock: clock.clone(),
                browser: browser.clone(),
                override_exchange_sub: None,
                override_id_nonce: None,
                override_id_sub: None,
                override_refresh_sub: None,
                fail_revoke: false,
                refresh_count: Arc::new(Mutex::new(0)),
                revoke_count: Arc::new(Mutex::new(0)),
                forge_exchange_sig: true,
            },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert!(matches!(mgr.start_login(), Err(SessionError::VerificationFailed(_))));
        assert!(!mgr.store().contains(DEFAULT_ACCOUNT_ID));

        // ID token nonce mismatch on login.
        let browser = LoopbackBrowser::default();
        let mgr_nonce = SessionManager::with_clock(
            base_config(),
            keyring.clone(),
            InMemorySecretStore::new(),
            MockTransport {
                sk: sk.clone(),
                clock: clock.clone(),
                browser: browser.clone(),
                override_exchange_sub: None,
                override_id_nonce: Some("wrong-nonce".to_owned()),
                override_id_sub: None,
                override_refresh_sub: None,
                fail_revoke: false,
                refresh_count: Arc::new(Mutex::new(0)),
                revoke_count: Arc::new(Mutex::new(0)),
                forge_exchange_sig: false,
            },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert_eq!(
            mgr_nonce.start_login(),
            Err(SessionError::VerificationFailed(VerifyError::NonceMismatch))
        );

        // ID token subject mismatch on login.
        let browser = LoopbackBrowser::default();
        let mgr_id_sub = SessionManager::with_clock(
            base_config(),
            keyring.clone(),
            InMemorySecretStore::new(),
            MockTransport {
                sk: sk.clone(),
                clock: clock.clone(),
                browser: browser.clone(),
                override_exchange_sub: None,
                override_id_nonce: None,
                override_id_sub: Some("other_member".to_owned()),
                override_refresh_sub: None,
                fail_revoke: false,
                refresh_count: Arc::new(Mutex::new(0)),
                revoke_count: Arc::new(Mutex::new(0)),
                forge_exchange_sig: false,
            },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert_eq!(mgr_id_sub.start_login(), Err(SessionError::SubjectChanged));

        // Subject swap during refresh.
        let browser = LoopbackBrowser::default();
        let mgr_swap = SessionManager::with_clock(
            base_config(),
            keyring,
            InMemorySecretStore::new(),
            MockTransport {
                sk,
                clock: clock.clone(),
                browser: browser.clone(),
                override_exchange_sub: None,
                override_id_nonce: None,
                override_id_sub: None,
                override_refresh_sub: Some("attacker_99".to_owned()),
                fail_revoke: false,
                refresh_count: Arc::new(Mutex::new(0)),
                revoke_count: Arc::new(Mutex::new(0)),
                forge_exchange_sig: false,
            },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert!(mgr_swap.start_login().unwrap().authenticated);
        assert_eq!(mgr_swap.refresh_session(), Err(SessionError::SubjectChanged));

        // Tampering stored access_token causes session_status to report unauthenticated.
        let mut tampered = mgr_swap.store().load_session(DEFAULT_ACCOUNT_ID).unwrap().unwrap();
        tampered.access_token.push('X');
        mgr_swap.store().store_session(DEFAULT_ACCOUNT_ID, &tampered).unwrap();
        assert!(!mgr_swap.session_status().unwrap().authenticated);
        assert!(matches!(
            mgr_swap.verified_access_token(),
            Err(SessionError::VerificationFailed(_))
        ));
    }

    #[test]
    fn logout_clears_local_store_even_when_revocation_fails() {
        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let mgr = SessionManager::with_clock(
            base_config(),
            keyring,
            InMemorySecretStore::new(),
            MockTransport {
                sk,
                clock: clock.clone(),
                browser: browser.clone(),
                override_exchange_sub: None,
                override_id_nonce: None,
                override_id_sub: None,
                override_refresh_sub: None,
                fail_revoke: true,
                refresh_count: Arc::new(Mutex::new(0)),
                revoke_count: Arc::new(Mutex::new(0)),
                forge_exchange_sig: false,
            },
            browser,
            clock,
        )
        .unwrap();
        assert!(mgr.start_login().unwrap().authenticated);
        assert!(matches!(mgr.logout(), Err(SessionError::TransportFailed(_))));
        assert!(!mgr.store().contains(DEFAULT_ACCOUNT_ID));
    }

    #[test]
    fn rejects_missing_id_token_during_login() {
        struct NoIdTokenTransport {
            sk: SigningKey<MlDsa65>,
            clock: ManualClock,
        }
        impl AuthHttpTransport for NoIdTokenTransport {
            fn exchange_code(
                &self,
                _request: &TokenExchangeRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                let now = self.clock.now_seconds()?;
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(sign_assertion(
                        &self.sk,
                        "member_42",
                        now,
                        now + 300,
                    )),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-v1".to_owned())),
                    id_token: None,
                    scope: Some("openid".to_owned()),
                })
            }
            fn refresh_token(
                &self,
                _request: &TokenRefreshRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                Err(SessionError::TransportFailed("unused".to_owned()))
            }
            fn revoke_session(
                &self,
                _request: &TokenRevokeRequest<'_>,
            ) -> Result<(), SessionError> {
                Ok(())
            }
        }

        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let mgr = SessionManager::with_clock(
            base_config(),
            keyring,
            InMemorySecretStore::new(),
            NoIdTokenTransport { sk, clock: clock.clone() },
            browser,
            clock,
        )
        .unwrap();
        assert!(matches!(mgr.start_login(), Err(SessionError::InvalidTokenResponse(_))));
        assert!(!mgr.store().contains(DEFAULT_ACCOUNT_ID));
    }

    #[test]
    fn silent_refresh_fails_closed_on_security_error_and_falls_back_on_transport_error() {
        struct SwitchableRefreshTransport {
            sk: SigningKey<MlDsa65>,
            clock: ManualClock,
            browser: LoopbackBrowser,
            mode: Arc<Mutex<u8>>,
        }
        impl AuthHttpTransport for SwitchableRefreshTransport {
            fn exchange_code(
                &self,
                _request: &TokenExchangeRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                let now = self.clock.now_seconds()?;
                let nonce = self.browser.captured_nonce.lock().unwrap().clone();
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(sign_assertion(
                        &self.sk,
                        "member_42",
                        now,
                        now + 300,
                    )),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-v1".to_owned())),
                    id_token: Some(Zeroizing::new(sign_id_token(
                        &self.sk,
                        "member_42",
                        nonce.as_deref(),
                        now,
                        now + 300,
                    ))),
                    scope: Some("openid".to_owned()),
                })
            }
            fn refresh_token(
                &self,
                _request: &TokenRefreshRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                let now = self.clock.now_seconds()?;
                match *self.mode.lock().unwrap() {
                    0 => Err(SessionError::TransportFailed("offline".to_owned())),
                    _ => Ok(TokenEndpointResponse {
                        access_token: Zeroizing::new(sign_assertion(
                            &self.sk,
                            "attacker_99",
                            now,
                            now + 300,
                        )),
                        token_type: "Bearer".to_owned(),
                        expires_in: Some(300),
                        refresh_token: Some(Zeroizing::new("refresh-v2".to_owned())),
                        id_token: None,
                        scope: Some("openid".to_owned()),
                    }),
                }
            }
            fn revoke_session(
                &self,
                _request: &TokenRevokeRequest<'_>,
            ) -> Result<(), SessionError> {
                Ok(())
            }
        }

        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let mode = Arc::new(Mutex::new(0u8));
        let mgr = SessionManager::with_clock(
            base_config(),
            keyring,
            InMemorySecretStore::new(),
            SwitchableRefreshTransport {
                sk,
                clock: clock.clone(),
                browser: browser.clone(),
                mode: mode.clone(),
            },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert!(mgr.start_login().unwrap().authenticated);

        // Within leeway (still valid): TransportFailed falls back to existing session.
        clock.set(START_TIME + 250);
        *mode.lock().unwrap() = 0;
        assert!(mgr.session_status().unwrap().authenticated);
        assert!(mgr.verified_access_token().is_ok());

        // Within leeway (still valid): SubjectChanged MUST fail closed.
        *mode.lock().unwrap() = 1;
        assert!(!mgr.session_status().unwrap().authenticated);
        assert_eq!(mgr.verified_access_token().unwrap_err(), SessionError::SubjectChanged);
    }

    #[test]
    fn logout_does_not_deadlock_during_login_and_cancels_stale_persist() {
        #[derive(Clone)]
        struct DeferredBrowser {
            started: Arc<Mutex<Option<(u16, String, String)>>>,
            tx: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
        }
        impl BrowserLauncher for DeferredBrowser {
            fn open_authorize_url(&self, url: &str) -> Result<(), SessionError> {
                let parsed = Url::parse(url).unwrap();
                let mut redirect_uri = None;
                let mut state = None;
                let mut nonce = None;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "redirect_uri" => redirect_uri = Some(v.into_owned()),
                        "state" => state = Some(v.into_owned()),
                        "nonce" => nonce = Some(v.into_owned()),
                        _ => {}
                    }
                }
                let redirect = Url::parse(&redirect_uri.unwrap()).unwrap();
                *self.started.lock().unwrap() =
                    Some((redirect.port().unwrap(), redirect.path().to_owned(), state.unwrap()));
                let _ = nonce;
                if let Some(tx) = self.tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                Ok(())
            }
        }
        struct DeferredTransport {
            sk: SigningKey<MlDsa65>,
            clock: ManualClock,
            nonce: Arc<Mutex<Option<String>>>,
            exchange_count: Arc<Mutex<usize>>,
        }
        impl AuthHttpTransport for DeferredTransport {
            fn exchange_code(
                &self,
                _request: &TokenExchangeRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                *self.exchange_count.lock().unwrap() += 1;
                let now = self.clock.now_seconds()?;
                let n = self.nonce.lock().unwrap().clone();
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(sign_assertion(
                        &self.sk,
                        "member_42",
                        now,
                        now + 300,
                    )),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-v1".to_owned())),
                    id_token: Some(Zeroizing::new(sign_id_token(
                        &self.sk,
                        "member_42",
                        n.as_deref(),
                        now,
                        now + 300,
                    ))),
                    scope: Some("openid".to_owned()),
                })
            }
            fn refresh_token(
                &self,
                _request: &TokenRefreshRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                Err(SessionError::TransportFailed("unused".to_owned()))
            }
            fn revoke_session(
                &self,
                _request: &TokenRevokeRequest<'_>,
            ) -> Result<(), SessionError> {
                Ok(())
            }
        }

        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let (tx, rx) = std::sync::mpsc::channel();
        let started = Arc::new(Mutex::new(None));
        let exchange_count = Arc::new(Mutex::new(0usize));
        let browser =
            DeferredBrowser { started: started.clone(), tx: Arc::new(Mutex::new(Some(tx))) };
        let mgr = Arc::new(
            SessionManager::with_clock(
                base_config(),
                keyring,
                InMemorySecretStore::new(),
                DeferredTransport {
                    sk,
                    clock: clock.clone(),
                    nonce: Arc::new(Mutex::new(None)),
                    exchange_count: exchange_count.clone(),
                },
                browser,
                clock,
            )
            .unwrap(),
        );

        let mgr_login = Arc::clone(&mgr);
        let login_handle = std::thread::spawn(move || mgr_login.start_login());

        // Wait until start_login is blocked inside wait_for_callback.
        rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Both session_status and logout must complete immediately without deadlocking.
        assert!(!mgr.session_status().unwrap().authenticated);
        mgr.logout().unwrap();

        let (port, path, state) = started.lock().unwrap().clone().unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req = format!(
            "GET {path}?code=auth-code-late&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut buf = String::new();
        let _ = stream.read_to_string(&mut buf);

        assert_eq!(login_handle.join().unwrap(), Err(SessionError::LoginCancelled));
        assert_eq!(*exchange_count.lock().unwrap(), 0, "cancelled login must not exchange code");
        assert!(!mgr.store().contains(DEFAULT_ACCOUNT_ID));
    }

    #[test]
    fn overlapping_logins_do_not_let_older_attempt_overwrite_newer_account() {
        #[derive(Clone)]
        struct QueuedBrowser {
            tx: std::sync::mpsc::Sender<(u16, String, String, String)>,
        }
        impl BrowserLauncher for QueuedBrowser {
            fn open_authorize_url(&self, url: &str) -> Result<(), SessionError> {
                let parsed = Url::parse(url).unwrap();
                let mut redirect_uri = None;
                let mut state = None;
                let mut nonce = None;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "redirect_uri" => redirect_uri = Some(v.into_owned()),
                        "state" => state = Some(v.into_owned()),
                        "nonce" => nonce = Some(v.into_owned()),
                        _ => {}
                    }
                }
                let redirect = Url::parse(&redirect_uri.unwrap()).unwrap();
                self.tx
                    .send((
                        redirect.port().unwrap(),
                        redirect.path().to_owned(),
                        state.unwrap(),
                        nonce.unwrap(),
                    ))
                    .unwrap();
                Ok(())
            }
        }
        struct AccountByCodeTransport {
            sk: SigningKey<MlDsa65>,
            clock: ManualClock,
            nonces_by_code: Arc<Mutex<std::collections::HashMap<String, String>>>,
            exchanged_codes: Arc<Mutex<Vec<String>>>,
        }
        impl AuthHttpTransport for AccountByCodeTransport {
            fn exchange_code(
                &self,
                request: &TokenExchangeRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                self.exchanged_codes.lock().unwrap().push(request.code.to_owned());
                let sub = if request.code == "code-alice" { "alice" } else { "bob" };
                let nonce = self.nonces_by_code.lock().unwrap().get(request.code).cloned();
                let now = self.clock.now_seconds()?;
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(sign_assertion(&self.sk, sub, now, now + 300)),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new(format!("refresh-{sub}"))),
                    id_token: Some(Zeroizing::new(sign_id_token(
                        &self.sk,
                        sub,
                        nonce.as_deref(),
                        now,
                        now + 300,
                    ))),
                    scope: Some("openid".to_owned()),
                })
            }
            fn refresh_token(
                &self,
                _request: &TokenRefreshRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                Err(SessionError::TransportFailed("unused".to_owned()))
            }
            fn revoke_session(
                &self,
                _request: &TokenRevokeRequest<'_>,
            ) -> Result<(), SessionError> {
                Ok(())
            }
        }

        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let (tx, rx) = std::sync::mpsc::channel();
        let nonces_by_code = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let exchanged_codes = Arc::new(Mutex::new(Vec::new()));
        let mgr = Arc::new(
            SessionManager::with_clock(
                base_config(),
                keyring,
                InMemorySecretStore::new(),
                AccountByCodeTransport {
                    sk,
                    clock: clock.clone(),
                    nonces_by_code: nonces_by_code.clone(),
                    exchanged_codes: exchanged_codes.clone(),
                },
                QueuedBrowser { tx },
                clock,
            )
            .unwrap(),
        );

        let send_cb = |port: u16, path: &str, state: &str, code: &str| {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let req =
                format!("GET {path}?code={code}&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
        };

        // Start Alice's login first and leave it waiting.
        let mgr_alice = Arc::clone(&mgr);
        let alice_handle = std::thread::spawn(move || mgr_alice.start_login());
        let (alice_port, alice_path, alice_state, alice_nonce) =
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
        nonces_by_code.lock().unwrap().insert("code-alice".to_owned(), alice_nonce);

        // Start Bob's login second and complete it FIRST.
        let mgr_bob = Arc::clone(&mgr);
        let bob_handle = std::thread::spawn(move || mgr_bob.start_login());
        let (bob_port, bob_path, bob_state, bob_nonce) =
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
        nonces_by_code.lock().unwrap().insert("code-bob".to_owned(), bob_nonce);

        send_cb(bob_port, &bob_path, &bob_state, "code-bob");
        let bob_summary = bob_handle.join().unwrap().unwrap();
        assert_eq!(bob_summary.member_id.as_deref(), Some("bob"));

        // Now complete Alice's older tab: must be cancelled without exchanging code.
        send_cb(alice_port, &alice_path, &alice_state, "code-alice");
        assert_eq!(alice_handle.join().unwrap(), Err(SessionError::LoginCancelled));
        assert_eq!(*exchanged_codes.lock().unwrap(), vec!["code-bob".to_owned()]);
        assert_eq!(mgr.session_status().unwrap().member_id.as_deref(), Some("bob"));
    }

    #[test]
    fn refresh_uses_post_response_clock_with_zero_skew() {
        struct AdvancingRefreshTransport {
            sk: SigningKey<MlDsa65>,
            clock: ManualClock,
            browser: LoopbackBrowser,
        }
        impl AuthHttpTransport for AdvancingRefreshTransport {
            fn exchange_code(
                &self,
                _request: &TokenExchangeRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                let now = self.clock.now_seconds()?;
                let nonce = self.browser.captured_nonce.lock().unwrap().clone();
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(sign_assertion(
                        &self.sk,
                        "member_42",
                        now,
                        now + 300,
                    )),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-v1".to_owned())),
                    id_token: Some(Zeroizing::new(sign_id_token(
                        &self.sk,
                        "member_42",
                        nonce.as_deref(),
                        now,
                        now + 300,
                    ))),
                    scope: Some("openid profile email".to_owned()),
                })
            }
            fn refresh_token(
                &self,
                _request: &TokenRefreshRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                // Simulate clock advancing by 2s during the refresh HTTP round trip.
                let next = self.clock.now_seconds()? + 2;
                self.clock.set(next);
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(sign_assertion(
                        &self.sk,
                        "member_42",
                        next,
                        next + 300,
                    )),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-v2".to_owned())),
                    id_token: Some(Zeroizing::new(sign_id_token(
                        &self.sk,
                        "member_42",
                        None,
                        next,
                        next + 300,
                    ))),
                    scope: None,
                })
            }
            fn revoke_session(
                &self,
                _request: &TokenRevokeRequest<'_>,
            ) -> Result<(), SessionError> {
                Ok(())
            }
        }

        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let mut cfg = base_config();
        cfg.clock_skew_seconds = 0;
        let mgr = SessionManager::with_clock(
            cfg,
            keyring,
            InMemorySecretStore::new(),
            AdvancingRefreshTransport { sk, clock: clock.clone(), browser: browser.clone() },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert!(mgr.start_login().unwrap().authenticated);

        clock.set(START_TIME + 250);
        let refreshed = mgr.refresh_session().unwrap();
        assert!(refreshed.authenticated);
        assert_eq!(refreshed.expires_at, Some(START_TIME + 552));
        let stored = mgr.store().load_session(DEFAULT_ACCOUNT_ID).unwrap().unwrap();
        assert_eq!(stored.refresh_token.as_deref(), Some("refresh-v2"));
    }

    #[test]
    fn refresh_omits_scope_and_preserves_narrowed_granted_scopes() {
        struct NarrowScopeTransport {
            sk: SigningKey<MlDsa65>,
            clock: ManualClock,
            browser: LoopbackBrowser,
            saw_refresh_scopes: Arc<Mutex<Option<bool>>>,
        }
        impl AuthHttpTransport for NarrowScopeTransport {
            fn exchange_code(
                &self,
                _request: &TokenExchangeRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                let now = self.clock.now_seconds()?;
                let nonce = self.browser.captured_nonce.lock().unwrap().clone();
                // Config requests ["openid", "profile", "email"]; issuer grants only ["openid", "profile"].
                let payload = json!({
                    "sub": "member_42",
                    "iss": ISSUER,
                    "aud": AUDIENCE,
                    "emailVerified": true,
                    "scopes": ["openid", "profile"],
                    "iat": now,
                    "exp": now + 300
                });
                let payload_b64 =
                    encode_base64url(serde_json::to_string(&payload).unwrap().as_bytes());
                let input = format!("v2.{KID}.{payload_b64}");
                let sig = self.sk.sign(input.as_bytes()).encode();
                let access = format!("{input}.{}", encode_base64url(sig.as_slice()));
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(access),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-narrow-1".to_owned())),
                    id_token: Some(Zeroizing::new(sign_id_token(
                        &self.sk,
                        "member_42",
                        nonce.as_deref(),
                        now,
                        now + 300,
                    ))),
                    scope: Some("openid profile".to_owned()),
                })
            }
            fn refresh_token(
                &self,
                request: &TokenRefreshRequest<'_>,
            ) -> Result<TokenEndpointResponse, SessionError> {
                *self.saw_refresh_scopes.lock().unwrap() = Some(request.scopes.is_some());
                let now = self.clock.now_seconds()?;
                let payload = json!({
                    "sub": "member_42",
                    "iss": ISSUER,
                    "aud": AUDIENCE,
                    "emailVerified": true,
                    "iat": now,
                    "exp": now + 300
                });
                let payload_b64 =
                    encode_base64url(serde_json::to_string(&payload).unwrap().as_bytes());
                let input = format!("v2.{KID}.{payload_b64}");
                let sig = self.sk.sign(input.as_bytes()).encode();
                let access = format!("{input}.{}", encode_base64url(sig.as_slice()));
                Ok(TokenEndpointResponse {
                    access_token: Zeroizing::new(access),
                    token_type: "Bearer".to_owned(),
                    expires_in: Some(300),
                    refresh_token: Some(Zeroizing::new("refresh-narrow-2".to_owned())),
                    id_token: None,
                    scope: None,
                })
            }
            fn revoke_session(
                &self,
                _request: &TokenRevokeRequest<'_>,
            ) -> Result<(), SessionError> {
                Ok(())
            }
        }

        let (sk, keyring) = test_keypair();
        let clock = ManualClock::new(START_TIME);
        let browser = LoopbackBrowser::default();
        let saw_refresh_scopes = Arc::new(Mutex::new(None));
        let mgr = SessionManager::with_clock(
            base_config(),
            keyring,
            InMemorySecretStore::new(),
            NarrowScopeTransport {
                sk,
                clock: clock.clone(),
                browser: browser.clone(),
                saw_refresh_scopes: saw_refresh_scopes.clone(),
            },
            browser,
            clock.clone(),
        )
        .unwrap();
        assert!(mgr.start_login().unwrap().authenticated);

        let refreshed = mgr.refresh_session().unwrap();
        assert!(refreshed.authenticated);
        assert_eq!(*saw_refresh_scopes.lock().unwrap(), Some(false));
        let stored = mgr.store().load_session(DEFAULT_ACCOUNT_ID).unwrap().unwrap();
        assert_eq!(stored.scopes, vec!["openid".to_owned(), "profile".to_owned()]);
    }
}
