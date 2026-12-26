//! Transport-independent bridge logic backing the Tauri 2 IPC commands.

use std::fmt;

use pq_auth_native::{
    AuthHttpTransport, BrowserLauncher, Clock, SecretStore, SessionError, SessionManager,
    SessionSummary,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::origin::OriginAllowlist;
use crate::proxy::{
    AuthHeaderMode, AuthenticatedFetchRequest, AuthenticatedFetchResponse, AuthenticatedHttpClient,
    MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, ProxyWireRequest, VERIFIED_SESSION_HEADER,
    sanitize_request_headers, sanitize_response_headers,
};

/// Canonical IPC command names exposed by `pq-auth-tauri`.
pub const IPC_COMMANDS: &[&str] = &[
    "pq_auth_start_login",
    "pq_auth_session_status",
    "pq_auth_logout",
    "pq_auth_fetch_authenticated",
];

/// Non-secret structured error returned across Tauri IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: String,
    pub message: String,
}

impl IpcError {
    /// Creates a structured IPC error containing no secret material.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for IpcError {}

impl From<SessionError> for IpcError {
    fn from(value: SessionError) -> Self {
        let code = match value {
            SessionError::InvalidConfig(_) => "invalid_config",
            SessionError::Pkce(_) => "pkce_error",
            SessionError::Loopback(_) => "loopback_error",
            SessionError::BrowserLaunchFailed(_) => "browser_launch_failed",
            SessionError::TransportFailed(_) => "transport_failed",
            SessionError::InvalidTokenResponse(_) => "invalid_token_response",
            SessionError::VerificationFailed(_) => "verification_failed",
            SessionError::SecretStore(_) => "secret_store_error",
            SessionError::NotAuthenticated => "not_authenticated",
            SessionError::RefreshUnavailable => "refresh_unavailable",
            SessionError::SubjectChanged => "subject_changed",
            SessionError::LoginCancelled => "login_cancelled",
            SessionError::ClockUnavailable => "clock_unavailable",
            SessionError::PoisonedLock => "lock_poisoned",
        };
        Self::new(code, value.to_string())
    }
}

/// Non-secret confirmation returned by `pq_auth_logout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResponse {
    pub logged_out: bool,
}

/// Configuration for [`PqAuthBridge`].
#[derive(Debug, Clone, Default)]
pub struct PqAuthBridgeConfig {
    pub origin_allowlist: OriginAllowlist,
    pub auth_header_mode: AuthHeaderMode,
}

/// Object-safe IPC surface shared by unit tests and the Tauri 2 plugin adapter.
pub trait PqAuthBridgeApi: Send + Sync {
    fn pq_auth_start_login(&self) -> Result<SessionSummary, IpcError>;
    fn pq_auth_session_status(&self) -> Result<SessionSummary, IpcError>;
    fn pq_auth_logout(&self) -> Result<LogoutResponse, IpcError>;
    fn pq_auth_fetch_authenticated(
        &self,
        request: AuthenticatedFetchRequest,
    ) -> Result<AuthenticatedFetchResponse, IpcError>;
}

/// Bridges [`SessionManager`] and an [`AuthenticatedHttpClient`] behind strict
/// origin allowlisting and zero-token IPC responses.
pub struct PqAuthBridge<S, T, B, C, H> {
    config: PqAuthBridgeConfig,
    session_manager: SessionManager<S, T, B, C>,
    http_client: H,
}

impl<S, T, B, C, H> fmt::Debug for PqAuthBridge<S, T, B, C, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqAuthBridge")
            .field("allowlisted_origins", &self.config.origin_allowlist.len())
            .field("auth_header_mode", &self.config.auth_header_mode)
            .finish()
    }
}

impl<S, T, B, C, H> PqAuthBridge<S, T, B, C, H>
where
    S: SecretStore,
    T: AuthHttpTransport,
    B: BrowserLauncher,
    C: Clock,
    H: AuthenticatedHttpClient,
{
    /// Constructs a new zero-WebView auth bridge.
    #[must_use]
    pub fn new(
        config: PqAuthBridgeConfig,
        session_manager: SessionManager<S, T, B, C>,
        http_client: H,
    ) -> Self {
        Self { config, session_manager, http_client }
    }

    /// Returns a shared reference to the inner [`SessionManager`].
    #[must_use]
    pub fn session_manager(&self) -> &SessionManager<S, T, B, C> {
        &self.session_manager
    }
}

impl<S, T, B, C, H> PqAuthBridgeApi for PqAuthBridge<S, T, B, C, H>
where
    S: SecretStore,
    T: AuthHttpTransport,
    B: BrowserLauncher,
    C: Clock,
    H: AuthenticatedHttpClient,
{
    fn pq_auth_start_login(&self) -> Result<SessionSummary, IpcError> {
        Ok(self.session_manager.start_login()?)
    }

    fn pq_auth_session_status(&self) -> Result<SessionSummary, IpcError> {
        Ok(self.session_manager.session_status()?)
    }

    fn pq_auth_logout(&self) -> Result<LogoutResponse, IpcError> {
        self.session_manager.logout()?;
        Ok(LogoutResponse { logged_out: true })
    }

    fn pq_auth_fetch_authenticated(
        &self,
        request: AuthenticatedFetchRequest,
    ) -> Result<AuthenticatedFetchResponse, IpcError> {
        // Fail fast BEFORE loading credentials if the URL origin is not allowlisted.
        let url = self.config.origin_allowlist.validate_url(&request.url)?;
        let headers = sanitize_request_headers(&request.headers)?;
        if let Some(ref body) = request.body
            && body.len() > MAX_REQUEST_BODY_BYTES
        {
            return Err(IpcError::new(
                "request_too_large",
                "request body exceeds maximum allowed size",
            ));
        }

        let token = self.session_manager.verified_access_token()?;
        let (auth_header_name, auth_header_value) = match self.config.auth_header_mode {
            AuthHeaderMode::VerifiedSessionHeader => (VERIFIED_SESSION_HEADER, token),
            AuthHeaderMode::AuthorizationBearer => {
                ("Authorization", Zeroizing::new(format!("Bearer {}", token.as_str())))
            }
        };

        let wire_request = ProxyWireRequest {
            url,
            method: request.method,
            headers,
            body: request.body,
            auth_header_name,
            auth_header_value,
        };
        let mut response = self.http_client.send(wire_request)?;
        if response.body.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(IpcError::new(
                "response_too_large",
                "response body exceeds maximum allowed size",
            ));
        }
        response.headers = sanitize_response_headers(response.headers);
        Ok(response)
    }
}
