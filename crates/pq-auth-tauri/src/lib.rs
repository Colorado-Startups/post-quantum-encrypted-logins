//! Zero-WebView Tauri 2 IPC bridge for post-quantum encrypted native logins.
//!
//! Exposes four IPC commands whose inputs and outputs never carry raw access
//! tokens, refresh tokens, ID tokens, cookies, or private keys across the
//! WebView boundary:
//! - `pq_auth_start_login`
//! - `pq_auth_session_status`
//! - `pq_auth_logout`
//! - `pq_auth_fetch_authenticated`
//!
//! Enable the `tauri-plugin` feature to compile the Tauri 2 plugin adapter
//! (`plugin::init`). The default feature set stays free of WebView/GTK system
//! dependencies so headless Linux CI can run full workspace checks.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod origin;
#[cfg(feature = "tauri-plugin")]
pub mod plugin;
pub mod proxy;

pub use bridge::{
    IPC_COMMANDS, IpcError, LogoutResponse, PqAuthBridge, PqAuthBridgeApi, PqAuthBridgeConfig,
};
pub use origin::OriginAllowlist;
pub use pq_auth_native::SessionSummary;
pub use proxy::{
    AuthHeaderMode, AuthenticatedFetchRequest, AuthenticatedFetchResponse, AuthenticatedHttpClient,
    HttpMethod, MAX_HEADERS, MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, ProxyWireRequest,
    VERIFIED_SESSION_HEADER, sanitize_request_headers, sanitize_response_headers,
};
