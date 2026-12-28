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

#![cfg_attr(not(any(target_os = "windows", target_os = "ios")), forbid(unsafe_code))]
#![cfg_attr(any(target_os = "windows", target_os = "ios"), deny(unsafe_code))]

pub mod bridge;
pub mod ios_bridge;
pub mod origin;
#[cfg(feature = "tauri-plugin")]
pub mod plugin;
pub mod proxy;
#[cfg(any(test, target_os = "windows"))]
pub mod windows_passkey;

pub use bridge::{
    IPC_COMMANDS, IpcError, LogoutResponse, PqAuthBridge, PqAuthBridgeApi, PqAuthBridgeConfig,
};
#[cfg(all(feature = "tauri-plugin", target_os = "ios"))]
pub use ios_bridge::TauriIosMobileChannel;
pub use ios_bridge::{
    IOS_COMMAND_AUTHENTICATE_PASSKEY, IOS_COMMAND_CHECK_PASSKEY_AVAILABILITY,
    IOS_COMMAND_REGISTER_PASSKEY, IOS_COMMAND_START_WEB_AUTH, IosChannelError, IosMobileChannel,
    IosPasskeyAvailabilityResponse, IosPasskeyProvider, IosSystemBrowserAuth,
    IosWebAuthSessionRequest, IosWebAuthSessionResponse, ios_channel_error_from_rejected,
};
pub use origin::OriginAllowlist;
pub use pq_auth_native::{
    NativePasskeyProvider, SessionSummary, SystemBrowserAuth, SystemBrowserAuthOptions,
};
pub use proxy::{
    AuthHeaderMode, AuthenticatedFetchRequest, AuthenticatedFetchResponse, AuthenticatedHttpClient,
    HttpMethod, MAX_HEADERS, MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, ProxyWireRequest,
    VERIFIED_SESSION_HEADER, sanitize_request_headers, sanitize_response_headers,
};
#[cfg(target_os = "windows")]
pub use windows_passkey::WindowsHelloPasskeyProvider;
#[cfg(any(test, target_os = "windows"))]
pub use windows_passkey::{WindowsAuthenticatorAttachment, WindowsHelloConfig};
