//! Safe Rust adapter talking to the Tauri Mobile Swift plugin
//! (`crates/pq-auth-tauri/ios/`) over structured JSON callbacks.
//!
//! Works on Linux/macOS/Windows via any [`IosMobileChannel`] implementation
//! (for deterministic unit/contract tests), and binds directly to Tauri 2's
//! `PluginHandle` on iOS when the `tauri-plugin` feature is enabled.

use std::fmt;

use pq_auth_native::{
    AuthenticationResponseJson, BrowserCallbackMode, LoopbackError, NativePasskeyProvider,
    PasskeyError, PublicKeyCredentialCreationOptionsJson, PublicKeyCredentialRequestOptionsJson,
    RegistrationResponseJson, SessionError, SystemBrowserAuth, SystemBrowserAuthRequest,
    SystemBrowserCallback, build_authorize_url_for_redirect, is_valid_custom_scheme_redirect_uri,
    parse_authorization_callback_url,
};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

/// Swift plugin method name for `ASWebAuthenticationSession`.
pub const IOS_COMMAND_START_WEB_AUTH: &str = "startWebAuthSession";

/// Swift plugin method name for `ASAuthorizationController` registration.
pub const IOS_COMMAND_REGISTER_PASSKEY: &str = "registerPasskey";

/// Swift plugin method name for `ASAuthorizationController` assertion.
pub const IOS_COMMAND_AUTHENTICATE_PASSKEY: &str = "authenticatePasskey";

/// Swift plugin method name checking platform passkey availability.
pub const IOS_COMMAND_CHECK_PASSKEY_AVAILABILITY: &str = "checkPasskeyAvailability";

/// Non-secret structured error returned from the Swift plugin bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosChannelError {
    pub code: String,
    pub message: String,
}

impl IosChannelError {
    /// Creates a new structured channel error.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

impl fmt::Display for IosChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for IosChannelError {}

/// JSON payload sent to Swift `startWebAuthSession`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosWebAuthSessionRequest {
    pub authorize_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url_scheme: Option<String>,
    pub prefers_ephemeral_web_browser_session: bool,
}

fn deserialize_zeroizing_string<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

/// JSON callback payload returned from Swift `startWebAuthSession`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosWebAuthSessionResponse {
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    pub callback_url: Zeroizing<String>,
}

impl fmt::Debug for IosWebAuthSessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IosWebAuthSessionResponse").field("callback_url", &"[REDACTED]").finish()
    }
}

/// JSON payload returned from Swift `checkPasskeyAvailability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosPasskeyAvailabilityResponse {
    pub available: bool,
    pub platform: String,
}

/// Structured JSON transport boundary between Rust and the iOS Swift plugin.
///
/// **Threading requirement:** synchronous [`IosMobileChannel::invoke_json`]
/// calls on iOS must run off the main thread (for example inside
/// `tauri::async_runtime::spawn_blocking`) because the Swift plugin dispatches
/// UI presentations onto `DispatchQueue.main.async`.
pub trait IosMobileChannel: Send + Sync {
    /// Invokes a named Swift plugin command with a JSON argument object and
    /// returns the JSON result object.
    fn invoke_json(
        &self,
        command: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, IosChannelError>;
}

/// iOS [`SystemBrowserAuth`] adapter backed by `ASWebAuthenticationSession` and
/// Universal Links (with RFC 8252 custom-scheme fallback).
pub struct IosSystemBrowserAuth<C> {
    channel: C,
    callback_mode: BrowserCallbackMode,
}

impl<C> fmt::Debug for IosSystemBrowserAuth<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IosSystemBrowserAuth").field("callback_mode", &self.callback_mode).finish()
    }
}

impl<C: IosMobileChannel> IosSystemBrowserAuth<C> {
    /// Constructs an iOS browser auth adapter using an HTTPS Universal Link callback.
    pub fn with_universal_link(
        channel: C,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, SessionError> {
        let uri = redirect_uri.into();
        let parsed = Url::parse(&uri).map_err(|_| {
            SessionError::InvalidConfig("universal link redirect_uri is malformed".into())
        })?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none_or(str::is_empty)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path().is_empty()
        {
            return Err(SessionError::InvalidConfig(
                "universal link redirect_uri must be a clean HTTPS URL with a path".into(),
            ));
        }
        Ok(Self {
            channel,
            callback_mode: BrowserCallbackMode::UniversalLink { redirect_uri: uri },
        })
    }

    /// Constructs an iOS browser auth adapter using an RFC 8252 private-use URI scheme.
    ///
    /// Note: bundled `packages/federation/` accepts HTTPS Universal Links and
    /// loopback HTTP redirects only. Use this mode only with external OAuth/OIDC
    /// authorization servers configured for private-use scheme redirects.
    pub fn with_custom_scheme(
        channel: C,
        scheme: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, SessionError> {
        let scheme = scheme.into();
        let uri = redirect_uri.into();
        if !is_valid_custom_scheme_redirect_uri(&scheme, &uri) {
            return Err(SessionError::InvalidConfig(
                "invalid RFC 8252 custom-scheme callback".into(),
            ));
        }
        Ok(Self {
            channel,
            callback_mode: BrowserCallbackMode::CustomScheme { scheme, redirect_uri: uri },
        })
    }

    /// Returns a shared reference to the underlying mobile channel.
    #[must_use]
    pub fn channel(&self) -> &C {
        &self.channel
    }
}

impl<C: IosMobileChannel> SystemBrowserAuth for IosSystemBrowserAuth<C> {
    fn callback_mode(&self) -> BrowserCallbackMode {
        self.callback_mode.clone()
    }

    fn authorize(
        &self,
        request: &SystemBrowserAuthRequest,
    ) -> Result<SystemBrowserCallback, SessionError> {
        let (redirect_uri, custom_scheme, callback_host, callback_path, callback_url_scheme) =
            match &self.callback_mode {
                BrowserCallbackMode::UniversalLink { redirect_uri } => {
                    let parsed = Url::parse(redirect_uri).map_err(|_| {
                        SessionError::InvalidConfig(
                            "universal link redirect_uri is malformed".into(),
                        )
                    })?;
                    let host = parsed
                        .host_str()
                        .ok_or_else(|| {
                            SessionError::InvalidConfig("universal link missing host".into())
                        })?
                        .to_owned();
                    let path = parsed.path().to_owned();
                    (redirect_uri.as_str(), None, Some(host), Some(path), None)
                }
                BrowserCallbackMode::CustomScheme { scheme, redirect_uri } => {
                    (redirect_uri.as_str(), Some(scheme.as_str()), None, None, Some(scheme.clone()))
                }
                BrowserCallbackMode::Loopback { .. } => {
                    return Err(SessionError::InvalidConfig(
                        "IosSystemBrowserAuth does not support loopback callbacks".into(),
                    ));
                }
            };

        let authorize_url = build_authorize_url_for_redirect(request, redirect_uri, custom_scheme)?;
        let swift_request = IosWebAuthSessionRequest {
            authorize_url,
            callback_host,
            callback_path,
            callback_url_scheme,
            prefers_ephemeral_web_browser_session: request.options.prefers_ephemeral_session,
        };
        let payload = serde_json::to_value(&swift_request).map_err(|_| {
            SessionError::BrowserLaunchFailed("failed to encode iOS auth request".into())
        })?;

        let raw = self.channel.invoke_json(IOS_COMMAND_START_WEB_AUTH, &payload).map_err(
            |err| match err.code.as_str() {
                "user_cancelled" => SessionError::LoginCancelled,
                "invalid_config" => SessionError::InvalidConfig(err.message),
                "malformed_callback" => SessionError::Loopback(LoopbackError::MalformedRequest),
                _ => SessionError::BrowserLaunchFailed(err.message),
            },
        )?;

        let parsed: IosWebAuthSessionResponse = serde_json::from_value(raw)
            .map_err(|_| SessionError::Loopback(LoopbackError::MalformedRequest))?;

        parse_authorization_callback_url(
            parsed.callback_url.as_str(),
            redirect_uri,
            request.state.as_str(),
        )
    }
}

/// iOS/macOS [`NativePasskeyProvider`] adapter backed by Swift
/// `ASAuthorizationController`.
pub struct IosPasskeyProvider<C> {
    channel: C,
}

impl<C> fmt::Debug for IosPasskeyProvider<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IosPasskeyProvider").finish_non_exhaustive()
    }
}

impl<C: IosMobileChannel> IosPasskeyProvider<C> {
    /// Constructs a new passkey provider wrapping the given Swift mobile channel.
    #[must_use]
    pub fn new(channel: C) -> Self {
        Self { channel }
    }

    /// Returns a shared reference to the underlying mobile channel.
    #[must_use]
    pub fn channel(&self) -> &C {
        &self.channel
    }
}

fn map_ios_passkey_error(err: IosChannelError) -> PasskeyError {
    match err.code.as_str() {
        "user_cancelled" => PasskeyError::UserCancelled,
        "duplicate_credential" => PasskeyError::DuplicateCredential,
        "no_matching_credential" => PasskeyError::NoMatchingCredential,
        "invalid_options" => PasskeyError::InvalidOptions(err.message),
        "invalid_response" => PasskeyError::InvalidResponse(err.message),
        "not_supported" => PasskeyError::NotSupported(err.message),
        _ => PasskeyError::PlatformError(err.message),
    }
}

impl<C: IosMobileChannel> NativePasskeyProvider for IosPasskeyProvider<C> {
    fn is_available(&self) -> bool {
        let Ok(raw) = self
            .channel
            .invoke_json(IOS_COMMAND_CHECK_PASSKEY_AVAILABILITY, &serde_json::json!({}))
        else {
            return false;
        };
        serde_json::from_value::<IosPasskeyAvailabilityResponse>(raw)
            .map(|r| r.available)
            .unwrap_or(false)
    }

    fn register_passkey(
        &self,
        options: &PublicKeyCredentialCreationOptionsJson,
    ) -> Result<RegistrationResponseJson, PasskeyError> {
        options.validate()?;
        let payload = serde_json::to_value(options)
            .map_err(|_| PasskeyError::InvalidOptions("failed to serialize options".into()))?;
        let raw = self
            .channel
            .invoke_json(IOS_COMMAND_REGISTER_PASSKEY, &payload)
            .map_err(map_ios_passkey_error)?;
        let response: RegistrationResponseJson = serde_json::from_value(raw).map_err(|_| {
            PasskeyError::InvalidResponse("malformed Swift registration JSON".into())
        })?;
        response.validate()?;
        Ok(response)
    }

    fn authenticate_passkey(
        &self,
        options: &PublicKeyCredentialRequestOptionsJson,
    ) -> Result<AuthenticationResponseJson, PasskeyError> {
        options.validate()?;
        let payload = serde_json::to_value(options)
            .map_err(|_| PasskeyError::InvalidOptions("failed to serialize options".into()))?;
        let raw = self
            .channel
            .invoke_json(IOS_COMMAND_AUTHENTICATE_PASSKEY, &payload)
            .map_err(map_ios_passkey_error)?;
        let response: AuthenticationResponseJson = serde_json::from_value(raw)
            .map_err(|_| PasskeyError::InvalidResponse("malformed Swift assertion JSON".into()))?;
        response.validate()?;
        Ok(response)
    }
}

/// Converts a Tauri mobile plugin rejection (`ErrorResponse`) into a
/// structured [`IosChannelError`] while preserving the Swift error code.
#[must_use]
pub fn ios_channel_error_from_rejected(
    code: Option<String>,
    message: Option<String>,
) -> IosChannelError {
    IosChannelError::new(
        code.filter(|c| !c.is_empty()).unwrap_or_else(|| "platform_error".to_owned()),
        message
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "iOS plugin command rejected".to_owned()),
    )
}

#[cfg(all(feature = "tauri-plugin", target_os = "ios"))]
#[allow(unsafe_code)]
fn is_ios_main_thread() -> bool {
    unsafe extern "C" {
        fn pthread_main_np() -> std::ffi::c_int;
    }
    // SAFETY: `pthread_main_np` is a thread-safe Darwin libc function taking no arguments.
    unsafe { pthread_main_np() != 0 }
}

#[cfg(all(feature = "tauri-plugin", target_os = "ios"))]
fn map_tauri_invoke_error(err: tauri::plugin::mobile::PluginInvokeError) -> IosChannelError {
    match err {
        tauri::plugin::mobile::PluginInvokeError::InvokeRejected(resp) => {
            ios_channel_error_from_rejected(resp.code, resp.message)
        }
        other => IosChannelError::new("platform_error", other.to_string()),
    }
}

/// Tauri 2 iOS `PluginHandle` wrapper implementing [`IosMobileChannel`].
///
/// Call [`IosMobileChannel::invoke_json`] from a worker thread (such as
/// `tauri::async_runtime::spawn_blocking`), or use
/// [`TauriIosMobileChannel::invoke_json_async`] from async contexts, to avoid
/// blocking the iOS main queue while Swift presents UI prompts.
#[cfg(all(feature = "tauri-plugin", target_os = "ios"))]
pub struct TauriIosMobileChannel<R: tauri::Runtime>(tauri::plugin::PluginHandle<R>);

#[cfg(all(feature = "tauri-plugin", target_os = "ios"))]
impl<R: tauri::Runtime> TauriIosMobileChannel<R> {
    /// Wraps a registered Tauri iOS plugin handle.
    #[must_use]
    pub fn new(handle: tauri::plugin::PluginHandle<R>) -> Self {
        Self(handle)
    }

    /// Asynchronously invokes a Swift plugin command without blocking the iOS
    /// main thread.
    pub async fn invoke_json_async(
        &self,
        command: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, IosChannelError> {
        self.0
            .run_mobile_plugin_async::<serde_json::Value>(command, payload.clone())
            .await
            .map_err(map_tauri_invoke_error)
    }
}

#[cfg(all(feature = "tauri-plugin", target_os = "ios"))]
impl<R: tauri::Runtime> IosMobileChannel for TauriIosMobileChannel<R> {
    fn invoke_json(
        &self,
        command: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, IosChannelError> {
        if is_ios_main_thread() {
            return Err(IosChannelError::new(
                "main_thread_blocked",
                "invoke_json must run off the iOS main thread (use spawn_blocking or invoke_json_async)",
            ));
        }
        self.0
            .run_mobile_plugin::<serde_json::Value>(command, payload.clone())
            .map_err(map_tauri_invoke_error)
    }
}
