//! Authenticated proxy request/response types and header sanitization.
//!
//! Credentials are attached exclusively inside Rust via [`ProxyWireRequest`]
//! (backed by [`Zeroizing<String>`]) and never returned to WebView JS.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::bridge::IpcError;

/// Default verified-member assertion header matching `packages/federation`.
pub const VERIFIED_SESSION_HEADER: &str = "X-CS-Verified-Session";

/// Maximum caller-supplied request headers permitted on a proxied request.
pub const MAX_HEADERS: usize = 32;

/// Maximum UTF-8 request body size permitted on a proxied request (1 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 response body size returned to WebView JS (4 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;

const MAX_HEADER_NAME_LENGTH: usize = 128;
const MAX_HEADER_VALUE_LENGTH: usize = 4_096;

const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "x-cs-verified-session",
    "cookie",
    "set-cookie",
    "host",
    "proxy-authorization",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "x-forwarded-for",
    "x-forwarded-host",
];

const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "set-cookie",
    "authorization",
    "x-cs-verified-session",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Header strategy used when attaching verified credentials inside Rust.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuthHeaderMode {
    /// Sends `X-CS-Verified-Session: <token>`.
    #[default]
    VerifiedSessionHeader,
    /// Sends `Authorization: Bearer <token>`.
    AuthorizationBearer,
}

/// Supported HTTP methods for `pq_auth_fetch_authenticated`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

/// Non-credential HTTP request sent from WebView JS to the Rust proxy bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedFetchRequest {
    pub url: String,
    #[serde(default)]
    pub method: HttpMethod,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

/// Sanitized HTTP response returned from Rust to WebView JS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedFetchResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// Fully validated outbound request handed to [`AuthenticatedHttpClient`].
///
/// The attached credential value is held inside [`Zeroizing<String>`] and
/// redacted from [`fmt::Debug`].
pub struct ProxyWireRequest {
    pub url: Url,
    pub method: HttpMethod,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub auth_header_name: &'static str,
    pub auth_header_value: Zeroizing<String>,
}

impl fmt::Debug for ProxyWireRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyWireRequest")
            .field("url", &self.url.as_str())
            .field("method", &self.method)
            .field("headers", &self.headers)
            .field("has_body", &self.body.is_some())
            .field("auth_header_name", &self.auth_header_name)
            .field("auth_header_value", &"[REDACTED]")
            .finish()
    }
}

/// Outbound HTTP client contract for `pq_auth_fetch_authenticated`.
///
/// **Security requirement:** implementations MUST disable automatic HTTP
/// redirects so attached credentials are never forwarded across origins.
pub trait AuthenticatedHttpClient: Send + Sync {
    fn send(&self, request: ProxyWireRequest) -> Result<AuthenticatedFetchResponse, IpcError>;
}

fn is_valid_header_name(name: &str) -> bool {
    (1..=MAX_HEADER_NAME_LENGTH).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

/// Validates and sanitizes caller-supplied request headers, rejecting forbidden
/// auth/routing headers and CRLF/control characters.
pub fn sanitize_request_headers(
    headers: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, IpcError> {
    if headers.len() > MAX_HEADERS {
        return Err(IpcError::new("too_many_headers", "request exceeds header count limit"));
    }
    let mut sanitized = BTreeMap::new();
    for (name, value) in headers {
        if !is_valid_header_name(name) {
            return Err(IpcError::new("invalid_header", "request contains invalid header name"));
        }
        if value.len() > MAX_HEADER_VALUE_LENGTH || has_ascii_control(value) {
            return Err(IpcError::new("invalid_header", "request contains invalid header value"));
        }
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_REQUEST_HEADERS.contains(&lower.as_str()) {
            return Err(IpcError::new(
                "forbidden_header",
                "caller is not permitted to set credential or routing headers",
            ));
        }
        sanitized.insert(lower, value.clone());
    }
    Ok(sanitized)
}

/// Strips credential-bearing headers from upstream responses before returning
/// them to WebView JS.
#[must_use]
pub fn sanitize_response_headers(headers: BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .into_iter()
        .filter(|(name, value)| {
            let lower = name.to_ascii_lowercase();
            !STRIPPED_RESPONSE_HEADERS.contains(&lower.as_str())
                && is_valid_header_name(name)
                && !has_ascii_control(value)
        })
        .collect()
}
