//! RFC 8252 ephemeral `127.0.0.1:0` single-request HTTP callback listener for
//! desktop OAuth 2.0 / OIDC PKCE flows.
//!
//! Uses only `std::net` so native crates do not depend on an async runtime.
//! Never echoes `code`, `state`, `error`, `error_description`, or request paths
//! into HTTP response bodies, and serves zero external assets or scripts.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use url::Url;
use zeroize::Zeroizing;

use crate::pkce::verify_state;

const DEFAULT_CALLBACK_PATH: &str = "/callback";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_MAX_REQUEST_BYTES: usize = 8_192;
const MIN_REQUEST_BYTES: usize = 1_024;
const MAX_REQUEST_BYTES_LIMIT: usize = 32_768;
const MAX_CALLBACK_PATH_LENGTH: usize = 128;
const MAX_CODE_LENGTH: usize = 1_024;
const MAX_ERROR_FIELD_LENGTH: usize = 256;
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(5);

const HTML_SUCCESS: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in complete</title></head><body><h1>Sign-in complete</h1><p>You can close this window and return to the app.</p></body></html>";
const HTML_BAD_REQUEST: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in failed</title></head><body><h1>Sign-in failed</h1><p>The authorization response could not be verified. You can close this window and try again.</p></body></html>";
const HTML_NOT_FOUND: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Not found</title></head><body><h1>Not found</h1><p>This callback endpoint does not serve this path.</p></body></html>";
const HTML_METHOD_NOT_ALLOWED: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Method not allowed</title></head><body><h1>Method not allowed</h1><p>Only GET requests are accepted.</p></body></html>";
const HTML_PAYLOAD_TOO_LARGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Request too large</title></head><body><h1>Request too large</h1><p>The authorization callback exceeded the allowed size.</p></body></html>";

/// Configuration for [`LoopbackServer`].
#[derive(Debug, Clone)]
pub struct LoopbackConfig {
    /// Expected callback path (must start with `/`, default `"/callback"`).
    pub callback_path: String,
    /// Maximum wait duration before timing out (default `180s`).
    pub timeout: Duration,
    /// Maximum HTTP request header size in bytes (default `8192`).
    pub max_request_bytes: usize,
}

impl Default for LoopbackConfig {
    fn default() -> Self {
        Self {
            callback_path: DEFAULT_CALLBACK_PATH.to_owned(),
            timeout: DEFAULT_TIMEOUT,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        }
    }
}

/// Validated authorization code and state returned from the loopback callback.
pub struct LoopbackCallback {
    code: Zeroizing<String>,
    state: Zeroizing<String>,
}

impl fmt::Debug for LoopbackCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackCallback")
            .field("code", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .finish()
    }
}

impl LoopbackCallback {
    /// Returns the received authorization code.
    #[must_use]
    pub fn code(&self) -> &str {
        self.code.as_str()
    }

    /// Returns the verified CSRF `state` value.
    #[must_use]
    pub fn state(&self) -> &str {
        self.state.as_str()
    }

    /// Consumes the callback and returns `(code, state)` wrapped in `Zeroizing<String>`.
    #[must_use]
    pub fn into_parts(self) -> (Zeroizing<String>, Zeroizing<String>) {
        (self.code, self.state)
    }
}

/// Errors produced by [`LoopbackServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackError {
    /// Invalid listener configuration or empty `expected_state`.
    InvalidConfig(String),
    /// Failed to bind `127.0.0.1:0`.
    BindFailed(String),
    /// Socket I/O error.
    Io(String),
    /// No callback request arrived before the configured timeout.
    Timeout,
    /// Request exceeded `max_request_bytes`.
    RequestTooLarge,
    /// HTTP request line or callback query string was malformed.
    MalformedRequest,
    /// Request used an HTTP method other than `GET`.
    MethodNotAllowed,
    /// Request path did not match `callback_path`.
    WrongPath { expected: String, actual: String },
    /// Callback `state` was missing or did not match `expected_state`.
    StateMismatch,
    /// Callback omitted or returned an invalid `code` parameter.
    MissingCode,
    /// Authorization server returned an `error` query parameter (with valid `state`).
    OAuthError { error: String, error_description: Option<String> },
}

impl fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid loopback config: {msg}"),
            Self::BindFailed(msg) => write!(f, "failed to bind loopback listener: {msg}"),
            Self::Io(msg) => write!(f, "loopback I/O error: {msg}"),
            Self::Timeout => write!(f, "loopback callback timed out"),
            Self::RequestTooLarge => write!(f, "loopback callback request too large"),
            Self::MalformedRequest => write!(f, "malformed loopback callback request"),
            Self::MethodNotAllowed => write!(f, "loopback callback method not allowed"),
            Self::WrongPath { expected, actual } => {
                write!(f, "unexpected callback path (expected {expected}, got {actual})")
            }
            Self::StateMismatch => write!(f, "callback state mismatch"),
            Self::MissingCode => write!(f, "callback missing valid authorization code"),
            Self::OAuthError { error, .. } => {
                write!(f, "authorization server returned error: {error}")
            }
        }
    }
}

impl std::error::Error for LoopbackError {}

/// Single-request RFC 8252 loopback listener bound strictly to `127.0.0.1:0`.
pub struct LoopbackServer {
    listener: TcpListener,
    port: u16,
    config: LoopbackConfig,
}

impl fmt::Debug for LoopbackServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackServer")
            .field("port", &self.port)
            .field("callback_path", &self.config.callback_path)
            .field("timeout", &self.config.timeout)
            .finish()
    }
}

impl LoopbackServer {
    /// Binds an ephemeral listener on `127.0.0.1:0`.
    pub fn bind(mut config: LoopbackConfig) -> Result<Self, LoopbackError> {
        validate_and_normalize_config(&mut config)?;
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener =
            TcpListener::bind(addr).map_err(|e| LoopbackError::BindFailed(e.to_string()))?;
        let port =
            listener.local_addr().map_err(|e| LoopbackError::BindFailed(e.to_string()))?.port();
        Ok(Self { listener, port, config })
    }

    /// Returns the OS-assigned ephemeral TCP port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the RFC 8252 redirect URI (`http://127.0.0.1:<port><callback_path>`).
    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}{}", self.port, self.config.callback_path)
    }

    /// Waits for a single HTTP callback request, validates path and CSRF `state`,
    /// writes a minimal local HTML response, and closes the listener.
    pub fn wait_for_callback(
        self,
        expected_state: &str,
    ) -> Result<LoopbackCallback, LoopbackError> {
        if expected_state.is_empty() {
            return Err(LoopbackError::InvalidConfig(
                "expected_state must not be empty".to_owned(),
            ));
        }

        self.listener.set_nonblocking(true).map_err(|e| LoopbackError::Io(e.to_string()))?;
        let deadline = Instant::now() + self.config.timeout;

        let mut stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(LoopbackError::Timeout);
                    }
                    std::thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(err) => return Err(LoopbackError::Io(err.to_string())),
            }
        };

        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT));

        handle_callback_stream(&mut stream, self.port, &self.config, expected_state)
    }
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn validate_and_normalize_config(config: &mut LoopbackConfig) -> Result<(), LoopbackError> {
    let path = config.callback_path.as_str();
    if path.is_empty()
        || !path.starts_with('/')
        || path.len() > MAX_CALLBACK_PATH_LENGTH
        || path.contains('?')
        || path.contains('#')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(LoopbackError::InvalidConfig("invalid callback_path".to_owned()));
    }
    let normalized = Url::parse(&format!("http://127.0.0.1{path}"))
        .map_err(|_| LoopbackError::InvalidConfig("invalid callback_path".to_owned()))?;
    let norm_path = normalized.path();
    if norm_path.is_empty()
        || !norm_path.starts_with('/')
        || norm_path.len() > MAX_CALLBACK_PATH_LENGTH
    {
        return Err(LoopbackError::InvalidConfig("invalid callback_path".to_owned()));
    }
    config.callback_path = norm_path.to_owned();
    if config.timeout.is_zero() {
        return Err(LoopbackError::InvalidConfig("timeout must be greater than zero".to_owned()));
    }
    if !(MIN_REQUEST_BYTES..=MAX_REQUEST_BYTES_LIMIT).contains(&config.max_request_bytes) {
        return Err(LoopbackError::InvalidConfig(format!(
            "max_request_bytes must be between {MIN_REQUEST_BYTES} and {MAX_REQUEST_BYTES_LIMIT}"
        )));
    }
    Ok(())
}

fn read_request_head(stream: &mut TcpStream, max_bytes: usize) -> Result<String, LoopbackError> {
    let mut buf = Vec::with_capacity(1024.min(max_bytes));
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(LoopbackError::MalformedRequest);
                }
                break;
            }
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(LoopbackError::RequestTooLarge);
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(LoopbackError::MalformedRequest),
        }
    }
    std::str::from_utf8(&buf).map(ToOwned::to_owned).map_err(|_| LoopbackError::MalformedRequest)
}

fn write_html_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    extra_header: Option<&str>,
) {
    let mut headers = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n",
        body.len()
    );
    if let Some(extra) = extra_header {
        headers.push_str(extra);
        headers.push_str("\r\n");
    }
    headers.push_str("\r\n");
    headers.push_str(body);
    let _ = stream.write_all(headers.as_bytes());
    let _ = stream.flush();
}

fn set_unique_param(
    slot: &mut Option<Zeroizing<String>>,
    value: String,
) -> Result<(), LoopbackError> {
    if slot.is_some() {
        return Err(LoopbackError::MalformedRequest);
    }
    *slot = Some(Zeroizing::new(value));
    Ok(())
}

fn sanitize_error_field(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).take(MAX_ERROR_FIELD_LENGTH).collect()
}

fn handle_callback_stream(
    stream: &mut TcpStream,
    port: u16,
    config: &LoopbackConfig,
    expected_state: &str,
) -> Result<LoopbackCallback, LoopbackError> {
    let raw = match read_request_head(stream, config.max_request_bytes) {
        Ok(raw) => raw,
        Err(LoopbackError::RequestTooLarge) => {
            write_html_response(stream, "413 Payload Too Large", HTML_PAYLOAD_TOO_LARGE, None);
            return Err(LoopbackError::RequestTooLarge);
        }
        Err(err) => {
            write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
            return Err(err);
        }
    };

    let Some(request_line) = raw.split("\r\n").next() else {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MalformedRequest);
    };

    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MalformedRequest);
    };

    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MalformedRequest);
    }

    if method != "GET" {
        write_html_response(
            stream,
            "405 Method Not Allowed",
            HTML_METHOD_NOT_ALLOWED,
            Some("Allow: GET"),
        );
        return Err(LoopbackError::MethodNotAllowed);
    }

    if !target.starts_with('/') {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MalformedRequest);
    }

    let Ok(parsed) = Url::parse(&format!("http://127.0.0.1:{port}{target}")) else {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MalformedRequest);
    };

    if parsed.path() != config.callback_path {
        write_html_response(stream, "404 Not Found", HTML_NOT_FOUND, None);
        return Err(LoopbackError::WrongPath {
            expected: config.callback_path.clone(),
            actual: parsed.path().to_owned(),
        });
    }

    let mut code: Option<Zeroizing<String>> = None;
    let mut state: Option<Zeroizing<String>> = None;
    let mut oauth_error: Option<Zeroizing<String>> = None;
    let mut oauth_error_desc: Option<Zeroizing<String>> = None;

    for (key, value) in parsed.query_pairs() {
        let res = match key.as_ref() {
            "code" => set_unique_param(&mut code, value.into_owned()),
            "state" => set_unique_param(&mut state, value.into_owned()),
            "error" => set_unique_param(&mut oauth_error, value.into_owned()),
            "error_description" => set_unique_param(&mut oauth_error_desc, value.into_owned()),
            _ => Ok(()),
        };
        if res.is_err() {
            write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
            return Err(LoopbackError::MalformedRequest);
        }
    }

    // Validate state BEFORE returning either OAuth errors or authorization codes.
    let Some(state_val) = state else {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::StateMismatch);
    };
    if !verify_state(expected_state, state_val.as_str()) {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::StateMismatch);
    }

    if let Some(error_val) = oauth_error {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::OAuthError {
            error: sanitize_error_field(error_val.as_str()),
            error_description: oauth_error_desc.map(|d| sanitize_error_field(d.as_str())),
        });
    }

    let Some(code_val) = code else {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MissingCode);
    };
    if code_val.is_empty()
        || code_val.len() > MAX_CODE_LENGTH
        || has_ascii_control(code_val.as_str())
    {
        write_html_response(stream, "400 Bad Request", HTML_BAD_REQUEST, None);
        return Err(LoopbackError::MissingCode);
    }

    write_html_response(stream, "200 OK", HTML_SUCCESS, None);
    Ok(LoopbackCallback { code: code_val, state: state_val })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_raw_request(port: u16, raw: &str) -> String {
        let mut client = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        client.write_all(raw.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn accepts_valid_callback_and_redacts_secrets_from_html_and_debug() {
        let server = LoopbackServer::bind(LoopbackConfig {
            callback_path: "/callback".to_owned(),
            timeout: Duration::from_secs(5),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        })
        .unwrap();
        let port = server.port();
        assert!(server.redirect_uri().starts_with(&format!("http://127.0.0.1:{port}/callback")));

        let handle = std::thread::spawn(move || {
            send_raw_request(
                port,
                "GET /callback?code=secret-auth-code-123&state=expected-state-456 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });

        let cb = server.wait_for_callback("expected-state-456").unwrap();
        let response = handle.join().unwrap();

        assert_eq!(cb.code(), "secret-auth-code-123");
        assert_eq!(cb.state(), "expected-state-456");

        let dbg = format!("{cb:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("secret-auth-code-123"));
        assert!(!dbg.contains("expected-state-456"));

        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Cache-Control: no-store"));
        assert!(
            response
                .contains("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'")
        );
        assert!(!response.contains("secret-auth-code-123"));
        assert!(!response.contains("expected-state-456"));
    }

    #[test]
    fn times_out_when_no_request_arrives() {
        let server = LoopbackServer::bind(LoopbackConfig {
            callback_path: "/callback".to_owned(),
            timeout: Duration::from_millis(50),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        })
        .unwrap();
        assert_eq!(server.wait_for_callback("expected-state").unwrap_err(), LoopbackError::Timeout);
    }

    #[test]
    fn rejects_wrong_path_without_echoing_path() {
        let server = LoopbackServer::bind(LoopbackConfig::default()).unwrap();
        let port = server.port();
        let handle = std::thread::spawn(move || {
            send_raw_request(
                port,
                "GET /unexpected?code=abc&state=s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });
        let err = server.wait_for_callback("s").unwrap_err();
        let response = handle.join().unwrap();
        assert_eq!(
            err,
            LoopbackError::WrongPath {
                expected: "/callback".to_owned(),
                actual: "/unexpected".to_owned(),
            }
        );
        assert!(response.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(!response.contains("/unexpected"));
    }

    #[test]
    fn rejects_state_mismatch_before_oauth_error() {
        let server = LoopbackServer::bind(LoopbackConfig::default()).unwrap();
        let port = server.port();
        let handle = std::thread::spawn(move || {
            send_raw_request(
                port,
                "GET /callback?error=access_denied&state=wrong-state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });
        let err = server.wait_for_callback("expected-state").unwrap_err();
        let response = handle.join().unwrap();
        assert_eq!(err, LoopbackError::StateMismatch);
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(!response.contains("wrong-state"));
        assert!(!response.contains("access_denied"));
    }

    #[test]
    fn returns_oauth_error_when_state_matches_without_reflection() {
        let server = LoopbackServer::bind(LoopbackConfig::default()).unwrap();
        let port = server.port();
        let handle = std::thread::spawn(move || {
            send_raw_request(
                port,
                "GET /callback?error=access_denied&error_description=user%20cancelled&state=ok-state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });
        let err = server.wait_for_callback("ok-state").unwrap_err();
        let response = handle.join().unwrap();
        assert_eq!(
            err,
            LoopbackError::OAuthError {
                error: "access_denied".to_owned(),
                error_description: Some("user cancelled".to_owned()),
            }
        );
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(!response.contains("access_denied"));
        assert!(!response.contains("user cancelled"));
    }

    #[test]
    fn rejects_missing_code_non_get_and_oversized_request() {
        let s1 = LoopbackServer::bind(LoopbackConfig::default()).unwrap();
        let p1 = s1.port();
        let h1 = std::thread::spawn(move || {
            send_raw_request(p1, "GET /callback?state=ok-state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        });
        assert_eq!(s1.wait_for_callback("ok-state").unwrap_err(), LoopbackError::MissingCode);
        assert!(h1.join().unwrap().starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let s2 = LoopbackServer::bind(LoopbackConfig::default()).unwrap();
        let p2 = s2.port();
        let h2 = std::thread::spawn(move || {
            send_raw_request(
                p2,
                "POST /callback?code=x&state=ok-state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });
        assert_eq!(s2.wait_for_callback("ok-state").unwrap_err(), LoopbackError::MethodNotAllowed);
        let r2 = h2.join().unwrap();
        assert!(r2.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(r2.contains("Allow: GET"));

        let s3 = LoopbackServer::bind(LoopbackConfig {
            max_request_bytes: MIN_REQUEST_BYTES,
            ..LoopbackConfig::default()
        })
        .unwrap();
        let p3 = s3.port();
        let huge = format!(
            "GET /callback?code={}&state=ok-state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "a".repeat(MIN_REQUEST_BYTES + 128)
        );
        let h3 = std::thread::spawn(move || send_raw_request(p3, &huge));
        assert_eq!(s3.wait_for_callback("ok-state").unwrap_err(), LoopbackError::RequestTooLarge);
        assert!(h3.join().unwrap().starts_with("HTTP/1.1 413 Payload Too Large\r\n"));
    }

    #[test]
    fn rejects_invalid_config() {
        assert!(matches!(
            LoopbackServer::bind(LoopbackConfig {
                callback_path: "no-leading-slash".to_owned(),
                ..LoopbackConfig::default()
            }),
            Err(LoopbackError::InvalidConfig(_))
        ));
        assert!(matches!(
            LoopbackServer::bind(LoopbackConfig {
                timeout: Duration::ZERO,
                ..LoopbackConfig::default()
            }),
            Err(LoopbackError::InvalidConfig(_))
        ));
    }

    #[test]
    fn normalizes_non_ascii_and_dot_segment_callback_paths() {
        let s1 = LoopbackServer::bind(LoopbackConfig {
            callback_path: "/café".to_owned(),
            timeout: Duration::from_secs(5),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        })
        .unwrap();
        let p1 = s1.port();
        assert_eq!(s1.redirect_uri(), format!("http://127.0.0.1:{p1}/caf%C3%A9"));
        let h1 = std::thread::spawn(move || {
            send_raw_request(
                p1,
                "GET /caf%C3%A9?code=ok1&state=st1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });
        assert_eq!(s1.wait_for_callback("st1").unwrap().code(), "ok1");
        assert!(h1.join().unwrap().starts_with("HTTP/1.1 200 OK\r\n"));

        let s2 = LoopbackServer::bind(LoopbackConfig {
            callback_path: "/a/../callback".to_owned(),
            timeout: Duration::from_secs(5),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        })
        .unwrap();
        let p2 = s2.port();
        assert_eq!(s2.redirect_uri(), format!("http://127.0.0.1:{p2}/callback"));
        let h2 = std::thread::spawn(move || {
            send_raw_request(
                p2,
                "GET /callback?code=ok2&state=st2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
        });
        assert_eq!(s2.wait_for_callback("st2").unwrap().code(), "ok2");
        assert!(h2.join().unwrap().starts_with("HTTP/1.1 200 OK\r\n"));
    }
}
