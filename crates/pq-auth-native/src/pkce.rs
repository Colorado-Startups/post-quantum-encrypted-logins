//! RFC 7636 PKCE `S256`, CSRF `state`, OIDC `nonce`, redirect URI validation,
//! and authorize URL construction backed by `Zeroizing<String>`.

use std::fmt;

use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::{constant_time_eq_str, encode_base64url};

/// Number of CSPRNG bytes used to generate an RFC 7636 `code_verifier`.
pub const PKCE_VERIFIER_BYTES: usize = 32;

/// Number of CSPRNG bytes used to generate an OAuth `state` parameter.
pub const STATE_BYTES: usize = 32;

/// Number of CSPRNG bytes used to generate an OIDC `nonce` parameter.
pub const NONCE_BYTES: usize = 32;

/// Required PKCE code challenge method.
pub const PKCE_CHALLENGE_METHOD_S256: &str = "S256";

const MAX_REDIRECT_URI_LENGTH: usize = 512;
const MAX_CLIENT_ID_LENGTH: usize = 256;
const MAX_STATE_LENGTH: usize = 512;
const MAX_NONCE_LENGTH: usize = 256;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE_LENGTH: usize = 64;

const RESERVED_AUTHORIZE_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "state",
    "nonce",
];

/// Errors returned by PKCE, state/nonce, redirect URI, or authorize URL helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkceError {
    /// The operating system CSPRNG failed.
    RandomnessUnavailable,
    /// `code_verifier` does not conform to RFC 7636 (`[A-Za-z0-9._~-]{43,128}`).
    InvalidCodeVerifier,
    /// `code_challenge` does not conform to `[A-Za-z0-9_-]{43,128}`.
    InvalidCodeChallenge,
    /// Authorization endpoint URL is malformed or violates HTTPS/loopback policy.
    InvalidAuthorizeEndpoint,
    /// Redirect URI is malformed or violates RFC 8252 / HTTPS policy.
    InvalidRedirectUri,
    /// `client_id` is empty, too long, or contains whitespace/control characters.
    InvalidClientId,
    /// Scopes list is empty, too large, or contains invalid scope tokens.
    InvalidScope,
    /// `state` is empty, too long, or contains control characters.
    InvalidState,
    /// `nonce` is empty, too long, or contains control characters.
    InvalidNonce,
    /// An extra query parameter attempted to override a reserved OAuth parameter.
    ReservedQueryParam,
}

impl fmt::Display for PkceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomnessUnavailable => write!(f, "system CSPRNG is unavailable"),
            Self::InvalidCodeVerifier => write!(f, "invalid PKCE code_verifier"),
            Self::InvalidCodeChallenge => write!(f, "invalid PKCE code_challenge"),
            Self::InvalidAuthorizeEndpoint => write!(f, "invalid authorization endpoint URL"),
            Self::InvalidRedirectUri => write!(f, "invalid redirect URI"),
            Self::InvalidClientId => write!(f, "invalid client_id"),
            Self::InvalidScope => write!(f, "invalid OAuth scope"),
            Self::InvalidState => write!(f, "invalid OAuth state"),
            Self::InvalidNonce => write!(f, "invalid OIDC nonce"),
            Self::ReservedQueryParam => write!(f, "extra parameter overrides reserved OAuth field"),
        }
    }
}

impl std::error::Error for PkceError {}

/// An RFC 7636 PKCE `S256` verifier/challenge pair with a zeroized verifier.
pub struct PkcePair {
    code_verifier: Zeroizing<String>,
    code_challenge: String,
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkcePair")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &PKCE_CHALLENGE_METHOD_S256)
            .finish()
    }
}

impl PkcePair {
    /// Returns the secret PKCE `code_verifier`.
    #[must_use]
    pub fn code_verifier(&self) -> &str {
        self.code_verifier.as_str()
    }

    /// Returns the derived `S256` `code_challenge`.
    #[must_use]
    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    /// Returns `"S256"`.
    #[must_use]
    pub fn code_challenge_method(&self) -> &'static str {
        PKCE_CHALLENGE_METHOD_S256
    }

    /// Consumes the pair and returns `(code_verifier, code_challenge)`.
    #[must_use]
    pub fn into_parts(self) -> (Zeroizing<String>, String) {
        (self.code_verifier, self.code_challenge)
    }
}

/// Complete client-side authorization request secrets for a single login attempt.
pub struct AuthorizationSession {
    pkce: PkcePair,
    state: Zeroizing<String>,
    nonce: Zeroizing<String>,
}

impl fmt::Debug for AuthorizationSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationSession")
            .field("pkce", &self.pkce)
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .finish()
    }
}

impl AuthorizationSession {
    /// Generates fresh PKCE `S256`, `state`, and `nonce` values from the OS CSPRNG.
    pub fn generate() -> Result<Self, PkceError> {
        Ok(Self { pkce: generate_pkce()?, state: generate_state()?, nonce: generate_nonce()? })
    }

    /// Returns the PKCE pair for this session.
    #[must_use]
    pub fn pkce(&self) -> &PkcePair {
        &self.pkce
    }

    /// Returns the secret `code_verifier`.
    #[must_use]
    pub fn code_verifier(&self) -> &str {
        self.pkce.code_verifier()
    }

    /// Returns the public `S256` `code_challenge`.
    #[must_use]
    pub fn code_challenge(&self) -> &str {
        self.pkce.code_challenge()
    }

    /// Returns the secret CSRF `state`.
    #[must_use]
    pub fn state(&self) -> &str {
        self.state.as_str()
    }

    /// Returns the secret OIDC `nonce`.
    #[must_use]
    pub fn nonce(&self) -> &str {
        self.nonce.as_str()
    }

    /// Verifies a callback `state` parameter in constant time.
    #[must_use]
    pub fn verify_state(&self, candidate: &str) -> bool {
        verify_state(self.state.as_str(), candidate)
    }
}

/// Parameters for constructing a validated OAuth 2.0 / OIDC authorization URL.
#[derive(Debug, Clone, Copy)]
pub struct AuthorizeUrlParams<'a> {
    /// Authorization endpoint URL (HTTPS required unless `allow_http_loopback` is true).
    pub authorization_endpoint: &'a str,
    /// Public OAuth client identifier.
    pub client_id: &'a str,
    /// Validated callback redirect URI.
    pub redirect_uri: &'a str,
    /// Space-joined scopes requested for the authorization request.
    pub scopes: &'a [&'a str],
    /// RFC 7636 `S256` code challenge.
    pub code_challenge: &'a str,
    /// CSRF `state` token.
    pub state: &'a str,
    /// Optional OIDC `nonce` token.
    pub nonce: Option<&'a str>,
    /// Optional additional non-reserved query parameters.
    pub extra_params: &'a [(&'a str, &'a str)],
    /// Permit `http://` authorization endpoints strictly for loopback hosts in tests/local dev.
    pub allow_http_loopback: bool,
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn has_ws_or_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f) || s.chars().any(char::is_whitespace)
}

fn is_valid_code_verifier(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

fn is_valid_code_challenge(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_valid_scope_token(s: &str) -> bool {
    (1..=MAX_SCOPE_LENGTH).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "[::1]" | "localhost")
}

fn generate_random_base64url<const N: usize>() -> Result<Zeroizing<String>, PkceError> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *buf).map_err(|_| PkceError::RandomnessUnavailable)?;
    Ok(Zeroizing::new(encode_base64url(&*buf)))
}

/// Generates a fresh 32-byte CSPRNG PKCE `code_verifier` and its `S256` challenge.
pub fn generate_pkce() -> Result<PkcePair, PkceError> {
    let code_verifier = generate_random_base64url::<PKCE_VERIFIER_BYTES>()?;
    let code_challenge = derive_s256_challenge(code_verifier.as_str())?;
    Ok(PkcePair { code_verifier, code_challenge })
}

/// Computes the RFC 7636 `S256` `code_challenge` for a valid `code_verifier`.
pub fn derive_s256_challenge(code_verifier: &str) -> Result<String, PkceError> {
    if !is_valid_code_verifier(code_verifier) {
        return Err(PkceError::InvalidCodeVerifier);
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    Ok(encode_base64url(&digest))
}

/// Verifies an RFC 7636 PKCE `S256` `code_verifier` against `expected_challenge`
/// in constant time.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !is_valid_code_verifier(code_verifier) || !is_valid_code_challenge(expected_challenge) {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = encode_base64url(&digest);
    constant_time_eq_str(&computed, expected_challenge)
}

/// Generates a fresh 32-byte CSPRNG `state` token wrapped in `Zeroizing<String>`.
pub fn generate_state() -> Result<Zeroizing<String>, PkceError> {
    generate_random_base64url::<STATE_BYTES>()
}

/// Generates a fresh 32-byte CSPRNG OIDC `nonce` token wrapped in `Zeroizing<String>`.
pub fn generate_nonce() -> Result<Zeroizing<String>, PkceError> {
    generate_random_base64url::<NONCE_BYTES>()
}

/// Compares expected and actual `state` values in constant time, rejecting empty strings.
#[must_use]
pub fn verify_state(expected: &str, actual: &str) -> bool {
    if expected.is_empty() || actual.is_empty() {
        return false;
    }
    constant_time_eq_str(expected, actual)
}

/// Compares expected and actual OIDC `nonce` values in constant time, rejecting empty strings.
#[must_use]
pub fn verify_nonce(expected: &str, actual: &str) -> bool {
    if expected.is_empty() || actual.is_empty() {
        return false;
    }
    constant_time_eq_str(expected, actual)
}

/// Validates a redirect URI using the same rules as
/// `packages/federation/oidc.ts:isValidFederationRedirectUri`.
#[must_use]
pub fn is_valid_redirect_uri(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_REDIRECT_URI_LENGTH {
        return false;
    }
    if has_ws_or_control(raw) || raw.contains('#') || raw.contains('*') {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => is_loopback_host(host),
        _ => false,
    }
}

/// Builds a validated OAuth 2.0 / OIDC PKCE `S256` authorization URL.
pub fn build_authorize_url(params: &AuthorizeUrlParams<'_>) -> Result<String, PkceError> {
    build_authorize_url_inner(params, true)
}

pub(crate) fn build_authorize_url_inner(
    params: &AuthorizeUrlParams<'_>,
    validate_redirect_uri: bool,
) -> Result<String, PkceError> {
    if params.authorization_endpoint.is_empty()
        || has_ws_or_control(params.authorization_endpoint)
        || params.authorization_endpoint.contains('#')
    {
        return Err(PkceError::InvalidAuthorizeEndpoint);
    }
    let mut url = Url::parse(params.authorization_endpoint)
        .map_err(|_| PkceError::InvalidAuthorizeEndpoint)?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(PkceError::InvalidAuthorizeEndpoint);
    }
    let Some(host) = url.host_str() else {
        return Err(PkceError::InvalidAuthorizeEndpoint);
    };
    let endpoint_allowed = match url.scheme() {
        "https" => !host.is_empty(),
        "http" => params.allow_http_loopback && is_loopback_host(host),
        _ => false,
    };
    if !endpoint_allowed {
        return Err(PkceError::InvalidAuthorizeEndpoint);
    }

    if params.client_id.is_empty()
        || params.client_id.len() > MAX_CLIENT_ID_LENGTH
        || has_ws_or_control(params.client_id)
    {
        return Err(PkceError::InvalidClientId);
    }
    if validate_redirect_uri && !is_valid_redirect_uri(params.redirect_uri) {
        return Err(PkceError::InvalidRedirectUri);
    }
    if params.scopes.is_empty()
        || params.scopes.len() > MAX_SCOPES
        || !params.scopes.iter().all(|s| is_valid_scope_token(s))
    {
        return Err(PkceError::InvalidScope);
    }
    if !is_valid_code_challenge(params.code_challenge) {
        return Err(PkceError::InvalidCodeChallenge);
    }
    if params.state.is_empty()
        || params.state.len() > MAX_STATE_LENGTH
        || has_ascii_control(params.state)
    {
        return Err(PkceError::InvalidState);
    }
    if let Some(nonce) = params.nonce
        && (nonce.is_empty() || nonce.len() > MAX_NONCE_LENGTH || has_ascii_control(nonce))
    {
        return Err(PkceError::InvalidNonce);
    }
    for (key, _) in url.query_pairs() {
        if RESERVED_AUTHORIZE_PARAMS.contains(&key.as_ref()) {
            return Err(PkceError::ReservedQueryParam);
        }
    }
    for (key, _) in params.extra_params {
        if RESERVED_AUTHORIZE_PARAMS.contains(key) {
            return Err(PkceError::ReservedQueryParam);
        }
    }

    let scope_value = params.scopes.join(" ");
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", params.client_id);
        query.append_pair("redirect_uri", params.redirect_uri);
        query.append_pair("scope", &scope_value);
        query.append_pair("code_challenge", params.code_challenge);
        query.append_pair("code_challenge_method", PKCE_CHALLENGE_METHOD_S256);
        query.append_pair("state", params.state);
        if let Some(nonce) = params.nonce {
            query.append_pair("nonce", nonce);
        }
        for (key, value) in params.extra_params {
            query.append_pair(key, value);
        }
    }

    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 Appendix B test vector.
    const RFC7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn matches_rfc7636_s256_vector() {
        let challenge = derive_s256_challenge(RFC7636_VERIFIER).unwrap();
        assert_eq!(challenge, RFC7636_CHALLENGE);
        assert!(verify_pkce_s256(RFC7636_VERIFIER, RFC7636_CHALLENGE));
        assert!(!verify_pkce_s256(RFC7636_VERIFIER, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"));
    }

    #[test]
    fn generates_unique_zeroized_pkce_state_and_nonce() {
        let a = AuthorizationSession::generate().unwrap();
        let b = AuthorizationSession::generate().unwrap();
        assert_eq!(a.code_verifier().len(), 43);
        assert_eq!(a.code_challenge().len(), 43);
        assert_eq!(a.state().len(), 43);
        assert_eq!(a.nonce().len(), 43);
        assert_ne!(a.code_verifier(), b.code_verifier());
        assert_ne!(a.state(), b.state());
        assert_ne!(a.nonce(), b.nonce());
        assert!(verify_pkce_s256(a.code_verifier(), a.code_challenge()));
        assert!(a.verify_state(a.state()));
        assert!(!a.verify_state(b.state()));

        let dbg = format!("{a:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(a.code_verifier()));
        assert!(!dbg.contains(a.state()));
        assert!(!dbg.contains(a.nonce()));
    }

    #[test]
    fn rejects_malformed_pkce_and_empty_state_or_nonce() {
        assert_eq!(derive_s256_challenge("too-short"), Err(PkceError::InvalidCodeVerifier));
        assert!(!verify_pkce_s256("too-short", RFC7636_CHALLENGE));
        assert!(!verify_pkce_s256(RFC7636_VERIFIER, "bad"));
        assert!(!verify_state("", ""));
        assert!(!verify_state("abc", ""));
        assert!(!verify_state("", "abc"));
        assert!(!verify_nonce("", "abc"));
        assert!(verify_nonce("nonce-123", "nonce-123"));
        assert!(!verify_nonce("nonce-123", "nonce-124"));
    }

    #[test]
    fn validates_redirect_uris_strictly() {
        assert!(is_valid_redirect_uri("https://app.example.org/callback"));
        assert!(is_valid_redirect_uri("http://127.0.0.1:49152/callback"));
        assert!(is_valid_redirect_uri("http://[::1]:49152/callback"));
        assert!(is_valid_redirect_uri("http://localhost:8080/callback"));

        assert!(!is_valid_redirect_uri("http://app.example.org/callback"));
        assert!(!is_valid_redirect_uri("javascript:alert(1)"));
        assert!(!is_valid_redirect_uri("https://app.example.org/callback#frag"));
        assert!(!is_valid_redirect_uri("https://user:pass@app.example.org/callback"));
        assert!(!is_valid_redirect_uri("https://app.example.org/*"));
        assert!(!is_valid_redirect_uri("https://app.example.org/callback with space"));
    }

    #[test]
    fn builds_authorize_url_and_rejects_unsafe_inputs() {
        let built = build_authorize_url(&AuthorizeUrlParams {
            authorization_endpoint: "https://auth.example.org/api/federation/authorize",
            client_id: "desktop-app",
            redirect_uri: "http://127.0.0.1:51234/callback",
            scopes: &["openid", "profile", "email"],
            code_challenge: RFC7636_CHALLENGE,
            state: "state-token-123",
            nonce: Some("nonce-token-456"),
            extra_params: &[("prompt", "consent")],
            allow_http_loopback: false,
        })
        .unwrap();

        let parsed = Url::parse(&built).unwrap();
        let map: std::collections::HashMap<_, _> = parsed.query_pairs().collect();
        assert_eq!(map.get("response_type").map(AsRef::as_ref), Some("code"));
        assert_eq!(map.get("client_id").map(AsRef::as_ref), Some("desktop-app"));
        assert_eq!(
            map.get("redirect_uri").map(AsRef::as_ref),
            Some("http://127.0.0.1:51234/callback")
        );
        assert_eq!(map.get("scope").map(AsRef::as_ref), Some("openid profile email"));
        assert_eq!(map.get("code_challenge").map(AsRef::as_ref), Some(RFC7636_CHALLENGE));
        assert_eq!(map.get("code_challenge_method").map(AsRef::as_ref), Some("S256"));
        assert_eq!(map.get("state").map(AsRef::as_ref), Some("state-token-123"));
        assert_eq!(map.get("nonce").map(AsRef::as_ref), Some("nonce-token-456"));
        assert_eq!(map.get("prompt").map(AsRef::as_ref), Some("consent"));

        // Non-HTTPS authorize endpoint rejected when allow_http_loopback is false.
        let err_http = build_authorize_url(&AuthorizeUrlParams {
            authorization_endpoint: "http://127.0.0.1:8787/authorize",
            client_id: "desktop-app",
            redirect_uri: "http://127.0.0.1:51234/callback",
            scopes: &["openid"],
            code_challenge: RFC7636_CHALLENGE,
            state: "state-token-123",
            nonce: None,
            extra_params: &[],
            allow_http_loopback: false,
        });
        assert_eq!(err_http, Err(PkceError::InvalidAuthorizeEndpoint));

        // Loopback HTTP allowed when explicitly enabled for local dev / tests.
        assert!(
            build_authorize_url(&AuthorizeUrlParams {
                authorization_endpoint: "http://127.0.0.1:8787/authorize",
                client_id: "desktop-app",
                redirect_uri: "http://127.0.0.1:51234/callback",
                scopes: &["openid"],
                code_challenge: RFC7636_CHALLENGE,
                state: "state-token-123",
                nonce: None,
                extra_params: &[],
                allow_http_loopback: true,
            })
            .is_ok()
        );

        // Overriding reserved OAuth query parameters is rejected.
        let err_reserved = build_authorize_url(&AuthorizeUrlParams {
            authorization_endpoint: "https://auth.example.org/authorize",
            client_id: "desktop-app",
            redirect_uri: "http://127.0.0.1:51234/callback",
            scopes: &["openid"],
            code_challenge: RFC7636_CHALLENGE,
            state: "state-token-123",
            nonce: None,
            extra_params: &[("code_challenge_method", "plain")],
            allow_http_loopback: false,
        });
        assert_eq!(err_reserved, Err(PkceError::ReservedQueryParam));

        // Reserved OAuth query parameters already on authorization_endpoint are rejected.
        let err_endpoint_reserved = build_authorize_url(&AuthorizeUrlParams {
            authorization_endpoint: "https://auth.example.org/authorize?code_challenge_method=plain",
            client_id: "desktop-app",
            redirect_uri: "http://127.0.0.1:51234/callback",
            scopes: &["openid"],
            code_challenge: RFC7636_CHALLENGE,
            state: "state-token-123",
            nonce: None,
            extra_params: &[],
            allow_http_loopback: false,
        });
        assert_eq!(err_endpoint_reserved, Err(PkceError::ReservedQueryParam));
    }
}
