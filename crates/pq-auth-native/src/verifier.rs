//! Pure-Rust FIPS 204 `ML-DSA-65` verifier for `v2` assertions
//! (`<ver>.<kid>.<payload>.<sig>`) and `ML-DSA-65` OIDC ID tokens.
//!
//! Wire-compatible with `packages/core/pq-crypto.ts`,
//! `packages/federation/assertions.ts`, `packages/federation/oidc.ts`, and
//! `packages/federation/jwks.ts`. Cryptographic signature verification always
//! executes before decoding or parsing payload JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use serde_json::Value;

use crate::pkce::verify_nonce;
use crate::{decode_base64url_canonical, encode_base64url};

/// Encoded FIPS 204 `ML-DSA-65` public key size in bytes.
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;

/// Encoded FIPS 204 `ML-DSA-65` signature size in bytes.
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

/// Version prefix for post-quantum `ML-DSA-65` assertions.
pub const TOKEN_VERSION_V2: &str = "v2";

/// Default maximum serialized token size in bytes.
pub const DEFAULT_MAX_TOKEN_BYTES: usize = 16_384;

/// Default clock skew tolerance in seconds.
pub const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 30;

/// Default maximum accepted token lifetime (`exp - iat`) in seconds.
pub const DEFAULT_MAX_LIFETIME_SECONDS: i64 = 3_600;

/// Maximum number of keys accepted in a JWKS document.
pub const MAX_JWKS_KEYS: usize = 32;

/// Maximum serialized JWKS document size in bytes.
pub const MAX_JWKS_BYTES: usize = 128 * 1024;

const MAX_IDENTIFIER_LENGTH: usize = 256;
const MAX_AUDIENCE_ITEMS: usize = 16;
const MAX_DISPLAY_NAME_LENGTH: usize = 160;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE_LENGTH: usize = 64;
const MAX_KID_LENGTH: usize = 64;

const DANGEROUS_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

/// Errors returned during key parsing, JWKS loading, or token verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Public key bytes or encoding are invalid for `ML-DSA-65`.
    InvalidPublicKey,
    /// Key ID does not match `^[A-Za-z0-9_-]{1,64}$`.
    InvalidKid,
    /// JWKS or JWK JSON is malformed, oversized, or contains disallowed fields.
    InvalidJwks,
    /// A duplicate `kid` was encountered.
    DuplicateKid,
    /// Token exceeds `max_token_bytes`.
    TokenTooLarge,
    /// Token structure, header, or base64url encoding is invalid.
    MalformedToken,
    /// Token version is unsupported (only `v2` is accepted).
    UnsupportedVersion,
    /// OIDC ID token `alg` is unsupported (only `ML-DSA-65` is accepted).
    UnsupportedAlg,
    /// Key ID is not present in the verification keyring.
    UnknownKid,
    /// `ML-DSA-65` signature verification failed.
    InvalidSignature,
    /// Payload base64url or UTF-8 JSON is invalid or contains dangerous keys.
    InvalidPayload,
    /// Required claims are missing or have wrong types.
    MissingClaims,
    /// One or more claims fail format or semantic validation.
    InvalidClaims,
    /// Token has expired (`exp <= now - skew`).
    TokenExpired,
    /// Assertion `iat` is in the future (`iat > now + skew`).
    TokenFromFuture,
    /// OIDC ID token `iat` or `nbf` is in the future.
    TokenNotYetValid,
    /// Token lifetime (`exp - iat`) exceeds `max_lifetime_seconds`.
    LifetimeExceeded,
    /// Token `iss` does not match `expected_iss`.
    IssuerMismatch,
    /// Token `aud` does not match `expected_aud`.
    AudienceMismatch,
    /// Assertion `sub` does not match `expected_sub`.
    SubjectMismatch,
    /// Multi-audience OIDC ID token `azp` does not match `expected_aud`.
    AzpMismatch,
    /// OIDC ID token `nonce` is missing or does not match `expected_nonce`.
    NonceMismatch,
    /// Required verified-email claim is false or missing.
    EmailNotVerified,
    /// Assertion lacks one or more required scopes.
    InsufficientScope,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidPublicKey => "invalid ML-DSA-65 public key",
            Self::InvalidKid => "invalid key id",
            Self::InvalidJwks => "invalid JWKS document",
            Self::DuplicateKid => "duplicate key id",
            Self::TokenTooLarge => "token exceeds maximum allowed size",
            Self::MalformedToken => "malformed token",
            Self::UnsupportedVersion => "unsupported token version",
            Self::UnsupportedAlg => "unsupported signing algorithm",
            Self::UnknownKid => "unknown signing key id",
            Self::InvalidSignature => "invalid ML-DSA-65 signature",
            Self::InvalidPayload => "invalid token payload",
            Self::MissingClaims => "missing required token claims",
            Self::InvalidClaims => "invalid token claims",
            Self::TokenExpired => "token has expired",
            Self::TokenFromFuture => "token iat is in the future",
            Self::TokenNotYetValid => "token is not yet valid",
            Self::LifetimeExceeded => "token lifetime exceeds maximum allowed duration",
            Self::IssuerMismatch => "token issuer does not match",
            Self::AudienceMismatch => "token audience does not match",
            Self::SubjectMismatch => "token subject does not match",
            Self::AzpMismatch => "token azp does not match",
            Self::NonceMismatch => "token nonce does not match",
            Self::EmailNotVerified => "token email is not verified",
            Self::InsufficientScope => "token lacks required scope",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for VerifyError {}

/// A validated FIPS 204 `ML-DSA-65` public verification key.
#[derive(Clone, PartialEq)]
pub struct MlDsa65PublicKey {
    inner: VerifyingKey<MlDsa65>,
}

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65PublicKey").field("bytes", &ML_DSA_65_PUBLIC_KEY_BYTES).finish()
    }
}

impl MlDsa65PublicKey {
    /// Decodes a raw 1952-byte FIPS 204 `ML-DSA-65` public key.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
            return Err(VerifyError::InvalidPublicKey);
        }
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        Ok(Self { inner: VerifyingKey::<MlDsa65>::decode(&encoded) })
    }

    /// Decodes a canonical base64url-encoded 1952-byte `ML-DSA-65` public key.
    pub fn from_base64url(encoded: &str) -> Result<Self, VerifyError> {
        let bytes = decode_base64url_canonical(encoded).ok_or(VerifyError::InvalidPublicKey)?;
        Self::from_raw_bytes(&bytes)
    }

    /// Parses a single public-only `AKP` (`ML-DSA-65`) JWK JSON object.
    /// Rejects private fields (`priv`, `d`) and prototype-polluting keys.
    pub fn from_akp_jwk_json(json: &str) -> Result<(String, Self), VerifyError> {
        if json.len() > MAX_JWKS_BYTES {
            return Err(VerifyError::InvalidJwks);
        }
        let value: Value = serde_json::from_str(json).map_err(|_| VerifyError::InvalidJwks)?;
        if has_dangerous_keys(&value) {
            return Err(VerifyError::InvalidJwks);
        }
        let obj = value.as_object().ok_or(VerifyError::InvalidJwks)?;
        if obj.contains_key("priv") || obj.contains_key("d") {
            return Err(VerifyError::InvalidJwks);
        }
        if let Some(use_val) = obj.get("use")
            && use_val.as_str() != Some("sig")
        {
            return Err(VerifyError::InvalidJwks);
        }
        let kty = obj.get("kty").and_then(Value::as_str);
        let alg = obj.get("alg").and_then(Value::as_str);
        if kty != Some("AKP") || alg != Some("ML-DSA-65") {
            return Err(VerifyError::InvalidJwks);
        }
        let kid = obj.get("kid").and_then(Value::as_str).ok_or(VerifyError::InvalidKid)?;
        if !is_valid_kid(kid) {
            return Err(VerifyError::InvalidKid);
        }
        let pub_b64 =
            obj.get("pub").and_then(Value::as_str).ok_or(VerifyError::InvalidPublicKey)?;
        let key = Self::from_base64url(pub_b64)?;
        Ok((kid.to_owned(), key))
    }

    /// Encodes the public key as a 1952-byte FIPS 204 byte array.
    #[must_use]
    pub fn to_raw_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_BYTES] {
        let encoded = self.inner.encode();
        let mut out = [0u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        out.copy_from_slice(encoded.as_slice());
        out
    }

    /// Encodes the public key as canonical unpadded base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        encode_base64url(&self.to_raw_bytes())
    }

    /// Verifies a raw FIPS 204 pure `ML-DSA-65` signature (empty context) over `message`.
    pub fn verify_raw(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        if signature.len() != ML_DSA_65_SIGNATURE_BYTES {
            return Err(VerifyError::InvalidSignature);
        }
        let sig =
            Signature::<MlDsa65>::try_from(signature).map_err(|_| VerifyError::InvalidSignature)?;
        self.inner.verify(message, &sig).map_err(|_| VerifyError::InvalidSignature)
    }
}

/// Key-ID-indexed keyring of public `ML-DSA-65` verification keys.
#[derive(Debug, Clone, Default)]
pub struct MlDsa65Keyring {
    keys: BTreeMap<String, MlDsa65PublicKey>,
}

impl MlDsa65Keyring {
    /// Creates an empty keyring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a public key under `kid`. Returns `DuplicateKid` if `kid` is
    /// already mapped to a different key.
    pub fn insert(
        &mut self,
        kid: impl Into<String>,
        key: MlDsa65PublicKey,
    ) -> Result<(), VerifyError> {
        let kid = kid.into();
        if !is_valid_kid(&kid) {
            return Err(VerifyError::InvalidKid);
        }
        if let Some(existing) = self.keys.get(&kid) {
            if existing != &key {
                return Err(VerifyError::DuplicateKid);
            }
            return Ok(());
        }
        self.keys.insert(kid, key);
        Ok(())
    }

    /// Looks up a public key by `kid`.
    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&MlDsa65PublicKey> {
        self.keys.get(kid)
    }

    /// Returns the number of loaded `ML-DSA-65` verification keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when the keyring contains no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Iterates over loaded key IDs in deterministic sorted order.
    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Parses a JWKS document from UTF-8 JSON bytes, enforcing byte and key caps.
    pub fn from_jwks_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() > MAX_JWKS_BYTES {
            return Err(VerifyError::InvalidJwks);
        }
        let json = std::str::from_utf8(bytes).map_err(|_| VerifyError::InvalidJwks)?;
        Self::from_jwks_json(json)
    }

    /// Parses a JWKS document from a JSON string.
    ///
    /// Imports `AKP` / `ML-DSA-65` signing keys, rejects private key fields,
    /// rejects duplicate `kid`s across signing entries, skips non-signing keys,
    /// and cleanly ignores unsupported algorithms (such as `ES256` keys in a
    /// mixed federation JWKS).
    pub fn from_jwks_json(json: &str) -> Result<Self, VerifyError> {
        if json.len() > MAX_JWKS_BYTES {
            return Err(VerifyError::InvalidJwks);
        }
        let root: Value = serde_json::from_str(json).map_err(|_| VerifyError::InvalidJwks)?;
        if has_dangerous_keys(&root) {
            return Err(VerifyError::InvalidJwks);
        }
        let root_obj = root.as_object().ok_or(VerifyError::InvalidJwks)?;
        let raw_keys =
            root_obj.get("keys").and_then(Value::as_array).ok_or(VerifyError::InvalidJwks)?;
        if raw_keys.len() > MAX_JWKS_KEYS {
            return Err(VerifyError::InvalidJwks);
        }

        let mut keyring = Self::new();
        let mut seen_kids = BTreeSet::new();

        for item in raw_keys {
            let obj = item.as_object().ok_or(VerifyError::InvalidJwks)?;
            if let Some(use_val) = obj.get("use")
                && use_val.as_str() != Some("sig")
            {
                continue;
            }
            let kid = obj.get("kid").and_then(Value::as_str).ok_or(VerifyError::InvalidKid)?;
            if !is_valid_kid(kid) {
                return Err(VerifyError::InvalidKid);
            }
            if !seen_kids.insert(kid.to_owned()) {
                return Err(VerifyError::DuplicateKid);
            }

            let kty = obj.get("kty").and_then(Value::as_str);
            let alg = obj.get("alg").and_then(Value::as_str);
            if kty == Some("AKP") && alg == Some("ML-DSA-65") {
                if obj.contains_key("priv") || obj.contains_key("d") {
                    return Err(VerifyError::InvalidJwks);
                }
                let pub_b64 =
                    obj.get("pub").and_then(Value::as_str).ok_or(VerifyError::InvalidPublicKey)?;
                let key = MlDsa65PublicKey::from_base64url(pub_b64)?;
                keyring.insert(kid.to_owned(), key)?;
            }
        }

        Ok(keyring)
    }
}

/// Options controlling verification of a `v2` (`ML-DSA-65`) assertion.
#[derive(Debug, Clone, Copy)]
pub struct VerifyAssertionOptions<'a> {
    /// Expected `iss` claim.
    pub expected_iss: &'a str,
    /// Accepted `aud` values (assertion must match at least one).
    pub expected_aud: &'a [&'a str],
    /// Optional expected `sub` claim.
    pub expected_sub: Option<&'a str>,
    /// Required scopes that must all appear in `scopes`.
    pub expected_scopes: &'a [&'a str],
    /// Whether `emailVerified` must be `true` (default `true`).
    pub require_email_verified: bool,
    /// Override current Unix timestamp in seconds (uses system clock when `None`).
    pub now_seconds: Option<i64>,
    /// Clock skew allowance in seconds (default `30`).
    pub clock_skew_seconds: i64,
    /// Maximum token length in bytes (default `16_384`).
    pub max_token_bytes: usize,
    /// Maximum allowed `exp - iat` duration in seconds (default `3_600`).
    pub max_lifetime_seconds: i64,
}

impl<'a> VerifyAssertionOptions<'a> {
    /// Creates strict verification options with repository defaults.
    #[must_use]
    pub fn new(expected_iss: &'a str, expected_aud: &'a [&'a str]) -> Self {
        Self {
            expected_iss,
            expected_aud,
            expected_sub: None,
            expected_scopes: &[],
            require_email_verified: true,
            now_seconds: None,
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            max_lifetime_seconds: DEFAULT_MAX_LIFETIME_SECONDS,
        }
    }
}

/// Verified claims extracted from a `v2` (`ML-DSA-65`) member assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertionClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub email_verified: bool,
    pub iat: i64,
    pub exp: i64,
    pub jti: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub scopes: Vec<String>,
}

/// Result of a successfully verified `v2` (`ML-DSA-65`) assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub version: &'static str,
    pub algorithm: &'static str,
    pub kid: String,
    pub claims: VerifiedAssertionClaims,
}

/// Options controlling verification of an `ML-DSA-65` OIDC ID token.
#[derive(Debug, Clone, Copy)]
pub struct VerifyIdTokenOptions<'a> {
    /// Expected `iss` claim.
    pub expected_iss: &'a str,
    /// Expected `aud` client identifier.
    pub expected_aud: &'a str,
    /// Optional expected `nonce` claim (verified in constant time).
    pub expected_nonce: Option<&'a str>,
    /// Whether `email_verified` must be `true` (default `true`).
    pub require_email_verified: bool,
    /// Override current Unix timestamp in seconds (uses system clock when `None`).
    pub now_seconds: Option<i64>,
    /// Clock skew allowance in seconds (default `30`).
    pub clock_skew_seconds: i64,
    /// Maximum token length in bytes (default `16_384`).
    pub max_token_bytes: usize,
    /// Maximum allowed `exp - iat` duration in seconds (default `3_600`).
    pub max_lifetime_seconds: i64,
}

impl<'a> VerifyIdTokenOptions<'a> {
    /// Creates strict verification options with repository defaults.
    #[must_use]
    pub fn new(expected_iss: &'a str, expected_aud: &'a str) -> Self {
        Self {
            expected_iss,
            expected_aud,
            expected_nonce: None,
            require_email_verified: true,
            now_seconds: None,
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            max_lifetime_seconds: DEFAULT_MAX_LIFETIME_SECONDS,
        }
    }
}

/// Verified claims extracted from an `ML-DSA-65` OIDC ID token.
#[derive(Debug, Clone, PartialEq)]
pub struct OidcIdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub iat: f64,
    pub exp: f64,
    pub auth_time: Option<i64>,
    pub nbf: Option<f64>,
    pub azp: Option<String>,
    pub nonce: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
}

/// Result of a successfully verified `ML-DSA-65` OIDC ID token.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedIdToken {
    pub alg: &'static str,
    pub kid: String,
    pub claims: OidcIdTokenClaims,
}

fn current_unix_seconds() -> Result<i64, VerifyError> {
    let dur =
        SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| VerifyError::InvalidClaims)?;
    i64::try_from(dur.as_secs()).map_err(|_| VerifyError::InvalidClaims)
}

fn is_valid_kid(kid: &str) -> bool {
    (1..=MAX_KID_LENGTH).contains(&kid.len())
        && kid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn has_ws_or_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f) || s.chars().any(char::is_whitespace)
}

fn is_valid_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.encode_utf16().count() <= MAX_IDENTIFIER_LENGTH
        && s.trim() == s
        && !has_ws_or_control(s)
}

fn is_valid_scope_token(s: &str) -> bool {
    (1..=MAX_SCOPE_LENGTH).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

fn has_dangerous_keys(root: &Value) -> bool {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        match current {
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (key, val) in map {
                    if DANGEROUS_KEYS.contains(&key.as_str()) {
                        return true;
                    }
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
    false
}

fn parse_audience_assertion(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(s) if is_valid_identifier(s) => Some(vec![s.clone()]),
        Value::Array(items) if !items.is_empty() && items.len() <= MAX_AUDIENCE_ITEMS => {
            let mut seen = BTreeSet::new();
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str()?;
                if !is_valid_identifier(s) {
                    return None;
                }
                if seen.insert(s) {
                    out.push(s.to_owned());
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn parse_audience_oidc(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(s) if !s.is_empty() => Some(vec![s.clone()]),
        Value::Array(items) if !items.is_empty() => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str()?;
                if s.is_empty() {
                    return None;
                }
                out.push(s.to_owned());
            }
            Some(out)
        }
        _ => None,
    }
}

fn parse_scopes(value: &Value) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if items.len() > MAX_SCOPES {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item.as_str()?;
        if !is_valid_scope_token(s) {
            return None;
        }
        if seen.insert(s) {
            out.push(s.to_owned());
        }
    }
    Some(out)
}

fn parse_payload_object(payload_b64: &str) -> Result<serde_json::Map<String, Value>, VerifyError> {
    let payload_bytes =
        decode_base64url_canonical(payload_b64).ok_or(VerifyError::InvalidPayload)?;
    let payload_str =
        std::str::from_utf8(&payload_bytes).map_err(|_| VerifyError::InvalidPayload)?;
    let parsed: Value =
        serde_json::from_str(payload_str).map_err(|_| VerifyError::InvalidPayload)?;
    if has_dangerous_keys(&parsed) {
        return Err(VerifyError::InvalidPayload);
    }
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(VerifyError::InvalidPayload),
    }
}

fn validate_lifetime_and_window(
    iat: i64,
    exp: i64,
    now: i64,
    skew: i64,
    max_lifetime: i64,
    future_err: VerifyError,
) -> Result<(), VerifyError> {
    if exp < iat {
        return Err(VerifyError::InvalidPayload);
    }
    let lifetime = exp.checked_sub(iat).ok_or(VerifyError::LifetimeExceeded)?;
    if lifetime > max_lifetime {
        return Err(VerifyError::LifetimeExceeded);
    }
    let expired_cutoff = now.saturating_sub(skew);
    if exp <= expired_cutoff {
        return Err(VerifyError::TokenExpired);
    }
    let future_cutoff = now.saturating_add(skew);
    if iat > future_cutoff {
        return Err(future_err);
    }
    Ok(())
}

/// Verifies a `v2` (`ML-DSA-65`) verified-member assertion matching
/// `packages/core/pq-crypto.ts` and `packages/federation/assertions.ts`.
///
/// The `ML-DSA-65` signature is verified before decoding or parsing the payload.
pub fn verify_v2_assertion(
    token: &str,
    keyring: &MlDsa65Keyring,
    options: &VerifyAssertionOptions<'_>,
) -> Result<VerifiedAssertion, VerifyError> {
    if !is_valid_identifier(options.expected_iss) {
        return Err(VerifyError::IssuerMismatch);
    }
    if options.expected_aud.is_empty()
        || !options.expected_aud.iter().all(|a| is_valid_identifier(a))
    {
        return Err(VerifyError::AudienceMismatch);
    }
    if token.is_empty() {
        return Err(VerifyError::MalformedToken);
    }
    if token.len() > options.max_token_bytes {
        return Err(VerifyError::TokenTooLarge);
    }

    let mut parts = token.split('.');
    let (Some(version), Some(kid), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::MalformedToken);
    };
    if !is_valid_kid(kid) || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(VerifyError::MalformedToken);
    }
    let sig_bytes = decode_base64url_canonical(sig_b64).ok_or(VerifyError::MalformedToken)?;

    if version != TOKEN_VERSION_V2 {
        return Err(VerifyError::UnsupportedVersion);
    }
    let key = keyring.get(kid).ok_or(VerifyError::UnknownKid)?;

    // Verify cryptographic signature BEFORE decoding or parsing payload JSON.
    let signing_input = format!("{version}.{kid}.{payload_b64}");
    key.verify_raw(signing_input.as_bytes(), &sig_bytes)?;

    let payload = parse_payload_object(payload_b64)?;

    let iat = payload.get("iat").and_then(Value::as_i64).ok_or(VerifyError::MissingClaims)?;
    let exp = payload.get("exp").and_then(Value::as_i64).ok_or(VerifyError::MissingClaims)?;
    let now = match options.now_seconds {
        Some(n) => n,
        None => current_unix_seconds()?,
    };
    validate_lifetime_and_window(
        iat,
        exp,
        now,
        options.clock_skew_seconds,
        options.max_lifetime_seconds,
        VerifyError::TokenFromFuture,
    )?;

    if payload.get("iss").and_then(Value::as_str) != Some(options.expected_iss) {
        return Err(VerifyError::IssuerMismatch);
    }

    let aud = payload
        .get("aud")
        .and_then(parse_audience_assertion)
        .ok_or(VerifyError::AudienceMismatch)?;
    if !aud.iter().any(|a| options.expected_aud.contains(&a.as_str())) {
        return Err(VerifyError::AudienceMismatch);
    }

    let sub = payload.get("sub").and_then(Value::as_str).ok_or(VerifyError::InvalidClaims)?;
    if !is_valid_identifier(sub) {
        return Err(VerifyError::InvalidClaims);
    }
    if let Some(expected_sub) = options.expected_sub
        && sub != expected_sub
    {
        return Err(VerifyError::SubjectMismatch);
    }

    let email_verified =
        payload.get("emailVerified").and_then(Value::as_bool).ok_or(VerifyError::InvalidClaims)?;
    if options.require_email_verified && !email_verified {
        return Err(VerifyError::EmailNotVerified);
    }

    let jti = match payload.get("jti") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or(VerifyError::InvalidClaims)?;
            if !is_valid_identifier(s) {
                return Err(VerifyError::InvalidClaims);
            }
            Some(s.to_owned())
        }
    };

    let email = match payload.get("email") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or(VerifyError::InvalidClaims)?;
            if !is_valid_identifier(s) {
                return Err(VerifyError::InvalidClaims);
            }
            Some(s.to_owned())
        }
    };

    let display_name = match payload.get("displayName") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or(VerifyError::InvalidClaims)?;
            if s.is_empty()
                || s.encode_utf16().count() > MAX_DISPLAY_NAME_LENGTH
                || has_ascii_control(s)
            {
                return Err(VerifyError::InvalidClaims);
            }
            Some(s.to_owned())
        }
    };

    let scopes = match payload.get("scopes") {
        None => Vec::new(),
        Some(v) => parse_scopes(v).ok_or(VerifyError::InvalidClaims)?,
    };

    if !options.expected_scopes.is_empty()
        && !options.expected_scopes.iter().all(|req| scopes.iter().any(|g| g == req))
    {
        return Err(VerifyError::InsufficientScope);
    }

    Ok(VerifiedAssertion {
        version: TOKEN_VERSION_V2,
        algorithm: crate::SIGNING_ALGORITHM,
        kid: kid.to_owned(),
        claims: VerifiedAssertionClaims {
            sub: sub.to_owned(),
            iss: options.expected_iss.to_owned(),
            aud,
            email_verified,
            iat,
            exp,
            jti,
            email,
            display_name,
            scopes,
        },
    })
}

fn parse_numeric_date(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite())
}

fn validate_oidc_lifetime_and_window(
    iat: f64,
    exp: f64,
    now: f64,
    skew: f64,
    max_lifetime: f64,
) -> Result<(), VerifyError> {
    if exp < iat {
        return Err(VerifyError::InvalidPayload);
    }
    let lifetime = exp - iat;
    if !lifetime.is_finite() || lifetime > max_lifetime {
        return Err(VerifyError::LifetimeExceeded);
    }
    if exp <= now - skew {
        return Err(VerifyError::TokenExpired);
    }
    if iat > now + skew {
        return Err(VerifyError::TokenNotYetValid);
    }
    Ok(())
}

/// Verifies an `ML-DSA-65` OIDC ID token matching `packages/federation/oidc.ts`.
///
/// Rejects classical and `none` algorithms (`UnsupportedAlg`) and verifies the
/// `ML-DSA-65` signature before decoding or parsing the payload.
pub fn verify_oidc_id_token(
    id_token: &str,
    keyring: &MlDsa65Keyring,
    options: &VerifyIdTokenOptions<'_>,
) -> Result<VerifiedIdToken, VerifyError> {
    if id_token.is_empty() {
        return Err(VerifyError::MalformedToken);
    }
    if id_token.len() > options.max_token_bytes {
        return Err(VerifyError::TokenTooLarge);
    }

    let mut parts = id_token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::MalformedToken);
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(VerifyError::MalformedToken);
    }

    let header_bytes = decode_base64url_canonical(header_b64).ok_or(VerifyError::MalformedToken)?;
    let sig_bytes = decode_base64url_canonical(sig_b64).ok_or(VerifyError::MalformedToken)?;
    let header_str = std::str::from_utf8(&header_bytes).map_err(|_| VerifyError::MalformedToken)?;
    let header_val: Value =
        serde_json::from_str(header_str).map_err(|_| VerifyError::MalformedToken)?;
    if has_dangerous_keys(&header_val) {
        return Err(VerifyError::MalformedToken);
    }
    let header = header_val.as_object().ok_or(VerifyError::MalformedToken)?;

    if header.get("alg").and_then(Value::as_str) != Some(crate::SIGNING_ALGORITHM) {
        return Err(VerifyError::UnsupportedAlg);
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or(VerifyError::MalformedToken)?;
    if !is_valid_kid(kid) {
        return Err(VerifyError::MalformedToken);
    }
    let key = keyring.get(kid).ok_or(VerifyError::UnknownKid)?;

    // Verify cryptographic signature BEFORE decoding or parsing payload JSON.
    let signing_input = format!("{header_b64}.{payload_b64}");
    key.verify_raw(signing_input.as_bytes(), &sig_bytes)?;

    let payload = parse_payload_object(payload_b64)?;

    let iat = payload.get("iat").and_then(parse_numeric_date).ok_or(VerifyError::MissingClaims)?;
    let exp = payload.get("exp").and_then(parse_numeric_date).ok_or(VerifyError::MissingClaims)?;
    let sub = payload.get("sub").and_then(Value::as_str).ok_or(VerifyError::MissingClaims)?;
    if sub.is_empty() {
        return Err(VerifyError::MissingClaims);
    }

    let now = match options.now_seconds {
        Some(n) => n as f64,
        None => current_unix_seconds()? as f64,
    };
    let skew = options.clock_skew_seconds as f64;
    validate_oidc_lifetime_and_window(iat, exp, now, skew, options.max_lifetime_seconds as f64)?;

    let nbf = match payload.get("nbf") {
        None => None,
        Some(v) => {
            let n = parse_numeric_date(v).ok_or(VerifyError::TokenNotYetValid)?;
            if n > now + skew {
                return Err(VerifyError::TokenNotYetValid);
            }
            Some(n)
        }
    };

    if payload.get("iss").and_then(Value::as_str) != Some(options.expected_iss) {
        return Err(VerifyError::IssuerMismatch);
    }

    let aud =
        payload.get("aud").and_then(parse_audience_oidc).ok_or(VerifyError::AudienceMismatch)?;
    if !aud.iter().any(|a| a == options.expected_aud) {
        return Err(VerifyError::AudienceMismatch);
    }

    let azp = match payload.get("azp") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or(VerifyError::AzpMismatch)?;
            Some(s.to_owned())
        }
    };
    if aud.len() > 1
        && let Some(ref azp_val) = azp
        && azp_val != options.expected_aud
    {
        return Err(VerifyError::AzpMismatch);
    }

    let nonce = match payload.get("nonce") {
        None => None,
        Some(v) => Some(v.as_str().ok_or(VerifyError::NonceMismatch)?.to_owned()),
    };
    if let Some(expected_nonce) = options.expected_nonce {
        let Some(ref actual_nonce) = nonce else {
            return Err(VerifyError::NonceMismatch);
        };
        if !verify_nonce(expected_nonce, actual_nonce) {
            return Err(VerifyError::NonceMismatch);
        }
    }

    let email_verified = payload.get("email_verified").and_then(Value::as_bool);
    if options.require_email_verified && email_verified != Some(true) {
        return Err(VerifyError::EmailNotVerified);
    }

    let auth_time = payload.get("auth_time").and_then(Value::as_i64);
    let email = payload.get("email").and_then(Value::as_str).map(ToOwned::to_owned);
    let name = payload.get("name").and_then(Value::as_str).map(ToOwned::to_owned);

    Ok(VerifiedIdToken {
        alg: crate::SIGNING_ALGORITHM,
        kid: kid.to_owned(),
        claims: OidcIdTokenClaims {
            iss: options.expected_iss.to_owned(),
            sub: sub.to_owned(),
            aud,
            iat,
            exp,
            auth_time,
            nbf,
            azp,
            nonce,
            email,
            email_verified,
            name,
        },
    })
}

#[cfg(test)]
mod tests {
    use ml_dsa::{Keypair, Seed, Signer, SigningKey};
    use serde_json::json;

    use super::*;

    const ISSUER: &str = "https://auth.example.org";
    const AUD: &str = "https://companion.example.org";
    const NOW: i64 = 1_766_700_000;
    const KID: &str = "test-k1";

    fn test_keypair() -> (SigningKey<MlDsa65>, MlDsa65Keyring) {
        let seed = Seed::from([7u8; 32]);
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let pk_bytes = sk.verifying_key().encode();
        let pk = MlDsa65PublicKey::from_raw_bytes(pk_bytes.as_slice()).unwrap();
        let mut keyring = MlDsa65Keyring::new();
        keyring.insert(KID, pk).unwrap();
        (sk, keyring)
    }

    fn sign_v2(sk: &SigningKey<MlDsa65>, kid: &str, payload_bytes: &[u8]) -> String {
        let payload_b64 = encode_base64url(payload_bytes);
        let input = format!("v2.{kid}.{payload_b64}");
        let sig = sk.sign(input.as_bytes()).encode();
        format!("{input}.{}", encode_base64url(sig.as_slice()))
    }

    fn sign_jwt(sk: &SigningKey<MlDsa65>, header: &Value, payload_bytes: &[u8]) -> String {
        let header_b64 = encode_base64url(serde_json::to_vec(header).unwrap().as_slice());
        let payload_b64 = encode_base64url(payload_bytes);
        let input = format!("{header_b64}.{payload_b64}");
        let sig = sk.sign(input.as_bytes()).encode();
        format!("{input}.{}", encode_base64url(sig.as_slice()))
    }

    fn flip_sig_byte(token: &str) -> String {
        let mut parts: Vec<&str> = token.split('.').collect();
        let mut sig = decode_base64url_canonical(parts.last().unwrap()).unwrap();
        sig[10] ^= 0xff;
        let flipped = encode_base64url(&sig);
        parts.pop();
        format!("{}.{flipped}", parts.join("."))
    }

    #[test]
    fn verifies_valid_v2_assertion_and_rejects_mutations() {
        let (sk, keyring) = test_keypair();
        let payload = json!({
            "sub": "member_42",
            "iss": ISSUER,
            "aud": AUD,
            "emailVerified": true,
            "email": "member@example.org",
            "displayName": "Ada Lovelace",
            "scopes": ["openid", "profile", "email"],
            "jti": "jti_001",
            "iat": NOW,
            "exp": NOW + 300
        });
        let token = sign_v2(&sk, KID, serde_json::to_string(&payload).unwrap().as_bytes());
        let mut opts = VerifyAssertionOptions::new(ISSUER, &[AUD]);
        opts.now_seconds = Some(NOW + 10);
        opts.expected_sub = Some("member_42");
        opts.expected_scopes = &["openid", "email"];

        let verified = verify_v2_assertion(&token, &keyring, &opts).unwrap();
        assert_eq!(verified.version, "v2");
        assert_eq!(verified.algorithm, "ML-DSA-65");
        assert_eq!(verified.kid, KID);
        assert_eq!(verified.claims.sub, "member_42");
        assert_eq!(verified.claims.display_name.as_deref(), Some("Ada Lovelace"));

        // Forged signature rejected.
        assert_eq!(
            verify_v2_assertion(&flip_sig_byte(&token), &keyring, &opts),
            Err(VerifyError::InvalidSignature)
        );

        // Signature verified BEFORE JSON parsing: invalid JSON + bad sig => InvalidSignature.
        let bad_payload_b64 = encode_base64url(b"{not-valid-json");
        let parts: Vec<&str> = token.split('.').collect();
        let forged_bad_json = format!("v2.{KID}.{bad_payload_b64}.{}", parts[3]);
        assert_eq!(
            verify_v2_assertion(&forged_bad_json, &keyring, &opts),
            Err(VerifyError::InvalidSignature)
        );

        // Version downgrade rejected.
        let v1_token = format!("v1.{KID}.{}.{}", parts[2], parts[3]);
        assert_eq!(
            verify_v2_assertion(&v1_token, &keyring, &opts),
            Err(VerifyError::UnsupportedVersion)
        );

        // Unknown kid rejected.
        let unknown_kid =
            sign_v2(&sk, "other-k1", serde_json::to_string(&payload).unwrap().as_bytes());
        assert_eq!(
            verify_v2_assertion(&unknown_kid, &keyring, &opts),
            Err(VerifyError::UnknownKid)
        );

        // Oversized token rejected.
        opts.max_token_bytes = 128;
        assert_eq!(verify_v2_assertion(&token, &keyring, &opts), Err(VerifyError::TokenTooLarge));
    }

    #[test]
    fn enforces_assertion_claim_checks() {
        let (sk, keyring) = test_keypair();
        let mut opts = VerifyAssertionOptions::new(ISSUER, &[AUD]);
        opts.now_seconds = Some(NOW + 10);

        let expired = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": ISSUER, "aud": AUD, "emailVerified": true,
                "iat": NOW - 600, "exp": NOW - 100
            }))
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(verify_v2_assertion(&expired, &keyring, &opts), Err(VerifyError::TokenExpired));

        let future = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": ISSUER, "aud": AUD, "emailVerified": true,
                "iat": NOW + 300, "exp": NOW + 600
            }))
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(
            verify_v2_assertion(&future, &keyring, &opts),
            Err(VerifyError::TokenFromFuture)
        );

        let too_long = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": ISSUER, "aud": AUD, "emailVerified": true,
                "iat": NOW, "exp": NOW + 7200
            }))
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(
            verify_v2_assertion(&too_long, &keyring, &opts),
            Err(VerifyError::LifetimeExceeded)
        );

        let bad_iss = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": "https://evil.example.org", "aud": AUD, "emailVerified": true,
                "iat": NOW, "exp": NOW + 300
            }))
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(
            verify_v2_assertion(&bad_iss, &keyring, &opts),
            Err(VerifyError::IssuerMismatch)
        );

        let bad_aud = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": ISSUER, "aud": "https://other.example.org", "emailVerified": true,
                "iat": NOW, "exp": NOW + 300
            }))
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(
            verify_v2_assertion(&bad_aud, &keyring, &opts),
            Err(VerifyError::AudienceMismatch)
        );

        let unverified = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": ISSUER, "aud": AUD, "emailVerified": false,
                "iat": NOW, "exp": NOW + 300
            }))
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(
            verify_v2_assertion(&unverified, &keyring, &opts),
            Err(VerifyError::EmailNotVerified)
        );

        let proto = sign_v2(&sk, KID, br#"{"__proto__":{"admin":true},"iat":1,"exp":2}"#);
        assert_eq!(verify_v2_assertion(&proto, &keyring, &opts), Err(VerifyError::InvalidPayload));

        let bad_scope = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": "m1", "iss": ISSUER, "aud": AUD, "emailVerified": true,
                "scopes": ["openid"], "iat": NOW, "exp": NOW + 300
            }))
            .unwrap()
            .as_bytes(),
        );
        opts.expected_scopes = &["openid", "email"];
        assert_eq!(
            verify_v2_assertion(&bad_scope, &keyring, &opts),
            Err(VerifyError::InsufficientScope)
        );

        // Unicode displayName and identifier length parity (UTF-16 code units, not UTF-8 bytes).
        // 54 CJK characters = 162 UTF-8 bytes (> 160), 54 UTF-16 code units (<= 160).
        let cjk_name = "あ".repeat(54);
        assert!(cjk_name.len() > MAX_DISPLAY_NAME_LENGTH);
        assert!(cjk_name.encode_utf16().count() <= MAX_DISPLAY_NAME_LENGTH);
        let unicode_sub = format!("u_{}", "é".repeat(150));
        assert!(unicode_sub.len() > MAX_IDENTIFIER_LENGTH);
        assert!(unicode_sub.encode_utf16().count() <= MAX_IDENTIFIER_LENGTH);
        let unicode_ok = sign_v2(
            &sk,
            KID,
            serde_json::to_string(&json!({
                "sub": unicode_sub, "iss": ISSUER, "aud": AUD, "emailVerified": true,
                "displayName": cjk_name, "iat": NOW, "exp": NOW + 300
            }))
            .unwrap()
            .as_bytes(),
        );
        let mut unicode_opts = VerifyAssertionOptions::new(ISSUER, &[AUD]);
        unicode_opts.now_seconds = Some(NOW + 10);
        let verified_unicode = verify_v2_assertion(&unicode_ok, &keyring, &unicode_opts).unwrap();
        assert_eq!(verified_unicode.claims.display_name.as_deref(), Some(cjk_name.as_str()));
        assert_eq!(verified_unicode.claims.sub, unicode_sub);
    }

    #[test]
    fn verifies_oidc_id_token_and_rejects_downgrades() {
        let (sk, keyring) = test_keypair();
        let header = json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": KID });
        let payload = json!({
            "iss": ISSUER,
            "sub": "member_99",
            "aud": ["desktop-client", "other-client"],
            "azp": "desktop-client",
            "nonce": "nonce-abc-123",
            "email": "member@example.org",
            "email_verified": true,
            "name": "Grace Hopper",
            "auth_time": NOW - 5,
            "nbf": NOW,
            "iat": NOW,
            "exp": NOW + 300
        });
        let id_token = sign_jwt(&sk, &header, serde_json::to_string(&payload).unwrap().as_bytes());
        let mut opts = VerifyIdTokenOptions::new(ISSUER, "desktop-client");
        opts.now_seconds = Some(NOW + 10);
        opts.expected_nonce = Some("nonce-abc-123");

        let verified = verify_oidc_id_token(&id_token, &keyring, &opts).unwrap();
        assert_eq!(verified.alg, "ML-DSA-65");
        assert_eq!(verified.claims.sub, "member_99");
        assert_eq!(verified.claims.nonce.as_deref(), Some("nonce-abc-123"));

        // Nonce mismatch and empty expected_nonce fail closed.
        let mut bad_nonce_opts = opts;
        bad_nonce_opts.expected_nonce = Some("nonce-wrong");
        assert_eq!(
            verify_oidc_id_token(&id_token, &keyring, &bad_nonce_opts),
            Err(VerifyError::NonceMismatch)
        );
        bad_nonce_opts.expected_nonce = Some("");
        assert_eq!(
            verify_oidc_id_token(&id_token, &keyring, &bad_nonce_opts),
            Err(VerifyError::NonceMismatch)
        );

        // Multi-aud azp mismatch.
        let mut bad_azp_opts = opts;
        bad_azp_opts.expected_aud = "other-client";
        assert_eq!(
            verify_oidc_id_token(&id_token, &keyring, &bad_azp_opts),
            Err(VerifyError::AzpMismatch)
        );

        // Signature verified BEFORE JSON parsing.
        let parts: Vec<&str> = id_token.split('.').collect();
        let bad_payload = encode_base64url(b"{broken-json");
        let bad_json_tok = format!("{}.{bad_payload}.{}", parts[0], parts[2]);
        assert_eq!(
            verify_oidc_id_token(&bad_json_tok, &keyring, &opts),
            Err(VerifyError::InvalidSignature)
        );

        // Unsupported algorithms rejected.
        for alg in ["none", "ES256", "RS256", "HS256"] {
            let tok = sign_jwt(
                &sk,
                &json!({ "alg": alg, "typ": "JWT", "kid": KID }),
                serde_json::to_string(&payload).unwrap().as_bytes(),
            );
            assert_eq!(
                verify_oidc_id_token(&tok, &keyring, &opts),
                Err(VerifyError::UnsupportedAlg)
            );
        }

        // nbf in future rejected.
        let future_nbf = sign_jwt(
            &sk,
            &header,
            serde_json::to_string(&json!({
                "iss": ISSUER, "sub": "m1", "aud": "desktop-client",
                "email_verified": true, "iat": NOW, "nbf": NOW + 120, "exp": NOW + 300
            }))
            .unwrap()
            .as_bytes(),
        );
        let mut nbf_opts = VerifyIdTokenOptions::new(ISSUER, "desktop-client");
        nbf_opts.now_seconds = Some(NOW + 10);
        assert_eq!(
            verify_oidc_id_token(&future_nbf, &keyring, &nbf_opts),
            Err(VerifyError::TokenNotYetValid)
        );

        // Fractional NumericDate timestamps emitted by signFederationIdToken are accepted.
        let fractional_exp = (NOW as f64) + 300.5;
        let fractional_nbf = (NOW as f64) + 0.25;
        let fractional_tok = sign_jwt(
            &sk,
            &header,
            serde_json::to_string(&json!({
                "iss": ISSUER, "sub": "m1", "aud": "desktop-client",
                "email_verified": true, "iat": NOW, "nbf": fractional_nbf, "exp": fractional_exp
            }))
            .unwrap()
            .as_bytes(),
        );
        let verified_frac = verify_oidc_id_token(&fractional_tok, &keyring, &nbf_opts).unwrap();
        assert_eq!(verified_frac.claims.exp, fractional_exp);
        assert_eq!(verified_frac.claims.nbf, Some(fractional_nbf));

        // Fractional exp just past window still expires accurately.
        let mut frac_expired = nbf_opts;
        frac_expired.clock_skew_seconds = 0;
        frac_expired.now_seconds = Some(NOW + 301);
        assert_eq!(
            verify_oidc_id_token(&fractional_tok, &keyring, &frac_expired),
            Err(VerifyError::TokenExpired)
        );
    }

    #[test]
    fn parses_mixed_jwks_and_rejects_private_or_duplicate_entries() {
        let (sk, _) = test_keypair();
        let pub_b64 = encode_base64url(sk.verifying_key().encode().as_slice());

        let jwks = json!({
            "keys": [
                { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "pq-1", "pub": pub_b64 },
                { "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "ec-1", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
                { "kty": "AKP", "alg": "ML-DSA-65", "use": "enc", "kid": "enc-ignored", "pub": "ignored" }
            ]
        });
        let keyring = MlDsa65Keyring::from_jwks_json(&jwks.to_string()).unwrap();
        assert_eq!(keyring.len(), 1);
        assert!(keyring.get("pq-1").is_some());

        // Single JWK import round-trip.
        let single_jwk = json!({ "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "single-1", "pub": pub_b64 });
        let (single_kid, single_key) =
            MlDsa65PublicKey::from_akp_jwk_json(&single_jwk.to_string()).unwrap();
        assert_eq!(single_kid, "single-1");
        assert_eq!(single_key.to_base64url(), pub_b64);

        // Private field rejected.
        let with_priv = json!({
            "keys": [
                { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "bad", "pub": pub_b64, "priv": "AAAA" }
            ]
        });
        assert_eq!(
            MlDsa65Keyring::from_jwks_json(&with_priv.to_string()).unwrap_err(),
            VerifyError::InvalidJwks
        );

        // Duplicate kid rejected.
        let dup_kid = json!({
            "keys": [
                { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "dup", "pub": pub_b64 },
                { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "dup", "pub": pub_b64 }
            ]
        });
        assert_eq!(
            MlDsa65Keyring::from_jwks_json(&dup_kid.to_string()).unwrap_err(),
            VerifyError::DuplicateKid
        );

        // Dangerous prototype-polluting key rejected.
        let dangerous = r#"{"keys":[],"__proto__":{"polluted":true}}"#;
        assert_eq!(
            MlDsa65Keyring::from_jwks_json(dangerous).unwrap_err(),
            VerifyError::InvalidJwks
        );
    }
}
