//! Platform-agnostic WebAuthn Level 3 Passkey DTOs, [`NativePasskeyProvider`],
//! and [`SystemBrowserAuth`] traits matching `packages/webauthn/ceremony.ts` and
//! `packages/webauthn/cose.ts`.
//!
//! Advertises post-quantum ML-DSA (`COSE -49`, `-48`, `-50`) ahead of classical
//! `EdDSA` (`-8`) and `ES256` (`-7`) fallback. This module is 100% pure Rust
//! (`#![forbid(unsafe_code)]`) and compiles cleanly on Linux, macOS, Windows,
//! and iOS without platform SDKs.

use std::fmt;
use std::sync::Mutex;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;
use zeroize::Zeroizing;

use crate::loopback::{LoopbackConfig, LoopbackError, LoopbackServer};
use crate::pkce::{
    AuthorizeUrlParams, PKCE_CHALLENGE_METHOD_S256, build_authorize_url, verify_state,
};
use crate::session::{BrowserLauncher, SessionError};
use crate::{decode_base64url_canonical, encode_base64url};

/// IANA COSE algorithm identifier for `ML-DSA-65` (FIPS 204, RFC 9964 `AKP`).
pub const COSE_ALG_ML_DSA_65: i32 = -49;

/// IANA COSE algorithm identifier for `ML-DSA-44` (FIPS 204, RFC 9964 `AKP`).
pub const COSE_ALG_ML_DSA_44: i32 = -48;

/// IANA COSE algorithm identifier for `ML-DSA-87` (FIPS 204, RFC 9964 `AKP`).
pub const COSE_ALG_ML_DSA_87: i32 = -50;

/// IANA COSE algorithm identifier for `EdDSA` (`Ed25519` classical fallback).
pub const COSE_ALG_EDDSA: i32 = -8;

/// IANA COSE algorithm identifier for `ES256` (`P-256` classical fallback).
pub const COSE_ALG_ES256: i32 = -7;

/// Standard WebAuthn credential type string.
pub const CREDENTIAL_TYPE_PUBLIC_KEY: &str = "public-key";

/// Default attestation conveyance preference matching `packages/webauthn/ceremony.ts`.
pub const ATTESTATION_NONE: &str = "none";

/// Default WebAuthn ceremony timeout in milliseconds (60 seconds).
pub const DEFAULT_WEBAUTHN_TIMEOUT_MS: u64 = 60_000;

/// Maximum permitted WebAuthn ceremony timeout in milliseconds (10 minutes).
pub const MAX_WEBAUTHN_TIMEOUT_MS: u64 = 600_000;

/// Maximum permitted encoded byte length for a single WebAuthn response field.
pub const MAX_WEBAUTHN_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum number of credential descriptors allowed in `excludeCredentials` / `allowCredentials`.
pub const MAX_CREDENTIAL_DESCRIPTORS: usize = 64;

/// Maximum number of transport hints accepted in a registration response.
pub const MAX_TRANSPORTS: usize = 8;

const MAX_RP_ID_LENGTH: usize = 253;
const MAX_CALLBACK_URL_BYTES: usize = 8_192;
const MAX_CODE_LENGTH: usize = 1_024;
const MAX_ERROR_FIELD_LENGTH: usize = 256;
const MAX_CLIENT_ID_LENGTH: usize = 256;
const MAX_STATE_LENGTH: usize = 512;
const MAX_NONCE_LENGTH: usize = 256;
const MAX_REDIRECT_URI_LENGTH: usize = 512;
const MAX_SCOPES: usize = 32;
const MAX_SCOPE_LENGTH: usize = 64;
const MAX_TRANSPORT_LENGTH: usize = 32;
const MAX_DISPLAY_LENGTH: usize = 256;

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

const RESERVED_URL_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ws",
    "wss",
    "ftp",
    "file",
    "data",
    "javascript",
    "vbscript",
    "about",
    "blob",
    "mailto",
    "tel",
];

/// Supported IANA COSE signature algorithms matching `packages/webauthn/cose.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    /// Post-quantum `ML-DSA-65` (`-49`).
    MlDsa65,
    /// Post-quantum `ML-DSA-44` (`-48`).
    MlDsa44,
    /// Post-quantum `ML-DSA-87` (`-50`).
    MlDsa87,
    /// Classical `EdDSA` (`-8`, Ed25519).
    EdDsa,
    /// Classical `ES256` (`-7`, ECDSA P-256).
    Es256,
}

impl CoseAlgorithm {
    /// Returns the IANA COSE numeric algorithm identifier.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::MlDsa65 => COSE_ALG_ML_DSA_65,
            Self::MlDsa44 => COSE_ALG_ML_DSA_44,
            Self::MlDsa87 => COSE_ALG_ML_DSA_87,
            Self::EdDsa => COSE_ALG_EDDSA,
            Self::Es256 => COSE_ALG_ES256,
        }
    }

    /// Parses an IANA COSE numeric algorithm identifier.
    #[must_use]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            COSE_ALG_ML_DSA_65 => Some(Self::MlDsa65),
            COSE_ALG_ML_DSA_44 => Some(Self::MlDsa44),
            COSE_ALG_ML_DSA_87 => Some(Self::MlDsa87),
            COSE_ALG_EDDSA => Some(Self::EdDsa),
            COSE_ALG_ES256 => Some(Self::Es256),
            _ => None,
        }
    }

    /// Returns `true` for post-quantum ML-DSA algorithms (`-49`, `-48`, `-50`).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa44 | Self::MlDsa87)
    }
}

impl Serialize for CoseAlgorithm {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(self.as_i32())
    }
}

impl<'de> Deserialize<'de> for CoseAlgorithm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = i32::deserialize(deserializer)?;
        Self::from_i32(value).ok_or_else(|| {
            serde::de::Error::custom(format!("unsupported COSE algorithm identifier: {value}"))
        })
    }
}

/// WebAuthn `PublicKeyCredentialParameters` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubKeyCredParam {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: i32,
}

impl PubKeyCredParam {
    /// Constructs a `public-key` parameter entry for a supported COSE algorithm.
    #[must_use]
    pub fn new(alg: CoseAlgorithm) -> Self {
        Self { kind: CREDENTIAL_TYPE_PUBLIC_KEY.to_owned(), alg: alg.as_i32() }
    }
}

/// Default `pubKeyCredParams` advertising ML-DSA (`-49`, `-48`, `-50`) ahead of
/// `EdDSA` (`-8`) and `ES256` (`-7`), matching `DEFAULT_PUB_KEY_CRED_PARAMS`.
#[must_use]
pub fn default_pub_key_cred_params() -> Vec<PubKeyCredParam> {
    vec![
        PubKeyCredParam::new(CoseAlgorithm::MlDsa65),
        PubKeyCredParam::new(CoseAlgorithm::MlDsa44),
        PubKeyCredParam::new(CoseAlgorithm::MlDsa87),
        PubKeyCredParam::new(CoseAlgorithm::EdDsa),
        PubKeyCredParam::new(CoseAlgorithm::Es256),
    ]
}

/// Strict post-quantum-only `pubKeyCredParams` (`-49`, `-48`, `-50`), matching
/// `POST_QUANTUM_ONLY_PUB_KEY_CRED_PARAMS`.
#[must_use]
pub fn post_quantum_only_pub_key_cred_params() -> Vec<PubKeyCredParam> {
    vec![
        PubKeyCredParam::new(CoseAlgorithm::MlDsa65),
        PubKeyCredParam::new(CoseAlgorithm::MlDsa44),
        PubKeyCredParam::new(CoseAlgorithm::MlDsa87),
    ]
}

/// Returns `true` when `params` is non-empty, contains only supported
/// `public-key` algorithms, and lists at least one ML-DSA algorithm (`-49`,
/// `-48`, `-50`) with every ML-DSA entry placed ahead of any classical fallback
/// (`-8` or `-7`).
#[must_use]
pub fn has_pq_first_order(params: &[PubKeyCredParam]) -> bool {
    if params.is_empty() {
        return false;
    }
    let mut saw_pq = false;
    let mut saw_classical = false;
    for param in params {
        if param.kind != CREDENTIAL_TYPE_PUBLIC_KEY {
            return false;
        }
        let Some(alg) = CoseAlgorithm::from_i32(param.alg) else {
            return false;
        };
        if alg.is_post_quantum() {
            if saw_classical {
                return false;
            }
            saw_pq = true;
        } else {
            saw_classical = true;
        }
    }
    saw_pq
}

/// WebAuthn Relying Party entity matching `PublicKeyCredentialCreationOptionsJson.rp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialRpEntity {
    pub id: String,
    pub name: String,
}

/// WebAuthn user entity matching `PublicKeyCredentialCreationOptionsJson.user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialUserEntity {
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// WebAuthn resident-key (discoverable credential) requirement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResidentKeyRequirement {
    #[default]
    Preferred,
    Required,
    Discouraged,
}

/// WebAuthn user-verification requirement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserVerificationRequirement {
    Required,
    #[default]
    Preferred,
    Discouraged,
}

/// WebAuthn authenticator selection criteria matching
/// `PublicKeyCredentialCreationOptionsJson.authenticatorSelection`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    pub resident_key: ResidentKeyRequirement,
    pub require_resident_key: bool,
    pub user_verification: UserVerificationRequirement,
}

impl Default for AuthenticatorSelectionCriteria {
    fn default() -> Self {
        Self {
            resident_key: ResidentKeyRequirement::Preferred,
            require_resident_key: false,
            user_verification: UserVerificationRequirement::Preferred,
        }
    }
}

/// WebAuthn credential descriptor used in `excludeCredentials` and `allowCredentials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialDescriptor {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

impl PublicKeyCredentialDescriptor {
    /// Creates a `public-key` descriptor for the given base64url credential ID.
    #[must_use]
    pub fn public_key(id: impl Into<String>) -> Self {
        Self { kind: CREDENTIAL_TYPE_PUBLIC_KEY.to_owned(), id: id.into(), transports: None }
    }
}

/// WebAuthn registration options DTO matching
/// `packages/webauthn/ceremony.ts:PublicKeyCredentialCreationOptionsJson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialCreationOptionsJson {
    pub challenge: String,
    pub rp: PublicKeyCredentialRpEntity,
    pub user: PublicKeyCredentialUserEntity,
    pub pub_key_cred_params: Vec<PubKeyCredParam>,
    pub timeout: u64,
    pub attestation: String,
    pub authenticator_selection: AuthenticatorSelectionCriteria,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_credentials: Option<Vec<PublicKeyCredentialDescriptor>>,
}

impl PublicKeyCredentialCreationOptionsJson {
    /// Constructs registration options advertising ML-DSA (`-49`, `-48`, `-50`)
    /// ahead of `EdDSA` (`-8`) and `ES256` (`-7`), encoding `user_id` bytes as
    /// canonical unpadded base64url.
    #[must_use]
    pub fn new(
        challenge: impl Into<String>,
        rp_id: impl Into<String>,
        rp_name: impl Into<String>,
        user_id: &str,
        user_name: impl Into<String>,
        user_display_name: impl Into<String>,
    ) -> Self {
        Self {
            challenge: challenge.into(),
            rp: PublicKeyCredentialRpEntity { id: rp_id.into(), name: rp_name.into() },
            user: PublicKeyCredentialUserEntity {
                id: encode_base64url(user_id.as_bytes()),
                name: user_name.into(),
                display_name: user_display_name.into(),
            },
            pub_key_cred_params: default_pub_key_cred_params(),
            timeout: DEFAULT_WEBAUTHN_TIMEOUT_MS,
            attestation: ATTESTATION_NONE.to_owned(),
            authenticator_selection: AuthenticatorSelectionCriteria::default(),
            exclude_credentials: None,
        }
    }

    /// Constructs registration options restricted exclusively to ML-DSA
    /// (`-49`, `-48`, `-50`).
    #[must_use]
    pub fn new_post_quantum_only(
        challenge: impl Into<String>,
        rp_id: impl Into<String>,
        rp_name: impl Into<String>,
        user_id: &str,
        user_name: impl Into<String>,
        user_display_name: impl Into<String>,
    ) -> Self {
        let mut opts = Self::new(challenge, rp_id, rp_name, user_id, user_name, user_display_name);
        opts.pub_key_cred_params = post_quantum_only_pub_key_cred_params();
        opts
    }

    /// Validates challenge, RP entity, user entity, algorithm parameters, timeout,
    /// attestation, and descriptor lists before invoking a platform authenticator.
    pub fn validate(&self) -> Result<(), PasskeyError> {
        validate_base64url_non_empty(&self.challenge, "challenge", true)?;
        validate_rp_id(&self.rp.id)?;
        validate_display_field(&self.rp.name, "rp.name")?;
        validate_base64url_non_empty(&self.user.id, "user.id", true)?;
        validate_display_field(&self.user.name, "user.name")?;
        validate_display_field(&self.user.display_name, "user.displayName")?;
        if self.pub_key_cred_params.is_empty() {
            return Err(PasskeyError::InvalidOptions("pubKeyCredParams must not be empty".into()));
        }
        for param in &self.pub_key_cred_params {
            if param.kind != CREDENTIAL_TYPE_PUBLIC_KEY {
                return Err(PasskeyError::InvalidOptions(
                    "pubKeyCredParams entry type must be public-key".into(),
                ));
            }
            if CoseAlgorithm::from_i32(param.alg).is_none() {
                return Err(PasskeyError::InvalidOptions(
                    "pubKeyCredParams contains unsupported COSE algorithm".into(),
                ));
            }
        }
        if self.timeout == 0 || self.timeout > MAX_WEBAUTHN_TIMEOUT_MS {
            return Err(PasskeyError::InvalidOptions("timeout is out of range".into()));
        }
        if self.attestation != ATTESTATION_NONE {
            return Err(PasskeyError::InvalidOptions("attestation must be 'none'".into()));
        }
        if let Some(ref excluded) = self.exclude_credentials {
            validate_descriptors(excluded, "excludeCredentials")?;
        }
        Ok(())
    }
}

/// WebAuthn authentication options DTO matching
/// `packages/webauthn/ceremony.ts:PublicKeyCredentialRequestOptionsJson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialRequestOptionsJson {
    pub challenge: String,
    pub rp_id: String,
    pub timeout: u64,
    pub user_verification: UserVerificationRequirement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_credentials: Option<Vec<PublicKeyCredentialDescriptor>>,
}

impl PublicKeyCredentialRequestOptionsJson {
    /// Constructs authentication options with default timeout and `preferred` UV.
    #[must_use]
    pub fn new(challenge: impl Into<String>, rp_id: impl Into<String>) -> Self {
        Self {
            challenge: challenge.into(),
            rp_id: rp_id.into(),
            timeout: DEFAULT_WEBAUTHN_TIMEOUT_MS,
            user_verification: UserVerificationRequirement::Preferred,
            allow_credentials: None,
        }
    }

    /// Validates challenge, `rpId`, timeout, and optional `allowCredentials`.
    pub fn validate(&self) -> Result<(), PasskeyError> {
        validate_base64url_non_empty(&self.challenge, "challenge", true)?;
        validate_rp_id(&self.rp_id)?;
        if self.timeout == 0 || self.timeout > MAX_WEBAUTHN_TIMEOUT_MS {
            return Err(PasskeyError::InvalidOptions("timeout is out of range".into()));
        }
        if let Some(ref allowed) = self.allow_credentials {
            validate_descriptors(allowed, "allowCredentials")?;
        }
        Ok(())
    }
}

/// Nested payload inside [`RegistrationResponseJson`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponsePayload {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// WebAuthn registration response DTO matching
/// `packages/webauthn/ceremony.ts:RegistrationResponseJson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponseJson {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub response: RegistrationResponsePayload,
}

impl RegistrationResponseJson {
    /// Validates shape, canonical base64url encodings, `rawId` consistency, and
    /// transport bounds.
    pub fn validate(&self) -> Result<(), PasskeyError> {
        if self.kind != CREDENTIAL_TYPE_PUBLIC_KEY {
            return Err(PasskeyError::InvalidResponse("response type must be public-key".into()));
        }
        validate_base64url_non_empty(&self.id, "id", false)?;
        if let Some(ref raw_id) = self.raw_id {
            validate_base64url_non_empty(raw_id, "rawId", false)?;
            if raw_id != &self.id {
                return Err(PasskeyError::InvalidResponse("rawId does not match id".into()));
            }
        }
        validate_base64url_non_empty(&self.response.client_data_json, "clientDataJSON", false)?;
        validate_base64url_non_empty(
            &self.response.attestation_object,
            "attestationObject",
            false,
        )?;
        if let Some(ref transports) = self.response.transports {
            validate_transports(transports, false)?;
        }
        Ok(())
    }
}

/// Nested payload inside [`AuthenticationResponseJson`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationResponsePayload {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
}

/// WebAuthn authentication response DTO matching
/// `packages/webauthn/ceremony.ts:AuthenticationResponseJson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationResponseJson {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub response: AuthenticationResponsePayload,
}

impl AuthenticationResponseJson {
    /// Validates shape, canonical base64url encodings, `rawId` consistency, and
    /// optional `userHandle`.
    pub fn validate(&self) -> Result<(), PasskeyError> {
        if self.kind != CREDENTIAL_TYPE_PUBLIC_KEY {
            return Err(PasskeyError::InvalidResponse("response type must be public-key".into()));
        }
        validate_base64url_non_empty(&self.id, "id", false)?;
        if let Some(ref raw_id) = self.raw_id {
            validate_base64url_non_empty(raw_id, "rawId", false)?;
            if raw_id != &self.id {
                return Err(PasskeyError::InvalidResponse("rawId does not match id".into()));
            }
        }
        validate_base64url_non_empty(&self.response.client_data_json, "clientDataJSON", false)?;
        validate_base64url_non_empty(
            &self.response.authenticator_data,
            "authenticatorData",
            false,
        )?;
        validate_base64url_non_empty(&self.response.signature, "signature", false)?;
        if let Some(ref user_handle) = self.response.user_handle
            && !user_handle.is_empty()
        {
            validate_base64url_non_empty(user_handle, "userHandle", false)?;
        }
        Ok(())
    }
}

/// Errors produced by [`NativePasskeyProvider`] implementations and WebAuthn DTO
/// validation. Variants never embed raw credentials, signatures, or PII.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyError {
    /// Caller-supplied options failed validation.
    InvalidOptions(String),
    /// Platform authenticator returned a malformed response payload.
    InvalidResponse(String),
    /// User dismissed or cancelled the platform passkey prompt.
    UserCancelled,
    /// Platform or OS version does not support the requested passkey operation.
    NotSupported(String),
    /// No matching passkey credential was found on the device.
    NoMatchingCredential,
    /// A credential matching `excludeCredentials` already exists.
    DuplicateCredential,
    /// Platform authenticator timed out waiting for user interaction.
    Timeout,
    /// Underlying OS passkey API reported an error.
    PlatformError(String),
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOptions(msg) => write!(f, "invalid passkey options: {msg}"),
            Self::InvalidResponse(msg) => write!(f, "invalid passkey response: {msg}"),
            Self::UserCancelled => write!(f, "passkey operation cancelled by user"),
            Self::NotSupported(msg) => write!(f, "passkey operation not supported: {msg}"),
            Self::NoMatchingCredential => write!(f, "no matching passkey credential found"),
            Self::DuplicateCredential => write!(f, "passkey credential already registered"),
            Self::Timeout => write!(f, "passkey operation timed out"),
            Self::PlatformError(msg) => write!(f, "platform passkey error: {msg}"),
        }
    }
}

impl std::error::Error for PasskeyError {}

fn has_ws_or_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f) || s.chars().any(char::is_whitespace)
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "[::1]" | "localhost")
}

fn validate_base64url_non_empty(
    value: &str,
    field: &str,
    is_option: bool,
) -> Result<(), PasskeyError> {
    let err = |msg: String| {
        if is_option {
            PasskeyError::InvalidOptions(msg)
        } else {
            PasskeyError::InvalidResponse(msg)
        }
    };
    if value.is_empty() || value.len() > MAX_WEBAUTHN_PAYLOAD_BYTES {
        return Err(err(format!("{field} length is invalid")));
    }
    if decode_base64url_canonical(value).is_none() {
        return Err(err(format!("{field} is not canonical unpadded base64url")));
    }
    Ok(())
}

fn validate_display_field(value: &str, field: &str) -> Result<(), PasskeyError> {
    if value.is_empty() || value.len() > MAX_DISPLAY_LENGTH || has_ascii_control(value) {
        return Err(PasskeyError::InvalidOptions(format!("{field} is invalid")));
    }
    Ok(())
}

fn validate_transports(transports: &[String], is_option: bool) -> Result<(), PasskeyError> {
    let err = |msg: &str| {
        if is_option {
            PasskeyError::InvalidOptions(msg.to_owned())
        } else {
            PasskeyError::InvalidResponse(msg.to_owned())
        }
    };
    if transports.len() > MAX_TRANSPORTS {
        return Err(err("transports exceeds maximum length"));
    }
    for t in transports {
        if t.is_empty()
            || t.len() > MAX_TRANSPORT_LENGTH
            || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(err("transports contains invalid value"));
        }
    }
    Ok(())
}

fn validate_descriptors(
    descriptors: &[PublicKeyCredentialDescriptor],
    field: &str,
) -> Result<(), PasskeyError> {
    if descriptors.len() > MAX_CREDENTIAL_DESCRIPTORS {
        return Err(PasskeyError::InvalidOptions(format!("{field} exceeds maximum length")));
    }
    for desc in descriptors {
        if desc.kind != CREDENTIAL_TYPE_PUBLIC_KEY {
            return Err(PasskeyError::InvalidOptions(format!(
                "{field} entry type must be public-key"
            )));
        }
        validate_base64url_non_empty(&desc.id, field, true)?;
        if let Some(ref transports) = desc.transports {
            validate_transports(transports, true)?;
        }
    }
    Ok(())
}

/// Validates a WebAuthn Relying Party ID (bare domain name or `localhost` with
/// no scheme, port, path, query, fragment, wildcard, or control characters).
pub fn validate_rp_id(rp_id: &str) -> Result<(), PasskeyError> {
    if rp_id.is_empty() || rp_id.len() > MAX_RP_ID_LENGTH || has_ws_or_control(rp_id) {
        return Err(PasskeyError::InvalidOptions("rpId is invalid".into()));
    }
    if rp_id.contains(':')
        || rp_id.contains('/')
        || rp_id.contains('?')
        || rp_id.contains('#')
        || rp_id.contains('*')
        || rp_id.contains('@')
        || rp_id.starts_with('.')
        || rp_id.ends_with('.')
    {
        return Err(PasskeyError::InvalidOptions("rpId must be a bare hostname".into()));
    }
    for label in rp_id.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(PasskeyError::InvalidOptions(
                "rpId contains invalid hostname label".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ClientDataJson<'a> {
    #[serde(rename = "type")]
    ceremony_type: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

/// Builds canonical compact WebAuthn `clientDataJSON` UTF-8 JSON for native
/// platform bridges (such as Windows Hello `webauthn.dll`).
pub fn build_client_data_json(
    ceremony_type: &str,
    challenge: &str,
    origin: &str,
) -> Result<String, PasskeyError> {
    if ceremony_type != "webauthn.create" && ceremony_type != "webauthn.get" {
        return Err(PasskeyError::InvalidOptions("unsupported WebAuthn ceremony type".into()));
    }
    validate_base64url_non_empty(challenge, "challenge", true)?;
    if origin.is_empty()
        || has_ws_or_control(origin)
        || origin.contains('*')
        || origin.contains('?')
        || origin.contains('#')
    {
        return Err(PasskeyError::InvalidOptions("origin is invalid".into()));
    }
    let parsed = Url::parse(origin)
        .map_err(|_| PasskeyError::InvalidOptions("origin is malformed".into()))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err(PasskeyError::InvalidOptions("origin must be a bare HTTPS origin".into()));
    }
    let canonical_origin = parsed.origin().ascii_serialization();
    serde_json::to_string(&ClientDataJson {
        ceremony_type,
        challenge,
        origin: &canonical_origin,
        cross_origin: false,
    })
    .map_err(|_| PasskeyError::InvalidOptions("failed to serialize clientDataJSON".into()))
}

/// Platform-agnostic native OS passkey authenticator contract.
///
/// Implemented by OS bridges (`ASAuthorizationController` on iOS/macOS,
/// Windows Hello `webauthn.dll` on Windows) and [`MockPasskeyProvider`] in tests.
pub trait NativePasskeyProvider: Send + Sync {
    /// Returns `true` when the platform passkey authenticator is available.
    fn is_available(&self) -> bool;

    /// Creates a new platform passkey credential matching `packages/webauthn/ceremony.ts`.
    fn register_passkey(
        &self,
        options: &PublicKeyCredentialCreationOptionsJson,
    ) -> Result<RegistrationResponseJson, PasskeyError>;

    /// Asserts an existing passkey credential matching `packages/webauthn/ceremony.ts`.
    fn authenticate_passkey(
        &self,
        options: &PublicKeyCredentialRequestOptionsJson,
    ) -> Result<AuthenticationResponseJson, PasskeyError>;
}

/// Deterministic in-memory mock implementing [`NativePasskeyProvider`] for unit
/// and contract tests.
#[derive(Debug, Default)]
pub struct MockPasskeyProvider {
    available: bool,
    registration_result: Mutex<Option<Result<RegistrationResponseJson, PasskeyError>>>,
    authentication_result: Mutex<Option<Result<AuthenticationResponseJson, PasskeyError>>>,
    recorded_creations: Mutex<Vec<PublicKeyCredentialCreationOptionsJson>>,
    recorded_requests: Mutex<Vec<PublicKeyCredentialRequestOptionsJson>>,
}

impl MockPasskeyProvider {
    /// Creates an available mock provider with no scripted responses yet.
    #[must_use]
    pub fn new(available: bool) -> Self {
        Self {
            available,
            registration_result: Mutex::new(None),
            authentication_result: Mutex::new(None),
            recorded_creations: Mutex::new(Vec::new()),
            recorded_requests: Mutex::new(Vec::new()),
        }
    }

    /// Sets the scripted registration response or error returned by the next call.
    pub fn set_registration_result(&self, result: Result<RegistrationResponseJson, PasskeyError>) {
        *self.registration_result.lock().expect("mock lock poisoned") = Some(result);
    }

    /// Sets the scripted authentication response or error returned by the next call.
    pub fn set_authentication_result(
        &self,
        result: Result<AuthenticationResponseJson, PasskeyError>,
    ) {
        *self.authentication_result.lock().expect("mock lock poisoned") = Some(result);
    }

    /// Returns all creation options received by `register_passkey`.
    #[must_use]
    pub fn recorded_creations(&self) -> Vec<PublicKeyCredentialCreationOptionsJson> {
        self.recorded_creations.lock().expect("mock lock poisoned").clone()
    }

    /// Returns all request options received by `authenticate_passkey`.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<PublicKeyCredentialRequestOptionsJson> {
        self.recorded_requests.lock().expect("mock lock poisoned").clone()
    }
}

impl NativePasskeyProvider for MockPasskeyProvider {
    fn is_available(&self) -> bool {
        self.available
    }

    fn register_passkey(
        &self,
        options: &PublicKeyCredentialCreationOptionsJson,
    ) -> Result<RegistrationResponseJson, PasskeyError> {
        options.validate()?;
        if !self.available {
            return Err(PasskeyError::NotSupported("mock provider unavailable".into()));
        }
        self.recorded_creations.lock().expect("mock lock poisoned").push(options.clone());
        let response =
            self.registration_result.lock().expect("mock lock poisoned").take().ok_or_else(
                || PasskeyError::PlatformError("no scripted registration result".into()),
            )??;
        response.validate()?;
        Ok(response)
    }

    fn authenticate_passkey(
        &self,
        options: &PublicKeyCredentialRequestOptionsJson,
    ) -> Result<AuthenticationResponseJson, PasskeyError> {
        options.validate()?;
        if !self.available {
            return Err(PasskeyError::NotSupported("mock provider unavailable".into()));
        }
        self.recorded_requests.lock().expect("mock lock poisoned").push(options.clone());
        let response =
            self.authentication_result.lock().expect("mock lock poisoned").take().ok_or_else(
                || PasskeyError::PlatformError("no scripted authentication result".into()),
            )??;
        response.validate()?;
        Ok(response)
    }
}

/// Interactive browser session options passed to [`SystemBrowserAuth`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemBrowserAuthOptions {
    /// Maps to `ASWebAuthenticationSession.prefersEphemeralWebBrowserSession` on iOS/macOS.
    #[serde(default)]
    pub prefers_ephemeral_session: bool,
}

/// Redirect delivery mechanism used by a [`SystemBrowserAuth`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BrowserCallbackMode {
    /// RFC 8252 ephemeral `127.0.0.1:0` HTTP listener (macOS/Windows/Linux desktop).
    Loopback { callback_path: String },
    /// HTTPS Universal Link callback (`ASWebAuthenticationSession.Callback.https` on iOS).
    UniversalLink { redirect_uri: String },
    /// RFC 8252 reverse-DNS private-use URI scheme fallback (mobile).
    CustomScheme { scheme: String, redirect_uri: String },
}

/// Authorization request issued to [`SystemBrowserAuth::authorize`].
pub struct SystemBrowserAuthRequest {
    pub authorization_endpoint: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub code_challenge: String,
    pub state: Zeroizing<String>,
    pub nonce: Option<Zeroizing<String>>,
    pub allow_http_loopback: bool,
    pub options: SystemBrowserAuthOptions,
}

impl fmt::Debug for SystemBrowserAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemBrowserAuthRequest")
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .field("code_challenge", &self.code_challenge)
            .field("state", &"[REDACTED]")
            .field("nonce", &self.nonce.as_ref().map(|_| "[REDACTED]"))
            .field("allow_http_loopback", &self.allow_http_loopback)
            .field("options", &self.options)
            .finish()
    }
}

/// Validated authorization code, state, and redirect URI returned from a
/// [`SystemBrowserAuth`] session.
pub struct SystemBrowserCallback {
    code: Zeroizing<String>,
    state: Zeroizing<String>,
    redirect_uri: String,
}

impl fmt::Debug for SystemBrowserCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemBrowserCallback")
            .field("code", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

impl SystemBrowserCallback {
    /// Creates a new validated callback payload holding secrets in `Zeroizing<String>`.
    #[must_use]
    pub fn new(
        code: Zeroizing<String>,
        state: Zeroizing<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self { code, state, redirect_uri: redirect_uri.into() }
    }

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

    /// Returns the exact `redirect_uri` bound to the authorization request.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Consumes the callback and returns `(code, state, redirect_uri)`.
    #[must_use]
    pub fn into_parts(self) -> (Zeroizing<String>, Zeroizing<String>, String) {
        (self.code, self.state, self.redirect_uri)
    }
}

/// Validates an RFC 8252 Section 7.1 reverse-DNS private-use URI scheme
/// (for example `org.example.app`).
#[must_use]
pub fn is_valid_rfc8252_private_use_scheme(scheme: &str) -> bool {
    if scheme.is_empty() || scheme.len() > 128 || !scheme.contains('.') {
        return false;
    }
    if RESERVED_URL_SCHEMES.contains(&scheme) {
        return false;
    }
    let Some(first) = scheme.bytes().next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    if scheme.starts_with('.') || scheme.ends_with('.') || scheme.contains("..") {
        return false;
    }
    scheme.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Validates an RFC 8252 private-use custom-scheme redirect URI.
#[must_use]
pub fn is_valid_custom_scheme_redirect_uri(scheme: &str, redirect_uri: &str) -> bool {
    if !is_valid_rfc8252_private_use_scheme(scheme)
        || redirect_uri.is_empty()
        || redirect_uri.len() > MAX_REDIRECT_URI_LENGTH
        || has_ws_or_control(redirect_uri)
        || redirect_uri.contains('#')
        || redirect_uri.contains('?')
        || redirect_uri.contains('*')
    {
        return false;
    }
    let Ok(parsed) = Url::parse(redirect_uri) else {
        return false;
    };
    parsed.scheme() == scheme
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && !parsed.path().is_empty()
}

/// Builds a validated OAuth 2.0 / OIDC authorize URL for either an HTTPS/loopback
/// redirect URI or an RFC 8252 reverse-DNS custom scheme redirect URI.
pub fn build_authorize_url_for_redirect(
    request: &SystemBrowserAuthRequest,
    redirect_uri: &str,
    custom_scheme: Option<&str>,
) -> Result<String, SessionError> {
    let scope_refs: Vec<&str> = request.scopes.iter().map(String::as_str).collect();
    let Some(scheme) = custom_scheme else {
        return Ok(build_authorize_url(&AuthorizeUrlParams {
            authorization_endpoint: &request.authorization_endpoint,
            client_id: &request.client_id,
            redirect_uri,
            scopes: &scope_refs,
            code_challenge: &request.code_challenge,
            state: request.state.as_str(),
            nonce: request.nonce.as_deref().map(String::as_str),
            extra_params: &[],
            allow_http_loopback: request.allow_http_loopback,
        })?);
    };

    if !is_valid_custom_scheme_redirect_uri(scheme, redirect_uri) {
        return Err(SessionError::InvalidConfig("invalid custom-scheme redirect_uri".into()));
    }
    if request.authorization_endpoint.is_empty()
        || has_ws_or_control(&request.authorization_endpoint)
        || request.authorization_endpoint.contains('#')
    {
        return Err(SessionError::InvalidConfig("invalid authorization_endpoint".into()));
    }
    let mut url = Url::parse(&request.authorization_endpoint)
        .map_err(|_| SessionError::InvalidConfig("authorization_endpoint is malformed".into()))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(SessionError::InvalidConfig(
            "authorization_endpoint must not contain credentials or fragments".into(),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(SessionError::InvalidConfig("authorization_endpoint missing host".into()));
    };
    let endpoint_allowed = match url.scheme() {
        "https" => !host.is_empty(),
        "http" => request.allow_http_loopback && is_loopback_host(host),
        _ => false,
    };
    if !endpoint_allowed {
        return Err(SessionError::InvalidConfig("authorization_endpoint must use HTTPS".into()));
    }
    if request.client_id.is_empty()
        || request.client_id.len() > MAX_CLIENT_ID_LENGTH
        || has_ws_or_control(&request.client_id)
    {
        return Err(SessionError::InvalidConfig("invalid client_id".into()));
    }
    if request.scopes.is_empty()
        || request.scopes.len() > MAX_SCOPES
        || !request.scopes.iter().all(|s| {
            (1..=MAX_SCOPE_LENGTH).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
        })
    {
        return Err(SessionError::InvalidConfig("invalid scopes".into()));
    }
    if !(43..=128).contains(&request.code_challenge.len())
        || !request
            .code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(SessionError::InvalidConfig("invalid code_challenge".into()));
    }
    if request.state.is_empty()
        || request.state.len() > MAX_STATE_LENGTH
        || has_ascii_control(request.state.as_str())
    {
        return Err(SessionError::InvalidConfig("invalid state".into()));
    }
    if let Some(ref nonce) = request.nonce
        && (nonce.is_empty() || nonce.len() > MAX_NONCE_LENGTH || has_ascii_control(nonce.as_str()))
    {
        return Err(SessionError::InvalidConfig("invalid nonce".into()));
    }
    for (key, _) in url.query_pairs() {
        if RESERVED_AUTHORIZE_PARAMS.contains(&key.as_ref()) {
            return Err(SessionError::InvalidConfig(
                "authorization_endpoint contains reserved query parameter".into(),
            ));
        }
    }

    let scope_value = request.scopes.join(" ");
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", &request.client_id);
        query.append_pair("redirect_uri", redirect_uri);
        query.append_pair("scope", &scope_value);
        query.append_pair("code_challenge", &request.code_challenge);
        query.append_pair("code_challenge_method", PKCE_CHALLENGE_METHOD_S256);
        query.append_pair("state", request.state.as_str());
        if let Some(ref nonce) = request.nonce {
            query.append_pair("nonce", nonce.as_str());
        }
    }

    Ok(url.into())
}

/// Validates and parses an authorization callback URL returned by a platform
/// browser session (Universal Link or custom scheme).
///
/// Enforces exact scheme/host/port/path match against `expected_redirect_uri`,
/// rejects duplicate query parameters and fragments, and verifies `state` in
/// constant time before inspecting `error` or `code`.
pub fn parse_authorization_callback_url(
    callback_url: &str,
    expected_redirect_uri: &str,
    expected_state: &str,
) -> Result<SystemBrowserCallback, SessionError> {
    if expected_state.is_empty() {
        return Err(SessionError::InvalidConfig("expected_state must not be empty".into()));
    }
    if callback_url.is_empty()
        || callback_url.len() > MAX_CALLBACK_URL_BYTES
        || has_ws_or_control(callback_url)
        || callback_url.contains('#')
    {
        return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
    }
    let expected = Url::parse(expected_redirect_uri)
        .map_err(|_| SessionError::InvalidConfig("expected_redirect_uri is malformed".into()))?;
    let actual = Url::parse(callback_url)
        .map_err(|_| SessionError::Loopback(LoopbackError::MalformedRequest))?;

    if !actual.username().is_empty() || actual.password().is_some() || actual.fragment().is_some() {
        return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
    }
    if actual.scheme() != expected.scheme()
        || actual.host_str() != expected.host_str()
        || actual.port_or_known_default() != expected.port_or_known_default()
        || actual.path() != expected.path()
    {
        return Err(SessionError::Loopback(LoopbackError::WrongPath {
            expected: expected.path().to_owned(),
            actual: actual.path().to_owned(),
        }));
    }

    let mut code: Option<Zeroizing<String>> = None;
    let mut state: Option<Zeroizing<String>> = None;
    let mut oauth_error: Option<String> = None;
    let mut oauth_error_description: Option<String> = None;

    for (key, value) in actual.query_pairs() {
        match key.as_ref() {
            "code" => {
                if code.is_some() {
                    return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
                }
                code = Some(Zeroizing::new(value.into_owned()));
            }
            "state" => {
                if state.is_some() {
                    return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
                }
                state = Some(Zeroizing::new(value.into_owned()));
            }
            "error" => {
                if oauth_error.is_some() {
                    return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
                }
                oauth_error = Some(value.into_owned());
            }
            "error_description" => {
                if oauth_error_description.is_some() {
                    return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
                }
                oauth_error_description = Some(value.into_owned());
            }
            _ => {}
        }
    }

    let Some(received_state) = state else {
        return Err(SessionError::Loopback(LoopbackError::StateMismatch));
    };
    if !verify_state(expected_state, received_state.as_str()) {
        return Err(SessionError::Loopback(LoopbackError::StateMismatch));
    }

    if let Some(error) = oauth_error {
        if error.is_empty() || error.len() > MAX_ERROR_FIELD_LENGTH || has_ascii_control(&error) {
            return Err(SessionError::Loopback(LoopbackError::MalformedRequest));
        }
        let desc = match oauth_error_description {
            Some(d) if d.len() <= MAX_ERROR_FIELD_LENGTH && !has_ascii_control(&d) => Some(d),
            Some(_) => None,
            None => None,
        };
        return Err(SessionError::Loopback(LoopbackError::OAuthError {
            error,
            error_description: desc,
        }));
    }

    let Some(received_code) = code else {
        return Err(SessionError::Loopback(LoopbackError::MissingCode));
    };
    if received_code.is_empty()
        || received_code.len() > MAX_CODE_LENGTH
        || has_ascii_control(received_code.as_str())
    {
        return Err(SessionError::Loopback(LoopbackError::MissingCode));
    }

    Ok(SystemBrowserCallback::new(received_code, received_state, expected_redirect_uri))
}

/// Interactive system browser OAuth/OIDC authorization contract.
///
/// Maps to [`LoopbackSystemBrowserAuth`] on macOS/Windows/Linux desktop and
/// `ASWebAuthenticationSession` (+ Universal Links) on iOS.
pub trait SystemBrowserAuth: Send + Sync {
    /// Declares how the authorization server delivers the callback.
    fn callback_mode(&self) -> BrowserCallbackMode;

    /// Launches the system browser flow and returns the verified authorization
    /// callback payload.
    fn authorize(
        &self,
        request: &SystemBrowserAuthRequest,
    ) -> Result<SystemBrowserCallback, SessionError>;
}

/// Desktop [`SystemBrowserAuth`] adapter backed by [`LoopbackServer`] and an
/// existing [`BrowserLauncher`].
#[derive(Debug, Clone)]
pub struct LoopbackSystemBrowserAuth<B> {
    config: LoopbackConfig,
    launcher: B,
}

impl<B: BrowserLauncher> LoopbackSystemBrowserAuth<B> {
    /// Constructs a desktop loopback system-browser authenticator.
    #[must_use]
    pub fn new(config: LoopbackConfig, launcher: B) -> Self {
        Self { config, launcher }
    }
}

impl<B: BrowserLauncher> SystemBrowserAuth for LoopbackSystemBrowserAuth<B> {
    fn callback_mode(&self) -> BrowserCallbackMode {
        BrowserCallbackMode::Loopback { callback_path: self.config.callback_path.clone() }
    }

    fn authorize(
        &self,
        request: &SystemBrowserAuthRequest,
    ) -> Result<SystemBrowserCallback, SessionError> {
        let server = LoopbackServer::bind(self.config.clone())?;
        let redirect_uri = server.redirect_uri();
        let authorize_url = build_authorize_url_for_redirect(request, &redirect_uri, None)?;
        self.launcher.open_authorize_url(&authorize_url)?;
        let callback = server.wait_for_callback(request.state.as_str())?;
        let (code, state) = callback.into_parts();
        Ok(SystemBrowserCallback::new(code, state, redirect_uri))
    }
}
