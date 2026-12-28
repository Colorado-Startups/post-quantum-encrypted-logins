//! Pure-Rust native authentication core for Mac, Windows, Linux, and iOS.
//!
//! Provides wire-compatible FIPS 204 `ML-DSA-65` (`v2`) assertion and OIDC ID
//! token verification matching `packages/core` and `packages/federation`,
//! RFC 7636 PKCE `S256` / `state` / `nonce` helpers backed by `Zeroizing<String>`,
//! an RFC 8252 ephemeral `127.0.0.1` loopback callback server, a `SecretStore`
//! trait with `ZeroizeOnDrop` payloads (in-memory mock + feature-gated OS
//! Keychain / Credential Manager / Secret Service backends), and a
//! `SessionManager` lifecycle coordinator.
//!
//! The zero-WebView Tauri 2 IPC bridge lives in `crates/pq-auth-tauri/`,
//! including the iOS `ASWebAuthenticationSession` / `ASAuthorizationController`
//! Swift plugin and cfg-gated Windows Hello bridge.

#![forbid(unsafe_code)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq;

pub mod loopback;
pub mod passkey;
pub mod pkce;
pub mod secret_store;
pub mod session;
pub mod verifier;

pub use loopback::{LoopbackCallback, LoopbackConfig, LoopbackError, LoopbackServer};
pub use passkey::{
    ATTESTATION_NONE, AuthenticationResponseJson, AuthenticationResponsePayload,
    AuthenticatorSelectionCriteria, BrowserCallbackMode, COSE_ALG_EDDSA, COSE_ALG_ES256,
    COSE_ALG_ML_DSA_44, COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_87, CREDENTIAL_TYPE_PUBLIC_KEY,
    CoseAlgorithm, DEFAULT_WEBAUTHN_TIMEOUT_MS, LoopbackSystemBrowserAuth,
    MAX_CREDENTIAL_DESCRIPTORS, MAX_TRANSPORTS, MAX_WEBAUTHN_PAYLOAD_BYTES,
    MAX_WEBAUTHN_TIMEOUT_MS, MockPasskeyProvider, NativePasskeyProvider, PasskeyError,
    PubKeyCredParam, PublicKeyCredentialCreationOptionsJson, PublicKeyCredentialDescriptor,
    PublicKeyCredentialRequestOptionsJson, PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity, RegistrationResponseJson, RegistrationResponsePayload,
    ResidentKeyRequirement, SystemBrowserAuth, SystemBrowserAuthOptions, SystemBrowserAuthRequest,
    SystemBrowserCallback, UserVerificationRequirement, build_authorize_url_for_redirect,
    build_client_data_json, default_pub_key_cred_params, has_pq_first_order,
    is_valid_custom_scheme_redirect_uri, is_valid_rfc8252_private_use_scheme,
    parse_authorization_callback_url, post_quantum_only_pub_key_cred_params, validate_rp_id,
};
pub use pkce::{
    AuthorizationSession, AuthorizeUrlParams, NONCE_BYTES, PKCE_CHALLENGE_METHOD_S256,
    PKCE_VERIFIER_BYTES, PkceError, PkcePair, STATE_BYTES, build_authorize_url,
    derive_s256_challenge, generate_nonce, generate_pkce, generate_state, is_valid_redirect_uri,
    verify_nonce, verify_pkce_s256, verify_state,
};
#[cfg(feature = "os-keychain")]
pub use secret_store::OsKeychainSecretStore;
pub use secret_store::{
    InMemorySecretStore, MAX_STORE_KEY_LENGTH, MAX_STORED_SESSION_BYTES,
    STORED_SESSION_SCHEMA_VERSION, SecretStore, SecretStoreError, StoredSession,
    validate_account_id, validate_service_name,
};
pub use session::{
    AuthHttpTransport, BrowserLauncher, Clock, DEFAULT_ACCOUNT_ID, DEFAULT_REFRESH_LEEWAY_SECONDS,
    SessionConfig, SessionError, SessionManager, SessionSummary, SystemClock,
    TokenEndpointResponse, TokenExchangeRequest, TokenRefreshRequest, TokenRevokeRequest,
};
pub use verifier::{
    DEFAULT_CLOCK_SKEW_SECONDS, DEFAULT_MAX_LIFETIME_SECONDS, DEFAULT_MAX_TOKEN_BYTES,
    MAX_JWKS_BYTES, MAX_JWKS_KEYS, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    MlDsa65Keyring, MlDsa65PublicKey, OidcIdTokenClaims, TOKEN_VERSION_V2, VerifiedAssertion,
    VerifiedAssertionClaims, VerifiedIdToken, VerifyAssertionOptions, VerifyError,
    VerifyIdTokenOptions, verify_oidc_id_token, verify_v2_assertion,
};

/// NIST FIPS 204 digital signature algorithm for versioned `v2` assertions.
pub const SIGNING_ALGORITHM: &str = "ML-DSA-65";

/// NIST FIPS 203 key encapsulation mechanism for `pqe1` envelope encryption.
pub const KEM_ALGORITHM: &str = "ML-KEM-768";

/// Hybrid post-quantum TLS 1.3 key exchange group expected at the edge.
pub const TLS_KEY_EXCHANGE_GROUP: &str = "X25519MLKEM768";

/// Encodes bytes using unpadded URL-safe base64 (RFC 4648 Section 5).
pub(crate) fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded URL-safe base64 while enforcing canonical encoding with
/// zero unused trailing bits, matching `packages/core/pq-crypto.ts`.
pub(crate) fn decode_base64url_canonical(input: &str) -> Option<Vec<u8>> {
    if !input.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    if input.len() % 4 == 1 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(input).ok()?;
    if URL_SAFE_NO_PAD.encode(&decoded) != input {
        return None;
    }
    Some(decoded)
}

/// Compares two UTF-8 strings in constant time over their raw byte slices.
pub(crate) fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_standard_pq_algorithm_names() {
        assert_eq!(SIGNING_ALGORITHM, "ML-DSA-65");
        assert_eq!(KEM_ALGORITHM, "ML-KEM-768");
        assert_eq!(TLS_KEY_EXCHANGE_GROUP, "X25519MLKEM768");
    }

    #[test]
    fn base64url_rejects_padding_invalid_chars_and_nonzero_trailing_bits() {
        assert_eq!(decode_base64url_canonical(""), Some(Vec::new()));
        assert_eq!(decode_base64url_canonical("Zg"), Some(b"f".to_vec()));
        // "Zh" has non-zero unused trailing bits for a single byte ("f" encodes to "Zg").
        assert_eq!(decode_base64url_canonical("Zh"), None);
        assert_eq!(decode_base64url_canonical("Zg=="), None);
        assert_eq!(decode_base64url_canonical("ab+c"), None);
        assert_eq!(decode_base64url_canonical("ab/c"), None);
        assert_eq!(decode_base64url_canonical("a"), None);
    }
}
