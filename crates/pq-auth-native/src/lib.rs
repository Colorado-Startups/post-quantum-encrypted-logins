//! Native authentication bridge foundations for Mac, Windows, Linux, and iOS.
//!
//! Subsequent roadmap cards implement RFC 8252 loopback PKCE, platform Passkey
//! bridges, OS Keychain / Credential Manager storage, and `ML-DSA-65` session
//! assertion verification so tokens never cross into WebView JavaScript.

#![forbid(unsafe_code)]

/// NIST FIPS 204 digital signature algorithm for versioned `v2` assertions.
pub const SIGNING_ALGORITHM: &str = "ML-DSA-65";

/// NIST FIPS 203 key encapsulation mechanism for `pqe1` envelope encryption.
pub const KEM_ALGORITHM: &str = "ML-KEM-768";

/// Hybrid post-quantum TLS 1.3 key exchange group expected at the edge.
pub const TLS_KEY_EXCHANGE_GROUP: &str = "X25519MLKEM768";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_standard_pq_algorithm_names() {
        assert_eq!(SIGNING_ALGORITHM, "ML-DSA-65");
        assert_eq!(KEM_ALGORITHM, "ML-KEM-768");
        assert_eq!(TLS_KEY_EXCHANGE_GROUP, "X25519MLKEM768");
    }
}
