use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pq_auth_native::{
    MlDsa65Keyring, VerifyAssertionOptions, VerifyError, VerifyIdTokenOptions,
    derive_s256_challenge, verify_oidc_id_token, verify_pkce_s256, verify_v2_assertion,
};
use serde::Deserialize;

const FIXTURE_JSON: &str = include_str!("../../../test/shared/pq-v2-vectors.json");

#[derive(Debug, Deserialize)]
struct Fixture {
    kid: String,
    now_seconds: i64,
    jwks: serde_json::Value,
    v2_assertion: V2AssertionVector,
    oidc_id_token: OidcIdTokenVector,
    pkce_s256: Vec<PkceVector>,
}

#[derive(Debug, Deserialize)]
struct V2AssertionVector {
    token: String,
    expected_iss: String,
    expected_aud: String,
    expected_sub: String,
    expected_email: String,
    expected_display_name: String,
    expected_scopes: Vec<String>,
    expected_jti: String,
    expected_iat: i64,
    expected_exp: i64,
}

#[derive(Debug, Deserialize)]
struct OidcIdTokenVector {
    token: String,
    expected_iss: String,
    expected_aud: String,
    expected_sub: String,
    expected_nonce: String,
    expected_email: String,
    expected_name: String,
    expected_auth_time: i64,
    expected_iat: i64,
    expected_exp: i64,
}

#[derive(Debug, Deserialize)]
struct PkceVector {
    code_verifier: String,
    code_challenge: String,
}

fn flip_last_segment_byte(token: &str) -> String {
    let mut parts: Vec<&str> = token.split('.').collect();
    let sig_b64 = parts.pop().unwrap();
    let mut sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
    sig[0] ^= 0x01;
    let mutated = URL_SAFE_NO_PAD.encode(&sig);
    format!("{}.{mutated}", parts.join("."))
}

#[test]
fn verifies_ts_signed_v2_assertion_and_rejects_mutations() {
    let fixture: Fixture = serde_json::from_str(FIXTURE_JSON).unwrap();
    let keyring = MlDsa65Keyring::from_jwks_json(&fixture.jwks.to_string()).unwrap();
    let v = &fixture.v2_assertion;
    let expected_aud = [v.expected_aud.as_str()];
    let expected_scopes: Vec<&str> = v.expected_scopes.iter().map(String::as_str).collect();

    let mut opts = VerifyAssertionOptions::new(&v.expected_iss, &expected_aud);
    opts.expected_sub = Some(&v.expected_sub);
    opts.expected_scopes = &expected_scopes;
    opts.now_seconds = Some(fixture.now_seconds + 10);

    let verified = verify_v2_assertion(&v.token, &keyring, &opts).unwrap();
    assert_eq!(verified.version, "v2");
    assert_eq!(verified.algorithm, "ML-DSA-65");
    assert_eq!(verified.kid, fixture.kid);
    assert_eq!(verified.claims.sub, v.expected_sub);
    assert_eq!(verified.claims.email.as_deref(), Some(v.expected_email.as_str()));
    assert_eq!(verified.claims.display_name.as_deref(), Some(v.expected_display_name.as_str()));
    assert_eq!(verified.claims.jti.as_deref(), Some(v.expected_jti.as_str()));
    assert_eq!(verified.claims.iat, v.expected_iat);
    assert_eq!(verified.claims.exp, v.expected_exp);
    assert_eq!(verified.claims.scopes, v.expected_scopes);

    // Forged signature rejected.
    let forged = flip_last_segment_byte(&v.token);
    assert_eq!(verify_v2_assertion(&forged, &keyring, &opts), Err(VerifyError::InvalidSignature));

    // Expired timestamp rejected.
    let mut expired_opts = opts;
    expired_opts.now_seconds = Some(v.expected_exp + 60);
    assert_eq!(
        verify_v2_assertion(&v.token, &keyring, &expired_opts),
        Err(VerifyError::TokenExpired)
    );

    // Wrong issuer rejected.
    let mut bad_iss_opts = opts;
    bad_iss_opts.expected_iss = "https://wrong.example.org";
    assert_eq!(
        verify_v2_assertion(&v.token, &keyring, &bad_iss_opts),
        Err(VerifyError::IssuerMismatch)
    );

    // Wrong audience rejected.
    let wrong_aud = ["https://wrong.example.org"];
    let mut bad_aud_opts = opts;
    bad_aud_opts.expected_aud = &wrong_aud;
    assert_eq!(
        verify_v2_assertion(&v.token, &keyring, &bad_aud_opts),
        Err(VerifyError::AudienceMismatch)
    );
}

#[test]
fn verifies_ts_signed_oidc_id_token_and_rejects_mutations() {
    let fixture: Fixture = serde_json::from_str(FIXTURE_JSON).unwrap();
    let keyring = MlDsa65Keyring::from_jwks_json(&fixture.jwks.to_string()).unwrap();
    let id = &fixture.oidc_id_token;

    let mut opts = VerifyIdTokenOptions::new(&id.expected_iss, &id.expected_aud);
    opts.expected_nonce = Some(&id.expected_nonce);
    opts.now_seconds = Some(fixture.now_seconds + 10);

    let verified = verify_oidc_id_token(&id.token, &keyring, &opts).unwrap();
    assert_eq!(verified.alg, "ML-DSA-65");
    assert_eq!(verified.kid, fixture.kid);
    assert_eq!(verified.claims.sub, id.expected_sub);
    assert_eq!(verified.claims.nonce.as_deref(), Some(id.expected_nonce.as_str()));
    assert_eq!(verified.claims.email.as_deref(), Some(id.expected_email.as_str()));
    assert_eq!(verified.claims.email_verified, Some(true));
    assert_eq!(verified.claims.name.as_deref(), Some(id.expected_name.as_str()));
    assert_eq!(verified.claims.auth_time, Some(id.expected_auth_time));
    assert_eq!(verified.claims.iat, id.expected_iat as f64);
    assert_eq!(verified.claims.exp, id.expected_exp as f64);

    // Forged signature rejected.
    let forged = flip_last_segment_byte(&id.token);
    assert_eq!(verify_oidc_id_token(&forged, &keyring, &opts), Err(VerifyError::InvalidSignature));

    // Wrong nonce rejected.
    let mut bad_nonce_opts = opts;
    bad_nonce_opts.expected_nonce = Some("wrong-nonce");
    assert_eq!(
        verify_oidc_id_token(&id.token, &keyring, &bad_nonce_opts),
        Err(VerifyError::NonceMismatch)
    );

    // Expired token rejected.
    let mut expired_opts = opts;
    expired_opts.now_seconds = Some(id.expected_exp + 60);
    assert_eq!(
        verify_oidc_id_token(&id.token, &keyring, &expired_opts),
        Err(VerifyError::TokenExpired)
    );

    // Wrong issuer rejected.
    let mut bad_iss_opts = opts;
    bad_iss_opts.expected_iss = "https://wrong.example.org";
    assert_eq!(
        verify_oidc_id_token(&id.token, &keyring, &bad_iss_opts),
        Err(VerifyError::IssuerMismatch)
    );

    // Wrong audience rejected.
    let mut bad_aud_opts = opts;
    bad_aud_opts.expected_aud = "wrong-client";
    assert_eq!(
        verify_oidc_id_token(&id.token, &keyring, &bad_aud_opts),
        Err(VerifyError::AudienceMismatch)
    );
}

#[test]
fn verifies_shared_pkce_s256_vectors() {
    let fixture: Fixture = serde_json::from_str(FIXTURE_JSON).unwrap();
    assert!(fixture.pkce_s256.len() >= 2);
    for vec in &fixture.pkce_s256 {
        assert_eq!(derive_s256_challenge(&vec.code_verifier).unwrap(), vec.code_challenge);
        assert!(verify_pkce_s256(&vec.code_verifier, &vec.code_challenge));
    }
}
