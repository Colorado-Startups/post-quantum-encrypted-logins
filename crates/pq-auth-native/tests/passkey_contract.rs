use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::{Keypair, MlDsa65, Seed, Signer, SigningKey};
use pq_auth_native::{
    AuthHttpTransport, AuthenticationResponseJson, BrowserCallbackMode, BrowserLauncher,
    COSE_ALG_EDDSA, COSE_ALG_ES256, COSE_ALG_ML_DSA_44, COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_87,
    Clock, CoseAlgorithm, InMemorySecretStore, LoopbackConfig, LoopbackError,
    LoopbackSystemBrowserAuth, MlDsa65Keyring, MlDsa65PublicKey, MockPasskeyProvider,
    NativePasskeyProvider, PasskeyError, PubKeyCredParam, PublicKeyCredentialCreationOptionsJson,
    PublicKeyCredentialDescriptor, PublicKeyCredentialRequestOptionsJson, RegistrationResponseJson,
    SessionConfig, SessionError, SessionManager, SystemBrowserAuth, SystemBrowserAuthOptions,
    SystemBrowserAuthRequest, TokenEndpointResponse, TokenExchangeRequest, TokenRefreshRequest,
    TokenRevokeRequest, build_authorize_url_for_redirect, build_client_data_json,
    default_pub_key_cred_params, has_pq_first_order, is_valid_rfc8252_private_use_scheme,
    parse_authorization_callback_url, post_quantum_only_pub_key_cred_params, validate_rp_id,
};
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

const FIXTURE_JSON: &str = include_str!("../../../test/shared/webauthn-dto-vectors.json");
const ISSUER: &str = "https://auth.example.org";
const AUDIENCE: &str = "https://api.example.org";
const CLIENT_ID: &str = "native-desktop";
const KID: &str = "pq10-k1";
const START_TIME: i64 = 1_766_800_000;

fn load_fixture() -> Value {
    serde_json::from_str(FIXTURE_JSON).unwrap()
}

#[test]
fn round_trips_shared_webauthn_dto_vectors_exact_json() {
    let fixture = load_fixture();

    for key in ["creation_options", "creation_options_pq_only"] {
        let expected = &fixture[key];
        let parsed: PublicKeyCredentialCreationOptionsJson =
            serde_json::from_value(expected.clone()).unwrap();
        parsed.validate().unwrap();
        assert!(has_pq_first_order(&parsed.pub_key_cred_params));
        let reencoded = serde_json::to_value(&parsed).unwrap();
        assert_eq!(&reencoded, expected, "JSON mismatch for {key}");
    }

    let expected_req = &fixture["request_options"];
    let parsed_req: PublicKeyCredentialRequestOptionsJson =
        serde_json::from_value(expected_req.clone()).unwrap();
    parsed_req.validate().unwrap();
    assert_eq!(&serde_json::to_value(&parsed_req).unwrap(), expected_req);

    for case in ["ml_dsa_65", "es256"] {
        let expected_reg = &fixture[case]["registration_response"];
        let parsed_reg: RegistrationResponseJson =
            serde_json::from_value(expected_reg.clone()).unwrap();
        parsed_reg.validate().unwrap();
        assert_eq!(&serde_json::to_value(&parsed_reg).unwrap(), expected_reg);

        let expected_auth = &fixture[case]["authentication_response"];
        let parsed_auth: AuthenticationResponseJson =
            serde_json::from_value(expected_auth.clone()).unwrap();
        parsed_auth.validate().unwrap();
        assert_eq!(&serde_json::to_value(&parsed_auth).unwrap(), expected_auth);
    }
}

#[test]
fn advertises_pq_cose_algorithms_ahead_of_classical_fallbacks() {
    let defaults: Vec<i32> = default_pub_key_cred_params().into_iter().map(|p| p.alg).collect();
    assert_eq!(
        defaults,
        vec![
            COSE_ALG_ML_DSA_65,
            COSE_ALG_ML_DSA_44,
            COSE_ALG_ML_DSA_87,
            COSE_ALG_EDDSA,
            COSE_ALG_ES256,
        ]
    );
    let pq_only: Vec<i32> =
        post_quantum_only_pub_key_cred_params().into_iter().map(|p| p.alg).collect();
    assert_eq!(pq_only, vec![COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_44, COSE_ALG_ML_DSA_87]);

    assert!(has_pq_first_order(&default_pub_key_cred_params()));
    assert!(has_pq_first_order(&post_quantum_only_pub_key_cred_params()));

    let classical_first = vec![
        PubKeyCredParam::new(CoseAlgorithm::Es256),
        PubKeyCredParam::new(CoseAlgorithm::MlDsa65),
    ];
    assert!(!has_pq_first_order(&classical_first));
    assert!(!has_pq_first_order(&[PubKeyCredParam::new(CoseAlgorithm::EdDsa)]));
    assert!(!has_pq_first_order(&[]));

    assert!(serde_json::from_value::<CoseAlgorithm>(json!(-999)).is_err());
    assert_eq!(serde_json::to_value(CoseAlgorithm::MlDsa65).unwrap(), json!(-49));
}

#[test]
fn mock_passkey_provider_records_options_and_rejects_malformed_inputs() {
    let fixture = load_fixture();
    let creation: PublicKeyCredentialCreationOptionsJson =
        serde_json::from_value(fixture["creation_options"].clone()).unwrap();
    let reg_resp: RegistrationResponseJson =
        serde_json::from_value(fixture["ml_dsa_65"]["registration_response"].clone()).unwrap();
    let req: PublicKeyCredentialRequestOptionsJson =
        serde_json::from_value(fixture["request_options"].clone()).unwrap();
    let auth_resp: AuthenticationResponseJson =
        serde_json::from_value(fixture["ml_dsa_65"]["authentication_response"].clone()).unwrap();

    let mock = MockPasskeyProvider::new(true);
    assert!(mock.is_available());
    mock.set_registration_result(Ok(reg_resp.clone()));
    mock.set_authentication_result(Ok(auth_resp.clone()));

    let got_reg = mock.register_passkey(&creation).unwrap();
    let got_auth = mock.authenticate_passkey(&req).unwrap();
    assert_eq!(got_reg, reg_resp);
    assert_eq!(got_auth, auth_resp);
    assert_eq!(mock.recorded_creations().len(), 1);
    assert_eq!(mock.recorded_requests().len(), 1);

    // Malformed creation options fail fast.
    let mut bad_creation = creation.clone();
    bad_creation.rp.id = "https://auth.example.org".to_owned();
    assert!(matches!(mock.register_passkey(&bad_creation), Err(PasskeyError::InvalidOptions(_))));

    bad_creation = creation.clone();
    bad_creation.pub_key_cred_params.clear();
    assert!(matches!(mock.register_passkey(&bad_creation), Err(PasskeyError::InvalidOptions(_))));

    bad_creation = creation.clone();
    bad_creation.exclude_credentials =
        Some(vec![PublicKeyCredentialDescriptor::public_key("not+valid/b64==")]);
    assert!(matches!(mock.register_passkey(&bad_creation), Err(PasskeyError::InvalidOptions(_))));

    bad_creation = creation.clone();
    bad_creation.user.id = URL_SAFE_NO_PAD.encode([0x42u8; 65]);
    assert!(matches!(mock.register_passkey(&bad_creation), Err(PasskeyError::InvalidOptions(_))));

    // Malformed response rejected by provider validation.
    let mut bad_resp = reg_resp.clone();
    bad_resp.raw_id = Some("different".to_owned());
    mock.set_registration_result(Ok(bad_resp));
    assert!(matches!(mock.register_passkey(&creation), Err(PasskeyError::InvalidResponse(_))));

    let mut wrong_type = auth_resp.clone();
    wrong_type.kind = "password".to_owned();
    mock.set_authentication_result(Ok(wrong_type));
    assert!(matches!(mock.authenticate_passkey(&req), Err(PasskeyError::InvalidResponse(_))));

    // RP ID and clientDataJSON helper validation.
    assert!(validate_rp_id("auth.example.org").is_ok());
    assert!(validate_rp_id("localhost").is_ok());
    assert!(validate_rp_id("auth.example.org:443").is_err());
    assert!(validate_rp_id("*.example.org").is_err());

    let cd =
        build_client_data_json("webauthn.create", &creation.challenge, "https://auth.example.org")
            .unwrap();
    let cd_val: Value = serde_json::from_str(&cd).unwrap();
    assert_eq!(cd_val["type"], "webauthn.create");
    assert_eq!(cd_val["origin"], "https://auth.example.org");
    assert_eq!(cd_val["crossOrigin"], false);
    assert!(
        build_client_data_json("webauthn.create", &creation.challenge, "http://auth.example.org")
            .is_err()
    );

    let unavailable = MockPasskeyProvider::new(false);
    assert!(!unavailable.is_available());
    assert!(matches!(unavailable.register_passkey(&creation), Err(PasskeyError::NotSupported(_))));
}

#[test]
fn parses_universal_link_and_custom_scheme_callbacks_with_strict_checks() {
    let expected_uri = "https://auth.example.org/ios/callback";
    let expected_state = "state-value-1234567890-abcdef";
    let ok = parse_authorization_callback_url(
        "https://auth.example.org/ios/callback?code=code-xyz&state=state-value-1234567890-abcdef",
        expected_uri,
        expected_state,
    )
    .unwrap();
    assert_eq!(ok.code(), "code-xyz");
    assert_eq!(ok.state(), expected_state);
    assert_eq!(ok.redirect_uri(), expected_uri);
    let dbg = format!("{ok:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("code-xyz"));
    assert!(!dbg.contains(expected_state));

    // Constant-time state mismatch checked before error/code.
    let err = parse_authorization_callback_url(
        "https://auth.example.org/ios/callback?error=access_denied&state=wrong-state",
        expected_uri,
        expected_state,
    )
    .unwrap_err();
    assert_eq!(err, SessionError::Loopback(LoopbackError::StateMismatch));

    // Valid state with OAuth error surfaces OAuthError.
    let err = parse_authorization_callback_url(
        "https://auth.example.org/ios/callback?error=access_denied&error_description=denied&state=state-value-1234567890-abcdef",
        expected_uri,
        expected_state,
    )
    .unwrap_err();
    assert_eq!(
        err,
        SessionError::Loopback(LoopbackError::OAuthError {
            error: "access_denied".to_owned(),
            error_description: Some("denied".to_owned()),
        })
    );

    // Duplicate params, fragments, wrong host/path rejected.
    for bad in [
        "https://auth.example.org/ios/callback?code=a&code=b&state=state-value-1234567890-abcdef",
        "https://auth.example.org/ios/callback?code=a&state=state-value-1234567890-abcdef#frag",
        "https://evil.example.org/ios/callback?code=a&state=state-value-1234567890-abcdef",
        "https://auth.example.org/other?code=a&state=state-value-1234567890-abcdef",
    ] {
        assert!(parse_authorization_callback_url(bad, expected_uri, expected_state).is_err());
    }

    // RFC 8252 reverse-DNS custom scheme validation and authorize URL builder.
    assert!(is_valid_rfc8252_private_use_scheme("org.example.app"));
    assert!(!is_valid_rfc8252_private_use_scheme("https"));
    assert!(!is_valid_rfc8252_private_use_scheme("myapp"));

    let req = SystemBrowserAuthRequest {
        authorization_endpoint: "https://auth.example.org/authorize".to_owned(),
        client_id: "ios-app".to_owned(),
        scopes: vec!["openid".to_owned(), "profile".to_owned()],
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
        state: Zeroizing::new(expected_state.to_owned()),
        nonce: Some(Zeroizing::new("nonce-secret-123".to_owned())),
        allow_http_loopback: false,
        options: SystemBrowserAuthOptions { prefers_ephemeral_session: true },
    };
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains(expected_state));
    assert!(!req_dbg.contains("nonce-secret-123"));

    let url = build_authorize_url_for_redirect(
        &req,
        "org.example.app:/oauth/callback",
        Some("org.example.app"),
    )
    .unwrap();
    assert!(url.contains("redirect_uri=org.example.app%3A%2Foauth%2Fcallback"));
    assert!(url.contains("code_challenge_method=S256"));
}

#[derive(Clone)]
struct ManualClock(i64);

impl Clock for ManualClock {
    fn now_seconds(&self) -> Result<i64, SessionError> {
        Ok(self.0)
    }
}

#[derive(Clone, Default)]
struct TestLoopbackLauncher {
    captured_nonce: Arc<Mutex<Option<String>>>,
}

impl BrowserLauncher for TestLoopbackLauncher {
    fn open_authorize_url(&self, url: &str) -> Result<(), SessionError> {
        let parsed = Url::parse(url).unwrap();
        let mut redirect_uri = None;
        let mut state = None;
        let mut nonce = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "redirect_uri" => redirect_uri = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "nonce" => nonce = Some(v.into_owned()),
                _ => {}
            }
        }
        *self.captured_nonce.lock().unwrap() = nonce;
        let redirect = Url::parse(&redirect_uri.unwrap()).unwrap();
        let port = redirect.port().unwrap();
        let path = redirect.path().to_owned();
        let state = state.unwrap();
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let req = format!(
                "GET {path}?code=loopback-code-42&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
        });
        Ok(())
    }
}

struct TestTransport {
    sk: SigningKey<MlDsa65>,
    nonce: Arc<Mutex<Option<String>>>,
}

impl AuthHttpTransport for TestTransport {
    fn exchange_code(
        &self,
        request: &TokenExchangeRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError> {
        assert_eq!(request.code, "loopback-code-42");
        assert!(request.redirect_uri.starts_with("http://127.0.0.1:"));
        let payload = json!({
            "sub": "member_pq10",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "emailVerified": true,
            "email": "alice@example.org",
            "displayName": "Alice Example",
            "scopes": ["openid", "profile", "email"],
            "jti": "jti-pq10-1",
            "iat": START_TIME,
            "exp": START_TIME + 300
        });
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let a_in = format!("v2.{KID}.{p_b64}");
        let a_sig = self.sk.sign(a_in.as_bytes()).encode();
        let access = format!("{a_in}.{}", URL_SAFE_NO_PAD.encode(a_sig.as_slice()));

        let header = json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": KID });
        let id_payload = json!({
            "iss": ISSUER,
            "sub": "member_pq10",
            "aud": CLIENT_ID,
            "nonce": self.nonce.lock().unwrap().clone().unwrap(),
            "email_verified": true,
            "email": "alice@example.org",
            "name": "Alice Example",
            "iat": START_TIME,
            "exp": START_TIME + 300
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap().as_bytes());
        let idp_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&id_payload).unwrap().as_bytes());
        let id_in = format!("{h_b64}.{idp_b64}");
        let id_sig = self.sk.sign(id_in.as_bytes()).encode();
        let id_token = format!("{id_in}.{}", URL_SAFE_NO_PAD.encode(id_sig.as_slice()));

        Ok(TokenEndpointResponse {
            access_token: Zeroizing::new(access),
            token_type: "Bearer".to_owned(),
            expires_in: Some(300),
            refresh_token: Some(Zeroizing::new("rt-pq10-1".to_owned())),
            id_token: Some(Zeroizing::new(id_token)),
            scope: Some("openid profile email".to_owned()),
        })
    }

    fn refresh_token(
        &self,
        _request: &TokenRefreshRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError> {
        Err(SessionError::RefreshUnavailable)
    }

    fn revoke_session(&self, _request: &TokenRevokeRequest<'_>) -> Result<(), SessionError> {
        Ok(())
    }
}

#[test]
fn loopback_system_browser_auth_completes_session_manager_login() {
    let seed = Seed::from([42u8; 32]);
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let pk = MlDsa65PublicKey::from_raw_bytes(sk.verifying_key().encode().as_slice()).unwrap();
    let mut keyring = MlDsa65Keyring::new();
    keyring.insert(KID, pk).unwrap();

    let launcher = TestLoopbackLauncher::default();
    let browser_auth = LoopbackSystemBrowserAuth::new(
        LoopbackConfig { timeout: Duration::from_secs(5), ..LoopbackConfig::default() },
        launcher.clone(),
    );
    assert!(matches!(browser_auth.callback_mode(), BrowserCallbackMode::Loopback { .. }));

    let cfg = SessionConfig::new(
        ISSUER,
        "https://auth.example.org/api/federation/authorize",
        "https://auth.example.org/api/federation/token",
        CLIENT_ID,
        AUDIENCE,
    );
    let mgr = SessionManager::with_clock(
        cfg,
        keyring,
        InMemorySecretStore::new(),
        TestTransport { sk, nonce: launcher.captured_nonce.clone() },
        launcher,
        ManualClock(START_TIME),
    )
    .unwrap();

    let summary = mgr
        .start_login_with_browser_auth(&browser_auth, SystemBrowserAuthOptions::default())
        .unwrap();
    assert!(summary.authenticated);
    assert_eq!(summary.member_id.as_deref(), Some("member_pq10"));
    assert!(summary.email_verified);
}
