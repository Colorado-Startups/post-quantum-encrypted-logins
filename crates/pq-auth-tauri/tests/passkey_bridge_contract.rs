use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::{Keypair, MlDsa65, Seed, Signer, SigningKey};
use pq_auth_native::{
    AuthHttpTransport, AuthenticationResponseJson, BrowserLauncher, Clock, InMemorySecretStore,
    MlDsa65Keyring, MlDsa65PublicKey, NativePasskeyProvider, PasskeyError,
    PublicKeyCredentialCreationOptionsJson, PublicKeyCredentialRequestOptionsJson,
    RegistrationResponseJson, SessionConfig, SessionError, SessionManager,
    SystemBrowserAuthOptions, TokenEndpointResponse, TokenExchangeRequest, TokenRefreshRequest,
    TokenRevokeRequest,
};
use pq_auth_tauri::{
    IOS_COMMAND_AUTHENTICATE_PASSKEY, IOS_COMMAND_CHECK_PASSKEY_AVAILABILITY,
    IOS_COMMAND_REGISTER_PASSKEY, IOS_COMMAND_START_WEB_AUTH, IosChannelError, IosMobileChannel,
    IosPasskeyProvider, IosSystemBrowserAuth,
};
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

const FIXTURE_JSON: &str = include_str!("../../../test/shared/webauthn-dto-vectors.json");
const ISSUER: &str = "https://auth.example.org";
const AUDIENCE: &str = "https://api.example.org";
const CLIENT_ID: &str = "ios-app";
const KID: &str = "ios-k1";
const START_TIME: i64 = 1_766_800_000;

#[derive(Clone, Default)]
struct ScriptedIosChannel {
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    next_response: Arc<Mutex<Option<Result<Value, IosChannelError>>>>,
    callback_override: Arc<Mutex<Option<String>>>,
    captured_nonce: Arc<Mutex<Option<String>>>,
}

impl IosMobileChannel for ScriptedIosChannel {
    fn invoke_json(&self, command: &str, payload: &Value) -> Result<Value, IosChannelError> {
        self.calls.lock().unwrap().push((command.to_owned(), payload.clone()));
        if let Some(scripted) = self.next_response.lock().unwrap().take() {
            return scripted;
        }
        if command == IOS_COMMAND_START_WEB_AUTH {
            let auth_url = Url::parse(payload["authorizeUrl"].as_str().unwrap()).unwrap();
            let mut state = None;
            let mut redirect_uri = None;
            let mut nonce = None;
            for (k, v) in auth_url.query_pairs() {
                match k.as_ref() {
                    "state" => state = Some(v.into_owned()),
                    "redirect_uri" => redirect_uri = Some(v.into_owned()),
                    "nonce" => nonce = Some(v.into_owned()),
                    _ => {}
                }
            }
            *self.captured_nonce.lock().unwrap() = nonce;
            let callback_url = self.callback_override.lock().unwrap().take().unwrap_or_else(|| {
                format!("{}?code=ios-code-77&state={}", redirect_uri.unwrap(), state.unwrap())
            });
            return Ok(json!({ "callbackUrl": callback_url }));
        }
        if command == IOS_COMMAND_CHECK_PASSKEY_AVAILABILITY {
            return Ok(json!({ "available": true, "platform": "ios" }));
        }
        Err(IosChannelError::new("not_supported", "no scripted response"))
    }
}

struct NoopLauncher;
impl BrowserLauncher for NoopLauncher {
    fn open_authorize_url(&self, _url: &str) -> Result<(), SessionError> {
        unreachable!("IosSystemBrowserAuth should bypass desktop launcher")
    }
}

#[derive(Clone)]
struct ManualClock(i64);
impl Clock for ManualClock {
    fn now_seconds(&self) -> Result<i64, SessionError> {
        Ok(self.0)
    }
}

struct IosTestTransport {
    sk: SigningKey<MlDsa65>,
    nonce: Arc<Mutex<Option<String>>>,
    expected_redirect: &'static str,
}

impl AuthHttpTransport for IosTestTransport {
    fn exchange_code(
        &self,
        request: &TokenExchangeRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError> {
        assert_eq!(request.code, "ios-code-77");
        assert_eq!(request.redirect_uri, self.expected_redirect);
        let payload = json!({
            "sub": "member_ios",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "emailVerified": true,
            "email": "ios@example.org",
            "displayName": "iOS Member",
            "scopes": ["openid", "profile", "email"],
            "jti": "jti-ios-1",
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
            "sub": "member_ios",
            "aud": CLIENT_ID,
            "nonce": self.nonce.lock().unwrap().clone().unwrap(),
            "email_verified": true,
            "email": "ios@example.org",
            "name": "iOS Member",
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
            refresh_token: Some(Zeroizing::new("rt-ios-1".to_owned())),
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
fn ios_universal_link_browser_auth_forwards_ephemeral_flag_and_logs_in() {
    let seed = Seed::from([77u8; 32]);
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let pk = MlDsa65PublicKey::from_raw_bytes(sk.verifying_key().encode().as_slice()).unwrap();
    let mut keyring = MlDsa65Keyring::new();
    keyring.insert(KID, pk).unwrap();

    let channel = ScriptedIosChannel::default();
    let redirect = "https://auth.example.org/native/callback";
    let browser_auth =
        IosSystemBrowserAuth::with_universal_link(channel.clone(), redirect).unwrap();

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
        IosTestTransport { sk, nonce: channel.captured_nonce.clone(), expected_redirect: redirect },
        NoopLauncher,
        ManualClock(START_TIME),
    )
    .unwrap();

    let summary = mgr
        .start_login_with_browser_auth(
            &browser_auth,
            SystemBrowserAuthOptions { prefers_ephemeral_session: true },
        )
        .unwrap();
    assert!(summary.authenticated);
    assert_eq!(summary.member_id.as_deref(), Some("member_ios"));

    let calls = channel.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, IOS_COMMAND_START_WEB_AUTH);
    assert_eq!(calls[0].1["callbackHost"], "auth.example.org");
    assert_eq!(calls[0].1["callbackPath"], "/native/callback");
    assert_eq!(calls[0].1["prefersEphemeralWebBrowserSession"], true);
}

#[test]
fn ios_custom_scheme_handles_cancellation_and_host_mismatch() {
    let channel = ScriptedIosChannel::default();
    let browser_auth = IosSystemBrowserAuth::with_custom_scheme(
        channel.clone(),
        "org.example.app",
        "org.example.app:/oauth/callback",
    )
    .unwrap();

    let req = pq_auth_native::SystemBrowserAuthRequest {
        authorization_endpoint: "https://auth.example.org/authorize".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scopes: vec!["openid".to_owned()],
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
        state: Zeroizing::new("expected-state-123".to_owned()),
        nonce: None,
        allow_http_loopback: false,
        options: SystemBrowserAuthOptions { prefers_ephemeral_session: false },
    };

    *channel.next_response.lock().unwrap() =
        Some(Err(IosChannelError::new("user_cancelled", "cancelled")));
    assert_eq!(
        pq_auth_native::SystemBrowserAuth::authorize(&browser_auth, &req).unwrap_err(),
        SessionError::LoginCancelled
    );

    *channel.callback_override.lock().unwrap() =
        Some("org.evil.app:/oauth/callback?code=x&state=expected-state-123".to_owned());
    assert!(pq_auth_native::SystemBrowserAuth::authorize(&browser_auth, &req).is_err());

    assert!(
        IosSystemBrowserAuth::with_custom_scheme(
            channel,
            "https",
            "https://auth.example.org/callback"
        )
        .is_err()
    );
}

#[test]
fn ios_passkey_provider_round_trips_webauthn_dto_vectors() {
    let fixture: Value = serde_json::from_str(FIXTURE_JSON).unwrap();
    let creation: PublicKeyCredentialCreationOptionsJson =
        serde_json::from_value(fixture["creation_options"].clone()).unwrap();
    let request: PublicKeyCredentialRequestOptionsJson =
        serde_json::from_value(fixture["request_options"].clone()).unwrap();

    let channel = ScriptedIosChannel::default();
    let provider = IosPasskeyProvider::new(channel.clone());
    assert!(provider.is_available());

    *channel.next_response.lock().unwrap() =
        Some(Ok(fixture["ml_dsa_65"]["registration_response"].clone()));
    let got_reg: RegistrationResponseJson = provider.register_passkey(&creation).unwrap();
    assert_eq!(
        serde_json::to_value(&got_reg).unwrap(),
        fixture["ml_dsa_65"]["registration_response"]
    );

    *channel.next_response.lock().unwrap() =
        Some(Ok(fixture["es256"]["authentication_response"].clone()));
    let got_auth: AuthenticationResponseJson = provider.authenticate_passkey(&request).unwrap();
    assert_eq!(
        serde_json::to_value(&got_auth).unwrap(),
        fixture["es256"]["authentication_response"]
    );

    *channel.next_response.lock().unwrap() =
        Some(Err(IosChannelError::new("duplicate_credential", "exists")));
    assert_eq!(
        provider.register_passkey(&creation).unwrap_err(),
        PasskeyError::DuplicateCredential
    );

    let calls = channel.calls.lock().unwrap();
    assert_eq!(calls[1].0, IOS_COMMAND_REGISTER_PASSKEY);
    assert_eq!(calls[2].0, IOS_COMMAND_AUTHENTICATE_PASSKEY);
    assert_eq!(calls[1].1, fixture["creation_options"]);
    assert_eq!(calls[2].1, fixture["request_options"]);
}

#[test]
fn ios_swift_plugin_package_and_symbols_match_contract() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let package_swift = std::fs::read_to_string(manifest_dir.join("ios/Package.swift")).unwrap();
    let plugin_swift = std::fs::read_to_string(
        manifest_dir.join("ios/Sources/PqAuthTauriPlugin/PqAuthPlugin.swift"),
    )
    .unwrap();
    let models_swift = std::fs::read_to_string(
        manifest_dir.join("ios/Sources/PqAuthTauriPlugin/PasskeyModels.swift"),
    )
    .unwrap();

    assert!(package_swift.contains("name: \"pq-auth-tauri\""));
    assert!(package_swift.contains("type: .static"));
    assert!(plugin_swift.contains("@_cdecl(\"init_plugin_pq_auth_tauri\")"));
    assert!(plugin_swift.contains("ASWebAuthenticationSession"));
    assert!(plugin_swift.contains("prefersEphemeralWebBrowserSession"));
    assert!(plugin_swift.contains("ASAuthorizationController"));
    assert!(models_swift.contains("clientDataJSON"));
    assert!(models_swift.contains("attestationObject"));
    assert!(models_swift.contains("authenticatorData"));
    assert!(models_swift.contains("isValidRpId"));
    assert!(models_swift.contains("allowedUserVerificationValues"));
    assert!(models_swift.contains("supportsPlatformRegistrationAlgorithms"));
    assert!(plugin_swift.contains("supportsPlatformRegistrationAlgorithms"));
    assert!(plugin_swift.contains("excludeCredentials requires iOS 17.4+ or macOS 14.4+"));
    assert!(!plugin_swift.contains("compactMap { descriptor in"));
}

#[test]
fn ios_channel_error_from_rejected_preserves_swift_error_codes() {
    let err = pq_auth_tauri::ios_channel_error_from_rejected(
        Some("user_cancelled".to_owned()),
        Some("cancelled".to_owned()),
    );
    assert_eq!(err.code, "user_cancelled");
    assert_eq!(err.message, "cancelled");

    let fallback = pq_auth_tauri::ios_channel_error_from_rejected(None, None);
    assert_eq!(fallback.code, "platform_error");
    assert_eq!(fallback.message, "iOS plugin command rejected");
}
