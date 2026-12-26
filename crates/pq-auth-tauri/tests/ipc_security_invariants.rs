use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::{Keypair, MlDsa65, Seed, Signer, SigningKey};
use pq_auth_native::{
    AuthHttpTransport, BrowserLauncher, Clock, InMemorySecretStore, MlDsa65Keyring,
    MlDsa65PublicKey, SessionConfig, SessionError, SessionManager, SessionSummary,
    TokenEndpointResponse, TokenExchangeRequest, TokenRefreshRequest, TokenRevokeRequest,
};
use pq_auth_tauri::{
    AuthHeaderMode, AuthenticatedFetchRequest, AuthenticatedFetchResponse, AuthenticatedHttpClient,
    HttpMethod, IPC_COMMANDS, IpcError, LogoutResponse, OriginAllowlist, PqAuthBridge,
    PqAuthBridgeApi, PqAuthBridgeConfig, ProxyWireRequest, VERIFIED_SESSION_HEADER,
};
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

const ISSUER: &str = "https://auth.example.org";
const AUDIENCE: &str = "https://api.example.org";
const CLIENT_ID: &str = "tauri-desktop";
const KID: &str = "tauri-k1";
const START_TIME: i64 = 1_766_700_000;

const FORBIDDEN_JSON_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "cookie",
    "set_cookie",
    "set-cookie",
    "authorization",
    "x-cs-verified-session",
    "private_key",
    "secret",
    "password",
    "code_verifier",
];

fn test_keypair() -> (SigningKey<MlDsa65>, MlDsa65Keyring) {
    let seed = Seed::from([19u8; 32]);
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let pk_bytes = sk.verifying_key().encode();
    let pk = MlDsa65PublicKey::from_raw_bytes(pk_bytes.as_slice()).unwrap();
    let mut keyring = MlDsa65Keyring::new();
    keyring.insert(KID, pk).unwrap();
    (sk, keyring)
}

fn sign_assertion(sk: &SigningKey<MlDsa65>, sub: &str, iat: i64, exp: i64) -> String {
    let payload = json!({
        "sub": sub,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "emailVerified": true,
        "email": "grace@example.org",
        "displayName": "Grace Hopper",
        "scopes": ["openid", "profile", "email"],
        "jti": format!("jti-{iat}"),
        "iat": iat,
        "exp": exp
    });
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap().as_bytes());
    let input = format!("v2.{KID}.{payload_b64}");
    let sig = sk.sign(input.as_bytes()).encode();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_slice()))
}

fn sign_id_token(
    sk: &SigningKey<MlDsa65>,
    sub: &str,
    nonce: Option<&str>,
    iat: i64,
    exp: i64,
) -> String {
    let header = json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": KID });
    let mut payload = json!({
        "iss": ISSUER,
        "sub": sub,
        "aud": CLIENT_ID,
        "email_verified": true,
        "email": "grace@example.org",
        "name": "Grace Hopper",
        "iat": iat,
        "exp": exp
    });
    if let Some(n) = nonce {
        payload["nonce"] = json!(n);
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap().as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap().as_bytes());
    let input = format!("{header_b64}.{payload_b64}");
    let sig = sk.sign(input.as_bytes()).encode();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_slice()))
}

fn assert_no_forbidden_keys(value: &Value) {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (key, val) in map {
                    let lower = key.to_ascii_lowercase();
                    assert!(
                        !FORBIDDEN_JSON_KEYS.contains(&lower.as_str()),
                        "forbidden key '{key}' leaked into IPC JSON"
                    );
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
}

fn assert_no_secret_substrings(json_str: &str, secrets: &[String]) {
    for secret in secrets {
        assert!(!secret.is_empty());
        assert!(!json_str.contains(secret), "secret value leaked into IPC JSON output");
    }
}

#[derive(Clone)]
struct ManualClock(Arc<Mutex<i64>>);

impl Clock for ManualClock {
    fn now_seconds(&self) -> Result<i64, SessionError> {
        Ok(*self.0.lock().unwrap())
    }
}

#[derive(Clone, Default)]
struct LoopbackBrowser {
    captured_nonce: Arc<Mutex<Option<String>>>,
}

impl BrowserLauncher for LoopbackBrowser {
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
                "GET {path}?code=auth-code-987&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
        });
        Ok(())
    }
}

struct RecordingTransport {
    sk: SigningKey<MlDsa65>,
    clock: ManualClock,
    browser: LoopbackBrowser,
    emitted_secrets: Arc<Mutex<Vec<String>>>,
}

impl AuthHttpTransport for RecordingTransport {
    fn exchange_code(
        &self,
        request: &TokenExchangeRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError> {
        let now = self.clock.now_seconds()?;
        let access = sign_assertion(&self.sk, "member_77", now, now + 300);
        let nonce = self.browser.captured_nonce.lock().unwrap().clone();
        let id_token = sign_id_token(&self.sk, "member_77", nonce.as_deref(), now, now + 300);
        let refresh = "refresh-cycle-1".to_owned();
        self.emitted_secrets.lock().unwrap().extend([
            access.clone(),
            refresh.clone(),
            id_token.clone(),
            request.code_verifier.to_owned(),
            request.code.to_owned(),
            "grace@example.org".to_owned(),
        ]);
        Ok(TokenEndpointResponse {
            access_token: Zeroizing::new(access),
            token_type: "Bearer".to_owned(),
            expires_in: Some(300),
            refresh_token: Some(Zeroizing::new(refresh)),
            id_token: Some(Zeroizing::new(id_token)),
            scope: Some("openid profile email".to_owned()),
        })
    }

    fn refresh_token(
        &self,
        _request: &TokenRefreshRequest<'_>,
    ) -> Result<TokenEndpointResponse, SessionError> {
        let now = self.clock.now_seconds()?;
        let access = sign_assertion(&self.sk, "member_77", now, now + 300);
        let refresh = "refresh-cycle-2".to_owned();
        let id_token = sign_id_token(&self.sk, "member_77", None, now, now + 300);
        self.emitted_secrets.lock().unwrap().extend([
            access.clone(),
            refresh.clone(),
            id_token.clone(),
        ]);
        Ok(TokenEndpointResponse {
            access_token: Zeroizing::new(access),
            token_type: "Bearer".to_owned(),
            expires_in: Some(300),
            refresh_token: Some(Zeroizing::new(refresh)),
            id_token: Some(Zeroizing::new(id_token)),
            scope: Some("openid profile email".to_owned()),
        })
    }

    fn revoke_session(&self, _request: &TokenRevokeRequest<'_>) -> Result<(), SessionError> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct CapturedCall {
    url: String,
    auth_header_name: String,
    auth_header_value: String,
    forwarded_headers: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
struct MockHttpClient {
    calls: Arc<Mutex<Vec<CapturedCall>>>,
}

impl AuthenticatedHttpClient for MockHttpClient {
    fn send(&self, request: ProxyWireRequest) -> Result<AuthenticatedFetchResponse, IpcError> {
        let dbg = format!("{request:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(request.auth_header_value.as_str()));

        self.calls.lock().unwrap().push(CapturedCall {
            url: request.url.as_str().to_owned(),
            auth_header_name: request.auth_header_name.to_owned(),
            auth_header_value: request.auth_header_value.as_str().to_owned(),
            forwarded_headers: request.headers,
        });

        let mut resp_headers = BTreeMap::new();
        resp_headers.insert("content-type".to_owned(), "application/json".to_owned());
        resp_headers.insert("Set-Cookie".to_owned(), "cs_session=must-be-stripped".to_owned());
        resp_headers.insert("Authorization".to_owned(), "Bearer must-be-stripped".to_owned());
        resp_headers.insert(VERIFIED_SESSION_HEADER.to_owned(), "must-be-stripped".to_owned());
        Ok(AuthenticatedFetchResponse {
            status: 200,
            headers: resp_headers,
            body: r#"{"ok":true}"#.to_owned(),
        })
    }
}

type TestBridge = PqAuthBridge<
    InMemorySecretStore,
    RecordingTransport,
    LoopbackBrowser,
    ManualClock,
    MockHttpClient,
>;

struct TestHarness {
    bridge: TestBridge,
    clock: ManualClock,
    secrets: Arc<Mutex<Vec<String>>>,
    calls: Arc<Mutex<Vec<CapturedCall>>>,
}

fn make_bridge(allowlist: OriginAllowlist, mode: AuthHeaderMode) -> TestHarness {
    let (sk, keyring) = test_keypair();
    let clock = ManualClock(Arc::new(Mutex::new(START_TIME)));
    let browser = LoopbackBrowser::default();
    let secrets = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = SessionConfig::new(
        ISSUER,
        "https://auth.example.org/api/federation/authorize",
        "https://auth.example.org/api/federation/token",
        CLIENT_ID,
        AUDIENCE,
    );
    cfg.revocation_endpoint = Some("https://auth.example.org/api/federation/revoke".to_owned());
    cfg.loopback.timeout = Duration::from_secs(5);
    let mgr = SessionManager::with_clock(
        cfg,
        keyring,
        InMemorySecretStore::new(),
        RecordingTransport {
            sk,
            clock: clock.clone(),
            browser: browser.clone(),
            emitted_secrets: secrets.clone(),
        },
        browser,
        clock.clone(),
    )
    .unwrap();
    let bridge = PqAuthBridge::new(
        PqAuthBridgeConfig { origin_allowlist: allowlist, auth_header_mode: mode },
        mgr,
        MockHttpClient { calls: calls.clone() },
    );
    TestHarness { bridge, clock, secrets, calls }
}

#[test]
fn compile_time_exhaustive_ipc_struct_shapes() {
    // Exhaustive destructuring guarantees adding any token/cookie/key field fails compilation.
    let summary = SessionSummary::unauthenticated();
    let SessionSummary { authenticated, member_id, display_name, email_verified, expires_at } =
        summary;
    assert!(!authenticated);
    assert!(member_id.is_none());
    assert!(display_name.is_none());
    assert!(!email_verified);
    assert!(expires_at.is_none());

    let LogoutResponse { logged_out } = LogoutResponse { logged_out: true };
    assert!(logged_out);

    let IpcError { code, message } = IpcError::new("c", "m");
    assert_eq!(code, "c");
    assert_eq!(message, "m");

    let AuthenticatedFetchResponse { status, headers, body } =
        AuthenticatedFetchResponse { status: 200, headers: BTreeMap::new(), body: String::new() };
    assert_eq!(status, 200);
    assert!(headers.is_empty());
    assert!(body.is_empty());

    assert_eq!(
        IPC_COMMANDS,
        &[
            "pq_auth_start_login",
            "pq_auth_session_status",
            "pq_auth_logout",
            "pq_auth_fetch_authenticated",
        ]
    );
}

#[test]
fn full_ipc_lifecycle_exposes_zero_tokens_and_strips_sensitive_headers() {
    let allowlist = OriginAllowlist::new(["https://api.example.org:443"]).unwrap();
    let TestHarness { bridge, clock, secrets, calls } =
        make_bridge(allowlist, AuthHeaderMode::VerifiedSessionHeader);

    let login_summary = bridge.pq_auth_start_login().unwrap();
    let login_json = serde_json::to_string(&login_summary).unwrap();
    assert_no_forbidden_keys(&serde_json::from_str(&login_json).unwrap());
    assert_no_secret_substrings(&login_json, &secrets.lock().unwrap());

    // Silent refresh path.
    *clock.0.lock().unwrap() = START_TIME + 250;
    let status = bridge.pq_auth_session_status().unwrap();
    let status_json = serde_json::to_string(&status).unwrap();
    assert!(status.authenticated);
    assert_eq!(status.expires_at, Some(START_TIME + 550));
    assert_no_forbidden_keys(&serde_json::from_str(&status_json).unwrap());
    assert_no_secret_substrings(&status_json, &secrets.lock().unwrap());

    let mut req_headers = BTreeMap::new();
    req_headers.insert("Accept".to_owned(), "application/json".to_owned());
    let resp = bridge
        .pq_auth_fetch_authenticated(AuthenticatedFetchRequest {
            url: "https://api.example.org/v1/profile".to_owned(),
            method: HttpMethod::Get,
            headers: req_headers,
            body: None,
        })
        .unwrap();
    let resp_json = serde_json::to_string(&resp).unwrap();
    assert_no_forbidden_keys(&serde_json::from_str(&resp_json).unwrap());
    assert_no_secret_substrings(&resp_json, &secrets.lock().unwrap());
    assert!(!resp_json.contains("must-be-stripped"));
    assert_eq!(resp.headers.get("content-type").map(String::as_str), Some("application/json"));

    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].url, "https://api.example.org/v1/profile");
    assert_eq!(recorded[0].auth_header_name, VERIFIED_SESSION_HEADER);
    assert!(recorded[0].auth_header_value.starts_with("v2.tauri-k1."));
    assert_eq!(
        recorded[0].forwarded_headers.get("accept").map(String::as_str),
        Some("application/json")
    );
    drop(recorded);

    // Rejects caller-supplied credential/routing headers.
    for forbidden in
        ["Authorization", "x-cs-verified-session", "Cookie", "Host", "X-Forwarded-Host"]
    {
        let mut bad_headers = BTreeMap::new();
        bad_headers.insert(forbidden.to_owned(), "spoofed".to_owned());
        let err = bridge
            .pq_auth_fetch_authenticated(AuthenticatedFetchRequest {
                url: "https://api.example.org/v1/profile".to_owned(),
                method: HttpMethod::Get,
                headers: bad_headers,
                body: None,
            })
            .unwrap_err();
        assert_eq!(err.code, "forbidden_header");
        assert_no_secret_substrings(
            &serde_json::to_string(&err).unwrap(),
            &secrets.lock().unwrap(),
        );
    }

    let logout = bridge.pq_auth_logout().unwrap();
    let logout_json = serde_json::to_string(&logout).unwrap();
    assert!(logout.logged_out);
    assert_no_forbidden_keys(&serde_json::from_str(&logout_json).unwrap());
    assert_no_secret_substrings(&logout_json, &secrets.lock().unwrap());
}

#[test]
fn supports_authorization_bearer_mode_and_enforces_origin_allowlist() {
    let allowlist = OriginAllowlist::new(["https://api.example.org"]).unwrap();
    let TestHarness { bridge, clock: _clock, secrets: _secrets, calls } =
        make_bridge(allowlist, AuthHeaderMode::AuthorizationBearer);
    assert!(bridge.pq_auth_start_login().unwrap().authenticated);

    let rejected_urls = [
        "http://api.example.org/v1/profile",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "https://evil.example.org/v1/profile",
        "https://api.example.org.evil.com/v1/profile",
        "https://api.example.org@evil.example.org/v1/profile",
        "https://api.example.org:8443/v1/profile",
        "https://api.example.org/v1/profile#frag",
    ];
    for url in rejected_urls {
        let err = bridge
            .pq_auth_fetch_authenticated(AuthenticatedFetchRequest {
                url: url.to_owned(),
                method: HttpMethod::Get,
                headers: BTreeMap::new(),
                body: None,
            })
            .unwrap_err();
        assert!(
            matches!(err.code.as_str(), "origin_not_allowed" | "invalid_url"),
            "unexpected error code '{}' for url '{url}'",
            err.code
        );
    }
    assert!(calls.lock().unwrap().is_empty());

    // Canonical :443 port matches allowlisted HTTPS origin.
    let resp = bridge
        .pq_auth_fetch_authenticated(AuthenticatedFetchRequest {
            url: "https://api.example.org:443/v1/me".to_owned(),
            method: HttpMethod::Post,
            headers: BTreeMap::new(),
            body: Some("{}".to_owned()),
        })
        .unwrap();
    assert_eq!(resp.status, 200);
    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].url, "https://api.example.org/v1/me");
    assert_eq!(recorded[0].auth_header_name, "Authorization");
    assert!(recorded[0].auth_header_value.starts_with("Bearer v2.tauri-k1."));

    // Empty allowlist denies every request.
    assert!(OriginAllowlist::default().validate_url("https://api.example.org/v1/me").is_err());

    // Allowlist constructor rejects non-HTTPS, paths, wildcards, queries, and credentials.
    for bad in [
        "http://api.example.org",
        "https://api.example.org/subpath",
        "https://*.example.org",
        "https://api.example.org?a=1",
        "https://user:pass@api.example.org",
    ] {
        assert!(OriginAllowlist::new([bad]).is_err(), "expected error for allowlist entry '{bad}'");
    }
}

#[test]
fn default_permission_file_uses_reserved_default_table() {
    let content = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("permissions/default.toml"),
    )
    .unwrap();
    assert!(content.contains("[default]"), "permissions/default.toml must declare [default]");
    assert!(
        !content.contains("[[set]]"),
        "permissions/default.toml must not use [[set]] for the reserved default set"
    );
    for cmd_perm in [
        "allow-pq-auth-start-login",
        "allow-pq-auth-session-status",
        "allow-pq-auth-logout",
        "allow-pq-auth-fetch-authenticated",
    ] {
        assert!(content.contains(cmd_perm), "missing permission '{cmd_perm}' in default.toml");
    }
}
