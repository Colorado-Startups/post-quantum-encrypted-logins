//! OS-native and in-memory secret storage for native authentication sessions.
//!
//! [`StoredSession`] derives [`Zeroize`] and [`ZeroizeOnDrop`] and intentionally
//! does **not** implement `serde::Serialize` or `serde::Deserialize` publicly,
//! preventing accidental serialization across Tauri IPC or WebView boundaries.
//! Serialization occurs exclusively through an internal wire DTO wrapped in
//! [`Zeroizing<String>`].
//!
//! The OS keychain backend (`OsKeychainSecretStore`) is gated behind the
//! `os-keychain` Cargo feature and targets macOS Keychain, iOS Protected Data
//! Store, Windows Credential Manager, and Linux Secret Service (via pure-Rust
//! D-Bus + pure-Rust crypto).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Current schema version persisted inside secret store payloads.
pub const STORED_SESSION_SCHEMA_VERSION: u8 = 1;

/// Maximum serialized session payload size accepted by a [`SecretStore`].
pub const MAX_STORED_SESSION_BYTES: usize = 64 * 1024;

/// Maximum length of a secret store `service` or `account` identifier.
pub const MAX_STORE_KEY_LENGTH: usize = 128;

const DANGEROUS_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

/// Errors returned by [`SecretStore`] operations.
///
/// Variants never carry raw token, refresh token, ID token, or email values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretStoreError {
    /// Service name or account identifier is empty, too long, or contains disallowed characters.
    InvalidKey(String),
    /// Session payload failed schema, size, or field validation.
    InvalidPayload(String),
    /// OS credential storage backend is unavailable on this platform or runtime.
    BackendUnavailable(String),
    /// Underlying credential store read, write, or delete operation failed.
    StorageFailure(String),
    /// Internal synchronization lock was poisoned.
    PoisonedLock,
}

impl fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(msg) => write!(f, "invalid secret store key: {msg}"),
            Self::InvalidPayload(msg) => write!(f, "invalid stored session payload: {msg}"),
            Self::BackendUnavailable(msg) => write!(f, "secret store backend unavailable: {msg}"),
            Self::StorageFailure(msg) => write!(f, "secret store operation failed: {msg}"),
            Self::PoisonedLock => write!(f, "secret store lock poisoned"),
        }
    }
}

impl std::error::Error for SecretStoreError {}

fn is_valid_store_key(value: &str) -> bool {
    (1..=MAX_STORE_KEY_LENGTH).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

/// Validates a secret store `account` identifier (`1..=128` ASCII `[A-Za-z0-9._:@-]`).
pub fn validate_account_id(account: &str) -> Result<(), SecretStoreError> {
    if !is_valid_store_key(account) {
        return Err(SecretStoreError::InvalidKey("account identifier is invalid".to_owned()));
    }
    Ok(())
}

/// Validates a secret store `service` name (`1..=128` ASCII `[A-Za-z0-9._:@-]`).
pub fn validate_service_name(service: &str) -> Result<(), SecretStoreError> {
    if !is_valid_store_key(service) {
        return Err(SecretStoreError::InvalidKey("service name is invalid".to_owned()));
    }
    Ok(())
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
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

/// Sensitive session payload persisted inside a [`SecretStore`].
///
/// All fields are zeroized in memory on drop via [`ZeroizeOnDrop`], and the
/// [`fmt::Debug`] implementation redacts all tokens and email addresses.
///
/// This type intentionally does **not** implement `serde::Serialize` or
/// `serde::Deserialize` so it cannot accidentally cross Tauri IPC boundaries:
///
/// ```compile_fail
/// use pq_auth_native::StoredSession;
/// fn cannot_serialize(session: &StoredSession) -> String {
///     serde_json::to_string(session).unwrap()
/// }
/// ```
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct StoredSession {
    pub schema_version: u8,
    pub member_id: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub token_type: String,
    pub expires_at: i64,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub email_verified: bool,
    pub scopes: Vec<String>,
    pub issuer: String,
    pub audience: String,
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSession")
            .field("schema_version", &self.schema_version)
            .field("member_id", &self.member_id)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "[REDACTED]"))
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("display_name", &self.display_name)
            .field("email_verified", &self.email_verified)
            .field("scopes", &self.scopes)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredSessionWire {
    schema_version: u8,
    member_id: String,
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    token_type: String,
    expires_at: i64,
    email: Option<String>,
    display_name: Option<String>,
    email_verified: bool,
    scopes: Vec<String>,
    issuer: String,
    audience: String,
}

impl StoredSession {
    /// Validates schema version, required fields, expiration, and metadata safety.
    pub fn validate(&self) -> Result<(), SecretStoreError> {
        if self.schema_version != STORED_SESSION_SCHEMA_VERSION {
            return Err(SecretStoreError::InvalidPayload("unsupported schema version".to_owned()));
        }
        if self.member_id.is_empty() || has_ascii_control(&self.member_id) {
            return Err(SecretStoreError::InvalidPayload("invalid member_id".to_owned()));
        }
        if self.access_token.is_empty() || has_ascii_control(&self.access_token) {
            return Err(SecretStoreError::InvalidPayload("invalid access_token".to_owned()));
        }
        if let Some(ref rt) = self.refresh_token
            && (rt.is_empty() || has_ascii_control(rt))
        {
            return Err(SecretStoreError::InvalidPayload("invalid refresh_token".to_owned()));
        }
        if let Some(ref idt) = self.id_token
            && (idt.is_empty() || has_ascii_control(idt))
        {
            return Err(SecretStoreError::InvalidPayload("invalid id_token".to_owned()));
        }
        if self.token_type.is_empty() || has_ascii_control(&self.token_type) {
            return Err(SecretStoreError::InvalidPayload("invalid token_type".to_owned()));
        }
        if self.expires_at <= 0 {
            return Err(SecretStoreError::InvalidPayload("expires_at must be positive".to_owned()));
        }
        if let Some(ref email) = self.email
            && (email.is_empty() || has_ascii_control(email))
        {
            return Err(SecretStoreError::InvalidPayload("invalid email".to_owned()));
        }
        if let Some(ref name) = self.display_name
            && (name.is_empty() || has_ascii_control(name))
        {
            return Err(SecretStoreError::InvalidPayload("invalid display_name".to_owned()));
        }
        if self.issuer.is_empty() || has_ascii_control(&self.issuer) {
            return Err(SecretStoreError::InvalidPayload("invalid issuer".to_owned()));
        }
        if self.audience.is_empty() || has_ascii_control(&self.audience) {
            return Err(SecretStoreError::InvalidPayload("invalid audience".to_owned()));
        }
        if self.scopes.iter().any(|s| s.is_empty() || has_ascii_control(s)) {
            return Err(SecretStoreError::InvalidPayload("invalid scope entry".to_owned()));
        }
        Ok(())
    }

    /// Serializes this session into a zeroizing JSON buffer for storage backends only.
    pub(crate) fn to_zeroizing_json(&self) -> Result<Zeroizing<String>, SecretStoreError> {
        self.validate()?;
        let wire = StoredSessionWire {
            schema_version: self.schema_version,
            member_id: self.member_id.clone(),
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
            id_token: self.id_token.clone(),
            token_type: self.token_type.clone(),
            expires_at: self.expires_at,
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            email_verified: self.email_verified,
            scopes: self.scopes.clone(),
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
        };
        let encoded =
            Zeroizing::new(serde_json::to_string(&wire).map_err(|_| {
                SecretStoreError::InvalidPayload("serialization failed".to_owned())
            })?);
        if encoded.len() > MAX_STORED_SESSION_BYTES {
            return Err(SecretStoreError::InvalidPayload(
                "payload exceeds maximum size".to_owned(),
            ));
        }
        Ok(encoded)
    }

    /// Deserializes and validates a session from raw UTF-8 JSON bytes.
    pub(crate) fn from_json_bytes(bytes: &[u8]) -> Result<Self, SecretStoreError> {
        if bytes.is_empty() {
            return Err(SecretStoreError::InvalidPayload("empty payload".to_owned()));
        }
        if bytes.len() > MAX_STORED_SESSION_BYTES {
            return Err(SecretStoreError::InvalidPayload(
                "payload exceeds maximum size".to_owned(),
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            SecretStoreError::InvalidPayload("payload is not valid UTF-8".to_owned())
        })?;
        let raw_value: Value = serde_json::from_str(text).map_err(|_| {
            SecretStoreError::InvalidPayload("payload is not valid JSON".to_owned())
        })?;
        if has_dangerous_keys(&raw_value) {
            return Err(SecretStoreError::InvalidPayload(
                "payload contains disallowed key".to_owned(),
            ));
        }
        let wire: StoredSessionWire = serde_json::from_value(raw_value)
            .map_err(|_| SecretStoreError::InvalidPayload("payload schema mismatch".to_owned()))?;
        let session = Self {
            schema_version: wire.schema_version,
            member_id: wire.member_id.clone(),
            access_token: wire.access_token.clone(),
            refresh_token: wire.refresh_token.clone(),
            id_token: wire.id_token.clone(),
            token_type: wire.token_type.clone(),
            expires_at: wire.expires_at,
            email: wire.email.clone(),
            display_name: wire.display_name.clone(),
            email_verified: wire.email_verified,
            scopes: wire.scopes.clone(),
            issuer: wire.issuer.clone(),
            audience: wire.audience.clone(),
        };
        session.validate()?;
        Ok(session)
    }
}

/// Abstract secret storage backend for native session persistence.
///
/// Implementations must persist session material inside OS-protected vaults
/// (never plaintext files, `localStorage`, or WebView-accessible storage).
pub trait SecretStore: Send + Sync {
    /// Persists `session` under `account`, replacing any previous entry.
    fn store_session(&self, account: &str, session: &StoredSession)
    -> Result<(), SecretStoreError>;

    /// Loads the stored session for `account`, returning `Ok(None)` when absent.
    fn load_session(&self, account: &str) -> Result<Option<StoredSession>, SecretStoreError>;

    /// Deletes the stored session for `account`. Clearing a missing account is idempotent (`Ok(())`).
    fn clear_session(&self, account: &str) -> Result<(), SecretStoreError>;
}

/// Thread-safe in-memory [`SecretStore`] for headless CI and unit tests.
///
/// Exercises full JSON serialization/deserialization validation on every
/// write and read while storing entries inside [`Zeroizing<String>`].
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: Mutex<BTreeMap<String, Zeroizing<String>>>,
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().map(|map| map.len()).unwrap_or(0);
        f.debug_struct("InMemorySecretStore").field("entry_count", &count).finish()
    }
}

impl InMemorySecretStore {
    /// Creates an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts raw bytes directly for corruption/tamper tests.
    #[cfg(test)]
    pub(crate) fn insert_raw_for_test(&self, account: &str, raw: impl Into<String>) {
        let mut guard = self.entries.lock().unwrap();
        guard.insert(account.to_owned(), Zeroizing::new(raw.into()));
    }

    /// Returns whether an entry currently exists for `account` without exposing contents.
    #[must_use]
    pub fn contains(&self, account: &str) -> bool {
        self.entries.lock().map(|map| map.contains_key(account)).unwrap_or(false)
    }
}

impl SecretStore for InMemorySecretStore {
    fn store_session(
        &self,
        account: &str,
        session: &StoredSession,
    ) -> Result<(), SecretStoreError> {
        validate_account_id(account)?;
        let encoded = session.to_zeroizing_json()?;
        let mut guard = self.entries.lock().map_err(|_| SecretStoreError::PoisonedLock)?;
        guard.insert(account.to_owned(), encoded);
        Ok(())
    }

    fn load_session(&self, account: &str) -> Result<Option<StoredSession>, SecretStoreError> {
        validate_account_id(account)?;
        let guard = self.entries.lock().map_err(|_| SecretStoreError::PoisonedLock)?;
        let Some(encoded) = guard.get(account) else {
            return Ok(None);
        };
        StoredSession::from_json_bytes(encoded.as_bytes()).map(Some)
    }

    fn clear_session(&self, account: &str) -> Result<(), SecretStoreError> {
        validate_account_id(account)?;
        let mut guard = self.entries.lock().map_err(|_| SecretStoreError::PoisonedLock)?;
        // Removed Zeroizing<String> is dropped and zeroized immediately.
        let _ = guard.remove(account);
        Ok(())
    }
}

#[cfg(feature = "os-keychain")]
mod os_backend {
    use std::fmt;
    use std::sync::Arc;

    use keyring_core::Error as KeyringError;
    use keyring_core::api::CredentialStoreApi;
    use zeroize::Zeroizing;

    use super::{
        SecretStore, SecretStoreError, StoredSession, validate_account_id, validate_service_name,
    };

    /// OS-native [`SecretStore`] backed by:
    /// - macOS: Keychain Services (`apple-native-keyring-store/keychain`)
    /// - iOS: Protected Data Store (`apple-native-keyring-store/protected`)
    /// - Windows: Credential Manager (`windows-native-keyring-store`)
    /// - Linux/BSD: Secret Service D-Bus (`zbus-secret-service-keyring-store`, pure-Rust crypto)
    pub struct OsKeychainSecretStore {
        service: String,
        store: Arc<dyn CredentialStoreApi + Send + Sync>,
    }

    impl fmt::Debug for OsKeychainSecretStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("OsKeychainSecretStore")
                .field("service", &self.service)
                .field("vendor", &self.store.vendor())
                .finish()
        }
    }

    impl OsKeychainSecretStore {
        /// Initializes the native OS credential store for the given validated `service` name.
        pub fn new(service: impl Into<String>) -> Result<Self, SecretStoreError> {
            let service = service.into();
            validate_service_name(&service)?;
            let store = open_platform_store()?;
            Ok(Self { service, store })
        }

        /// Returns the configured service identifier.
        #[must_use]
        pub fn service(&self) -> &str {
            &self.service
        }
    }

    #[cfg(target_os = "macos")]
    fn open_platform_store() -> Result<Arc<dyn CredentialStoreApi + Send + Sync>, SecretStoreError>
    {
        let store = apple_native_keyring_store::keychain::Store::new().map_err(|_| {
            SecretStoreError::BackendUnavailable("macOS Keychain unavailable".to_owned())
        })?;
        Ok(store)
    }

    #[cfg(target_os = "ios")]
    fn open_platform_store() -> Result<Arc<dyn CredentialStoreApi + Send + Sync>, SecretStoreError>
    {
        let store = apple_native_keyring_store::protected::Store::new().map_err(|_| {
            SecretStoreError::BackendUnavailable("iOS Keychain unavailable".to_owned())
        })?;
        Ok(store)
    }

    #[cfg(target_os = "windows")]
    fn open_platform_store() -> Result<Arc<dyn CredentialStoreApi + Send + Sync>, SecretStoreError>
    {
        let store = windows_native_keyring_store::Store::new().map_err(|_| {
            SecretStoreError::BackendUnavailable(
                "Windows Credential Manager unavailable".to_owned(),
            )
        })?;
        Ok(store)
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "android"))))]
    fn open_platform_store() -> Result<Arc<dyn CredentialStoreApi + Send + Sync>, SecretStoreError>
    {
        let store = zbus_secret_service_keyring_store::Store::new().map_err(|_| {
            SecretStoreError::BackendUnavailable(
                "Secret Service D-Bus backend unavailable".to_owned(),
            )
        })?;
        Ok(store)
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "windows",
        all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "android")))
    )))]
    fn open_platform_store() -> Result<Arc<dyn CredentialStoreApi + Send + Sync>, SecretStoreError>
    {
        Err(SecretStoreError::BackendUnavailable(
            "OS keychain backend is not supported on this target platform".to_owned(),
        ))
    }

    impl SecretStore for OsKeychainSecretStore {
        fn store_session(
            &self,
            account: &str,
            session: &StoredSession,
        ) -> Result<(), SecretStoreError> {
            validate_account_id(account)?;
            let encoded = session.to_zeroizing_json()?;
            let entry = self.store.build(&self.service, account, None).map_err(|_| {
                SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
            })?;
            entry.set_secret(encoded.as_bytes()).map_err(|_| {
                SecretStoreError::StorageFailure("failed to write credential".to_owned())
            })
        }

        fn load_session(&self, account: &str) -> Result<Option<StoredSession>, SecretStoreError> {
            validate_account_id(account)?;
            let entry = self.store.build(&self.service, account, None).map_err(|_| {
                SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
            })?;
            let raw = match entry.get_secret() {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(KeyringError::NoEntry) => return Ok(None),
                Err(_) => {
                    return Err(SecretStoreError::StorageFailure(
                        "failed to read credential".to_owned(),
                    ));
                }
            };
            StoredSession::from_json_bytes(raw.as_slice()).map(Some)
        }

        fn clear_session(&self, account: &str) -> Result<(), SecretStoreError> {
            validate_account_id(account)?;
            let entry = self.store.build(&self.service, account, None).map_err(|_| {
                SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
            })?;
            match entry.delete_credential() {
                Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
                Err(_) => {
                    Err(SecretStoreError::StorageFailure("failed to delete credential".to_owned()))
                }
            }
        }
    }
}

#[cfg(feature = "os-keychain")]
pub use os_backend::OsKeychainSecretStore;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> StoredSession {
        StoredSession {
            schema_version: STORED_SESSION_SCHEMA_VERSION,
            member_id: "member_001".to_owned(),
            access_token: "sample-access-value-1".to_owned(),
            refresh_token: Some("sample-refresh-value-1".to_owned()),
            id_token: Some("sample-id-value-1".to_owned()),
            token_type: "Bearer".to_owned(),
            expires_at: 1_800_000_000,
            email: Some("ada@example.org".to_owned()),
            display_name: Some("Ada Lovelace".to_owned()),
            email_verified: true,
            scopes: vec!["openid".to_owned(), "profile".to_owned(), "email".to_owned()],
            issuer: "https://auth.example.org".to_owned(),
            audience: "https://app.example.org".to_owned(),
        }
    }

    #[test]
    fn stores_loads_overwrites_and_clears_idempotently() {
        let store = InMemorySecretStore::new();
        assert_eq!(store.load_session("default").unwrap(), None);
        assert!(store.clear_session("default").is_ok());

        let s1 = sample_session();
        store.store_session("default", &s1).unwrap();
        assert!(store.contains("default"));
        assert_eq!(store.load_session("default").unwrap(), Some(s1));

        let mut s2 = sample_session();
        s2.access_token = "sample-access-value-2".to_owned();
        s2.expires_at += 300;
        store.store_session("default", &s2).unwrap();
        assert_eq!(store.load_session("default").unwrap(), Some(s2));

        store.clear_session("default").unwrap();
        assert!(!store.contains("default"));
        assert_eq!(store.load_session("default").unwrap(), None);
        assert!(store.clear_session("default").is_ok());
    }

    #[test]
    fn rejects_invalid_keys_and_service_names() {
        let store = InMemorySecretStore::new();
        let session = sample_session();
        for bad in
            ["", "has space", "bad/slash", "ctrl\nchar", &"a".repeat(MAX_STORE_KEY_LENGTH + 1)]
        {
            assert!(matches!(
                store.store_session(bad, &session),
                Err(SecretStoreError::InvalidKey(_))
            ));
            assert!(matches!(store.load_session(bad), Err(SecretStoreError::InvalidKey(_))));
            assert!(matches!(store.clear_session(bad), Err(SecretStoreError::InvalidKey(_))));
            assert!(matches!(validate_service_name(bad), Err(SecretStoreError::InvalidKey(_))));
        }
        assert!(validate_service_name("org.example.pq-auth:v1@desktop").is_ok());
    }

    #[test]
    fn rejects_corrupted_oversized_wrong_version_and_dangerous_payloads() {
        let store = InMemorySecretStore::new();

        store.insert_raw_for_test("bad_json", "{not-json");
        assert!(matches!(store.load_session("bad_json"), Err(SecretStoreError::InvalidPayload(_))));

        store.insert_raw_for_test("huge", "a".repeat(MAX_STORED_SESSION_BYTES + 1));
        assert!(matches!(store.load_session("huge"), Err(SecretStoreError::InvalidPayload(_))));

        let mut wrong_ver = sample_session();
        wrong_ver.schema_version = 99;
        assert!(matches!(
            store.store_session("wrong_ver", &wrong_ver),
            Err(SecretStoreError::InvalidPayload(_))
        ));

        let mut bad_exp = sample_session();
        bad_exp.expires_at = 0;
        assert!(matches!(
            store.store_session("bad_exp", &bad_exp),
            Err(SecretStoreError::InvalidPayload(_))
        ));

        let valid_json = sample_session().to_zeroizing_json().unwrap();
        let polluted = valid_json.replacen('{', r#"{"__proto__":{},"#, 1);
        store.insert_raw_for_test("polluted", polluted);
        assert!(matches!(store.load_session("polluted"), Err(SecretStoreError::InvalidPayload(_))));

        let unknown_field = valid_json.replacen('{', r#"{"extra":true,"#, 1);
        store.insert_raw_for_test("unknown", unknown_field);
        assert!(matches!(store.load_session("unknown"), Err(SecretStoreError::InvalidPayload(_))));
    }

    #[test]
    fn debug_output_redacts_all_secret_fields() {
        let session = sample_session();
        let dbg = format!("{session:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("sample-access-value-1"));
        assert!(!dbg.contains("sample-refresh-value-1"));
        assert!(!dbg.contains("sample-id-value-1"));
        assert!(!dbg.contains("ada@example.org"));
        assert!(dbg.contains("member_001"));

        let store = InMemorySecretStore::new();
        store.store_session("default", &session).unwrap();
        let store_dbg = format!("{store:?}");
        assert!(store_dbg.contains("entry_count: 1"));
        assert!(!store_dbg.contains("sample-access-value-1"));
    }

    #[test]
    fn zeroize_wipes_sensitive_fields_explicitly() {
        let mut session = sample_session();
        session.zeroize();
        assert!(session.access_token.is_empty());
        assert!(session.refresh_token.is_none());
        assert!(session.id_token.is_none());
        assert!(session.email.is_none());
        assert!(session.member_id.is_empty());
        assert_eq!(session.expires_at, 0);
        assert_eq!(session.schema_version, 0);
    }
}
