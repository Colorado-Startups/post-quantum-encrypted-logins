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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Current schema version persisted inside secret store payloads.
pub const STORED_SESSION_SCHEMA_VERSION: u8 = 1;

/// Maximum serialized session payload size accepted by a [`SecretStore`].
pub const MAX_STORED_SESSION_BYTES: usize = 64 * 1024;

/// Maximum length of a secret store `service` or `account` identifier.
pub const MAX_STORE_KEY_LENGTH: usize = 128;

/// Maximum per-entry credential blob size enforced by Windows Credential Manager.
#[cfg(any(test, all(feature = "os-keychain", target_os = "windows")))]
const WINDOWS_CREDENTIAL_MAX_BYTES: usize = 2_560;

/// Maximum raw payload bytes placed into a single credential chunk.
#[cfg(any(test, all(feature = "os-keychain", target_os = "windows")))]
const CHUNK_PAYLOAD_BYTES: usize = 2_048;

/// Maximum number of chunks permitted for a single stored session payload.
#[cfg(any(test, all(feature = "os-keychain", target_os = "windows")))]
const MAX_CHUNKS: usize = 40;

#[cfg(any(test, all(feature = "os-keychain", target_os = "windows")))]
const CHUNK_MANIFEST_VERSION: u8 = 1;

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
        let mut wire: StoredSessionWire = serde_json::from_str(text)
            .map_err(|_| SecretStoreError::InvalidPayload("payload schema mismatch".to_owned()))?;
        let session = Self {
            schema_version: wire.schema_version,
            member_id: std::mem::take(&mut wire.member_id),
            access_token: std::mem::take(&mut wire.access_token),
            refresh_token: wire.refresh_token.take(),
            id_token: wire.id_token.take(),
            token_type: std::mem::take(&mut wire.token_type),
            expires_at: wire.expires_at,
            email: wire.email.take(),
            display_name: wire.display_name.take(),
            email_verified: wire.email_verified,
            scopes: std::mem::take(&mut wire.scopes),
            issuer: std::mem::take(&mut wire.issuer),
            audience: std::mem::take(&mut wire.audience),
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

#[cfg(any(test, all(feature = "os-keychain", target_os = "windows")))]
mod chunked {
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::{
        CHUNK_MANIFEST_VERSION, CHUNK_PAYLOAD_BYTES, MAX_CHUNKS, MAX_STORED_SESSION_BYTES,
        SecretStoreError, WINDOWS_CREDENTIAL_MAX_BYTES,
    };
    use crate::constant_time_eq_str;

    /// Low-level key/value credential backend used to split oversized session
    /// payloads across entries (e.g. Windows Credential Manager's 2,560-byte cap).
    pub(super) trait RawSecretBackend {
        fn set_raw(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError>;
        fn get_raw(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError>;
        fn delete_raw(&self, key: &str) -> Result<(), SecretStoreError>;
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ChunkManifest {
        v: u8,
        g: String,
        n: u16,
        len: usize,
        sha256: String,
        #[serde(default)]
        clearing: bool,
    }

    fn to_lower_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        to_lower_hex(&digest)
    }

    fn generate_generation_id() -> Result<String, SecretStoreError> {
        let mut buf = [0u8; 16];
        getrandom::fill(&mut buf)
            .map_err(|_| SecretStoreError::StorageFailure("CSPRNG unavailable".to_owned()))?;
        Ok(to_lower_hex(&buf))
    }

    fn is_lower_hex(s: &str, expected_len: usize) -> bool {
        s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn chunk_key(account: &str, generation: &str, index: u16) -> String {
        format!("{account}.pqchunk.{generation}.{index}")
    }

    fn validate_manifest(m: &ChunkManifest) -> Result<(), SecretStoreError> {
        if m.v != CHUNK_MANIFEST_VERSION {
            return Err(SecretStoreError::InvalidPayload(
                "unsupported chunk manifest version".to_owned(),
            ));
        }
        if !is_lower_hex(&m.g, 32) {
            return Err(SecretStoreError::InvalidPayload("invalid chunk generation id".to_owned()));
        }
        if m.n == 0 || usize::from(m.n) > MAX_CHUNKS {
            return Err(SecretStoreError::InvalidPayload("invalid chunk count".to_owned()));
        }
        if m.len == 0 || m.len > MAX_STORED_SESSION_BYTES {
            return Err(SecretStoreError::InvalidPayload(
                "invalid chunked payload size".to_owned(),
            ));
        }
        if !is_lower_hex(&m.sha256, 64) {
            return Err(SecretStoreError::InvalidPayload(
                "invalid chunk manifest digest".to_owned(),
            ));
        }
        Ok(())
    }

    fn load_manifest(
        backend: &dyn RawSecretBackend,
        account: &str,
    ) -> Result<Option<ChunkManifest>, SecretStoreError> {
        let Some(raw) = backend.get_raw(account)? else {
            return Ok(None);
        };
        if raw.len() > WINDOWS_CREDENTIAL_MAX_BYTES {
            return Err(SecretStoreError::InvalidPayload("chunk manifest too large".to_owned()));
        }
        let manifest: ChunkManifest = serde_json::from_slice(raw.as_slice())
            .map_err(|_| SecretStoreError::InvalidPayload("invalid chunk manifest".to_owned()))?;
        validate_manifest(&manifest)?;
        Ok(Some(manifest))
    }

    fn delete_generation_chunks(
        backend: &dyn RawSecretBackend,
        account: &str,
        manifest: &ChunkManifest,
    ) -> Result<(), SecretStoreError> {
        let mut first_err: Option<SecretStoreError> = None;
        for idx in 0..manifest.n {
            let key = chunk_key(account, &manifest.g, idx);
            if let Err(err) = backend.delete_raw(&key)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(super) fn store_chunked(
        backend: &dyn RawSecretBackend,
        account: &str,
        payload: &[u8],
    ) -> Result<(), SecretStoreError> {
        if payload.is_empty() || payload.len() > MAX_STORED_SESSION_BYTES {
            return Err(SecretStoreError::InvalidPayload("payload size out of range".to_owned()));
        }
        let chunks: Vec<&[u8]> = payload.chunks(CHUNK_PAYLOAD_BYTES).collect();
        if chunks.is_empty() || chunks.len() > MAX_CHUNKS {
            return Err(SecretStoreError::InvalidPayload(
                "payload chunk count out of range".to_owned(),
            ));
        }
        let chunk_count = u16::try_from(chunks.len()).map_err(|_| {
            SecretStoreError::InvalidPayload("payload chunk count overflow".to_owned())
        })?;

        // Ignore corrupt previous manifest so recovery overwrites cleanly.
        let previous = load_manifest(backend, account).ok().flatten();
        let generation = generate_generation_id()?;
        let manifest = ChunkManifest {
            v: CHUNK_MANIFEST_VERSION,
            g: generation.clone(),
            n: chunk_count,
            len: payload.len(),
            sha256: sha256_hex(payload),
            clearing: false,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).map_err(|_| {
            SecretStoreError::InvalidPayload("manifest serialization failed".to_owned())
        })?;
        if manifest_bytes.len() > WINDOWS_CREDENTIAL_MAX_BYTES {
            return Err(SecretStoreError::InvalidPayload("chunk manifest too large".to_owned()));
        }

        // Write all new chunks before updating the manifest pointer so any
        // mid-write error leaves the previous generation intact.
        let mut written_keys: Vec<String> = Vec::with_capacity(chunks.len());
        for (idx, slice) in chunks.iter().enumerate() {
            let idx_u16 = u16::try_from(idx)
                .map_err(|_| SecretStoreError::InvalidPayload("chunk index overflow".to_owned()))?;
            let key = chunk_key(account, &generation, idx_u16);
            if let Err(err) = backend.set_raw(&key, slice) {
                for written in written_keys {
                    let _ = backend.delete_raw(&written);
                }
                return Err(err);
            }
            written_keys.push(key);
        }

        if let Err(err) = backend.set_raw(account, &manifest_bytes) {
            for written in written_keys {
                let _ = backend.delete_raw(&written);
            }
            return Err(err);
        }

        // Best-effort cleanup of superseded generation chunks.
        if let Some(prev) = previous {
            let _ = delete_generation_chunks(backend, account, &prev);
        }
        Ok(())
    }

    pub(super) fn load_chunked(
        backend: &dyn RawSecretBackend,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let Some(manifest) = load_manifest(backend, account)? else {
            return Ok(None);
        };
        // A clearing tombstone is durable for logout retry but never loadable.
        if manifest.clearing {
            return Ok(None);
        }
        let mut assembled = Zeroizing::new(Vec::with_capacity(manifest.len));
        for idx in 0..manifest.n {
            let key = chunk_key(account, &manifest.g, idx);
            let Some(part) = backend.get_raw(&key)? else {
                return Err(SecretStoreError::InvalidPayload(
                    "missing credential chunk".to_owned(),
                ));
            };
            if part.len() > CHUNK_PAYLOAD_BYTES {
                return Err(SecretStoreError::InvalidPayload(
                    "credential chunk too large".to_owned(),
                ));
            }
            if assembled.len().saturating_add(part.len()) > MAX_STORED_SESSION_BYTES {
                return Err(SecretStoreError::InvalidPayload(
                    "reassembled payload exceeds maximum size".to_owned(),
                ));
            }
            assembled.extend_from_slice(part.as_slice());
        }
        if assembled.len() != manifest.len {
            return Err(SecretStoreError::InvalidPayload(
                "chunked payload length mismatch".to_owned(),
            ));
        }
        let actual_digest = sha256_hex(assembled.as_slice());
        if !constant_time_eq_str(&actual_digest, &manifest.sha256) {
            return Err(SecretStoreError::InvalidPayload(
                "chunked payload digest mismatch".to_owned(),
            ));
        }
        Ok(Some(assembled))
    }

    pub(super) fn clear_chunked(
        backend: &dyn RawSecretBackend,
        account: &str,
    ) -> Result<(), SecretStoreError> {
        let Some(mut manifest) = load_manifest(backend, account)? else {
            return backend.delete_raw(account);
        };
        // Persist a non-loadable clearing tombstone before removing chunks so
        // any failed chunk deletion fails logout and can be retried cleanly.
        if !manifest.clearing {
            manifest.clearing = true;
            let tombstone = serde_json::to_vec(&manifest).map_err(|_| {
                SecretStoreError::InvalidPayload("manifest serialization failed".to_owned())
            })?;
            backend.set_raw(account, &tombstone)?;
        }
        delete_generation_chunks(backend, account, &manifest)?;
        backend.delete_raw(account)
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

    #[cfg(target_os = "windows")]
    impl super::chunked::RawSecretBackend for OsKeychainSecretStore {
        fn set_raw(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError> {
            let entry = self.store.build(&self.service, key, None).map_err(|_| {
                SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
            })?;
            entry.set_secret(value).map_err(|_| {
                SecretStoreError::StorageFailure("failed to write credential".to_owned())
            })
        }

        fn get_raw(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
            let entry = self.store.build(&self.service, key, None).map_err(|_| {
                SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
            })?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
                Err(KeyringError::NoEntry) => Ok(None),
                Err(_) => {
                    Err(SecretStoreError::StorageFailure("failed to read credential".to_owned()))
                }
            }
        }

        fn delete_raw(&self, key: &str) -> Result<(), SecretStoreError> {
            let entry = self.store.build(&self.service, key, None).map_err(|_| {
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

    impl SecretStore for OsKeychainSecretStore {
        fn store_session(
            &self,
            account: &str,
            session: &StoredSession,
        ) -> Result<(), SecretStoreError> {
            validate_account_id(account)?;
            let encoded = session.to_zeroizing_json()?;
            #[cfg(target_os = "windows")]
            {
                return super::chunked::store_chunked(self, account, encoded.as_bytes());
            }
            #[cfg(not(target_os = "windows"))]
            {
                let entry = self.store.build(&self.service, account, None).map_err(|_| {
                    SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
                })?;
                entry.set_secret(encoded.as_bytes()).map_err(|_| {
                    SecretStoreError::StorageFailure("failed to write credential".to_owned())
                })
            }
        }

        fn load_session(&self, account: &str) -> Result<Option<StoredSession>, SecretStoreError> {
            validate_account_id(account)?;
            #[cfg(target_os = "windows")]
            {
                let Some(raw) = super::chunked::load_chunked(self, account)? else {
                    return Ok(None);
                };
                return StoredSession::from_json_bytes(raw.as_slice()).map(Some);
            }
            #[cfg(not(target_os = "windows"))]
            {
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
        }

        fn clear_session(&self, account: &str) -> Result<(), SecretStoreError> {
            validate_account_id(account)?;
            #[cfg(target_os = "windows")]
            {
                return super::chunked::clear_chunked(self, account);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let entry = self.store.build(&self.service, account, None).map_err(|_| {
                    SecretStoreError::StorageFailure("failed to build credential entry".to_owned())
                })?;
                match entry.delete_credential() {
                    Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
                    Err(_) => Err(SecretStoreError::StorageFailure(
                        "failed to delete credential".to_owned(),
                    )),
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

    #[derive(Default)]
    struct CappedRawStore {
        entries: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
        fail_after_writes: Mutex<Option<usize>>,
        fail_delete_key: Mutex<Option<String>>,
    }

    impl CappedRawStore {
        fn keys(&self) -> Vec<String> {
            self.entries.lock().unwrap().keys().cloned().collect()
        }
    }

    impl super::chunked::RawSecretBackend for CappedRawStore {
        fn set_raw(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError> {
            if value.len() > WINDOWS_CREDENTIAL_MAX_BYTES {
                return Err(SecretStoreError::StorageFailure(
                    "entry exceeds Windows Credential Manager 2560-byte limit".to_owned(),
                ));
            }
            if let Some(ref mut remaining) = *self.fail_after_writes.lock().unwrap() {
                if *remaining == 0 {
                    return Err(SecretStoreError::StorageFailure(
                        "injected write failure".to_owned(),
                    ));
                }
                *remaining -= 1;
            }
            self.entries.lock().unwrap().insert(key.to_owned(), Zeroizing::new(value.to_vec()));
            Ok(())
        }

        fn get_raw(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
            Ok(self.entries.lock().unwrap().get(key).cloned())
        }

        fn delete_raw(&self, key: &str) -> Result<(), SecretStoreError> {
            if let Some(ref target) = *self.fail_delete_key.lock().unwrap()
                && target == key
            {
                return Err(SecretStoreError::StorageFailure("injected delete failure".to_owned()));
            }
            let _ = self.entries.lock().unwrap().remove(key);
            Ok(())
        }
    }

    fn realistic_mldsa65_session() -> StoredSession {
        use ml_dsa::{MlDsa65, Seed, Signer, SigningKey};
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from([55u8; 32]));
        let payload_b64 = crate::encode_base64url(br#"{"sub":"member_win","iss":"https://auth.example.org","aud":"https://app.example.org","emailVerified":true,"iat":1800000000,"exp":1800000300}"#);
        let assertion_input = format!("v2.win-k1.{payload_b64}");
        let assertion_sig = sk.sign(assertion_input.as_bytes()).encode();
        let access_token =
            format!("{assertion_input}.{}", crate::encode_base64url(assertion_sig.as_slice()));

        let hdr_b64 = crate::encode_base64url(br#"{"alg":"ML-DSA-65","typ":"JWT","kid":"win-k1"}"#);
        let id_input = format!("{hdr_b64}.{payload_b64}");
        let id_sig = sk.sign(id_input.as_bytes()).encode();
        let id_token = format!("{id_input}.{}", crate::encode_base64url(id_sig.as_slice()));

        StoredSession {
            schema_version: STORED_SESSION_SCHEMA_VERSION,
            member_id: "member_win".to_owned(),
            access_token,
            refresh_token: Some("refresh-win-1".to_owned()),
            id_token: Some(id_token),
            token_type: "Bearer".to_owned(),
            expires_at: 1_800_000_300,
            email: Some("win@example.org".to_owned()),
            display_name: Some("Windows Tester".to_owned()),
            email_verified: true,
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            issuer: "https://auth.example.org".to_owned(),
            audience: "https://app.example.org".to_owned(),
        }
    }

    #[test]
    fn chunked_store_handles_full_mldsa65_session_overwrite_rollback_tamper_and_clear() {
        let backend = CappedRawStore::default();
        let session = realistic_mldsa65_session();
        let encoded = session.to_zeroizing_json().unwrap();
        assert!(encoded.len() > 9_000, "expected >9 KiB ML-DSA-65 session payload");

        super::chunked::store_chunked(&backend, "default", encoded.as_bytes()).unwrap();
        let loaded_bytes = super::chunked::load_chunked(&backend, "default").unwrap().unwrap();
        let loaded = StoredSession::from_json_bytes(loaded_bytes.as_slice()).unwrap();
        assert_eq!(loaded, session);

        let keys_gen1 = backend.keys();
        let expected_chunks = encoded.len().div_ceil(CHUNK_PAYLOAD_BYTES);
        assert_eq!(keys_gen1.len(), expected_chunks + 1);
        for val in backend.entries.lock().unwrap().values() {
            assert!(val.len() <= WINDOWS_CREDENTIAL_MAX_BYTES);
        }

        // Overwrite replaces atomically and cleans up all old-generation chunks.
        let mut updated = session.clone();
        updated.refresh_token = Some("refresh-win-2".to_owned());
        let updated_bytes = updated.to_zeroizing_json().unwrap();
        super::chunked::store_chunked(&backend, "default", updated_bytes.as_bytes()).unwrap();
        let keys_gen2 = backend.keys();
        assert_eq!(keys_gen2.len(), updated_bytes.len().div_ceil(CHUNK_PAYLOAD_BYTES) + 1);
        for old_key in keys_gen1.iter().filter(|k| k.as_str() != "default") {
            assert!(!keys_gen2.contains(old_key), "stale chunk '{old_key}' was not deleted");
        }
        let reloaded = super::chunked::load_chunked(&backend, "default").unwrap().unwrap();
        assert_eq!(StoredSession::from_json_bytes(reloaded.as_slice()).unwrap(), updated);

        // Mid-write failure rolls back new chunks and leaves previous session intact.
        *backend.fail_after_writes.lock().unwrap() = Some(2);
        let mut failed_update = updated.clone();
        failed_update.refresh_token = Some("refresh-win-broken".to_owned());
        let failed_bytes = failed_update.to_zeroizing_json().unwrap();
        assert!(matches!(
            super::chunked::store_chunked(&backend, "default", failed_bytes.as_bytes()),
            Err(SecretStoreError::StorageFailure(_))
        ));
        *backend.fail_after_writes.lock().unwrap() = None;
        assert_eq!(backend.keys(), keys_gen2, "failed write must not leak orphan chunks");
        let after_fail = super::chunked::load_chunked(&backend, "default").unwrap().unwrap();
        assert_eq!(StoredSession::from_json_bytes(after_fail.as_slice()).unwrap(), updated);

        // Tampering with a chunk fails SHA-256 verification.
        let first_chunk = keys_gen2.iter().find(|k| k.contains(".pqchunk.")).unwrap().clone();
        {
            let mut map = backend.entries.lock().unwrap();
            map.get_mut(&first_chunk).unwrap()[0] ^= 0xff;
        }
        assert!(matches!(
            super::chunked::load_chunked(&backend, "default"),
            Err(SecretStoreError::InvalidPayload(_))
        ));

        // Failed chunk deletion keeps a non-loadable tombstone and propagates the
        // error; retrying clear removes all remaining entries.
        let chunk_to_fail = keys_gen2.iter().find(|k| k.contains(".pqchunk.")).unwrap().clone();
        *backend.fail_delete_key.lock().unwrap() = Some(chunk_to_fail.clone());
        assert!(matches!(
            super::chunked::clear_chunked(&backend, "default"),
            Err(SecretStoreError::StorageFailure(_))
        ));
        assert!(super::chunked::load_chunked(&backend, "default").unwrap().is_none());
        assert!(backend.entries.lock().unwrap().contains_key(&chunk_to_fail));

        *backend.fail_delete_key.lock().unwrap() = None;
        super::chunked::clear_chunked(&backend, "default").unwrap();
        assert!(backend.keys().is_empty());
        super::chunked::clear_chunked(&backend, "default").unwrap();
        assert!(super::chunked::load_chunked(&backend, "default").unwrap().is_none());
    }
}
