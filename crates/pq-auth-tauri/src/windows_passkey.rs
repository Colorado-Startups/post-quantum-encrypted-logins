//! Cfg-gated Windows Hello (`webauthn.dll`) bridge implementing
//! [`NativePasskeyProvider`].
//!
//! Pure-Rust mapping and response-assembly helpers compile on all targets under
//! `#[cfg(test)]` (and on Windows unconditionally) with zero `unsafe`. The
//! minimal Win32 FFI boundary lives exclusively in `mod ffi` under
//! `#[cfg(target_os = "windows")]` and loads `webauthn.dll` with
//! `LOAD_LIBRARY_SEARCH_SYSTEM32` to prevent DLL search-order hijacking.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pq_auth_native::{
    AuthenticationResponseJson, AuthenticationResponsePayload, CREDENTIAL_TYPE_PUBLIC_KEY,
    PasskeyError, PubKeyCredParam, RegistrationResponseJson, RegistrationResponsePayload,
    ResidentKeyRequirement, UserVerificationRequirement, build_client_data_json,
};
use url::Url;

/// Maps to Win32 `WEBAUTHN_AUTHENTICATOR_ATTACHMENT_*` constants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum WindowsAuthenticatorAttachment {
    /// Allow platform (Windows Hello) or roaming (USB/NFC/BLE) authenticators.
    #[default]
    Any = 0,
    /// Restrict to built-in Windows Hello platform authenticators.
    Platform = 1,
    /// Restrict to external roaming authenticators.
    CrossPlatform = 2,
}

impl WindowsAuthenticatorAttachment {
    fn transports(self) -> Option<Vec<String>> {
        match self {
            Self::Platform => Some(vec!["internal".to_owned()]),
            Self::CrossPlatform => Some(vec!["usb".to_owned()]),
            Self::Any => None,
        }
    }
}

/// Configuration for the Windows Hello `webauthn.dll` passkey provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsHelloConfig {
    /// Canonical bare HTTPS origin bound into `clientDataJSON` (for example `https://auth.example.org`).
    pub origin: String,
    /// Optional Win32 `HWND` owner window handle (`0` uses `GetForegroundWindow()`).
    pub window_handle: usize,
    /// Authenticator attachment filter (`Any`, `Platform`, or `CrossPlatform`).
    pub attachment: WindowsAuthenticatorAttachment,
}

impl WindowsHelloConfig {
    /// Constructs a validated Windows Hello configuration requiring a bare HTTPS origin.
    pub fn new(origin: impl Into<String>) -> Result<Self, PasskeyError> {
        let raw = origin.into();
        let canonical = validate_https_origin(&raw)?;
        Ok(Self {
            origin: canonical,
            window_handle: 0,
            attachment: WindowsAuthenticatorAttachment::default(),
        })
    }

    /// Sets the Win32 owner window handle (`HWND`) used for the Windows Hello prompt.
    #[must_use]
    pub fn with_window_handle(mut self, hwnd: usize) -> Self {
        self.window_handle = hwnd;
        self
    }

    /// Sets the authenticator attachment preference.
    #[must_use]
    pub fn with_attachment(mut self, attachment: WindowsAuthenticatorAttachment) -> Self {
        self.attachment = attachment;
        self
    }
}

fn has_ws_or_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f) || s.chars().any(char::is_whitespace)
}

fn validate_https_origin(raw: &str) -> Result<String, PasskeyError> {
    if raw.is_empty()
        || has_ws_or_control(raw)
        || raw.contains('*')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(PasskeyError::InvalidOptions("Windows Hello origin is invalid".into()));
    }
    let parsed = Url::parse(raw)
        .map_err(|_| PasskeyError::InvalidOptions("Windows Hello origin is malformed".into()))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err(PasskeyError::InvalidOptions(
            "Windows Hello origin must be a bare HTTPS origin".into(),
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

/// Encodes UTF-8 text as a NUL-terminated UTF-16 slice, rejecting interior NULs.
pub fn encode_wide_nul(input: &str) -> Result<Vec<u16>, PasskeyError> {
    if input.contains('\0') {
        return Err(PasskeyError::InvalidOptions("string must not contain NUL bytes".into()));
    }
    let mut wide: Vec<u16> = input.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Maps WebAuthn user-verification requirements to Win32
/// `WEBAUTHN_USER_VERIFICATION_REQUIREMENT_*` constants.
#[must_use]
pub const fn map_user_verification(uv: UserVerificationRequirement) -> u32 {
    match uv {
        UserVerificationRequirement::Required => 1,
        UserVerificationRequirement::Preferred => 2,
        UserVerificationRequirement::Discouraged => 3,
    }
}

/// `WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE` in `webauthn.h` (`0` is `ANY`).
pub const WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE: u32 = 1;

/// `WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3` (`webauthn.h`).
pub const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3: u32 = 3;

/// `WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4` (`webauthn.h`).
pub const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4: u32 = 4;

/// `WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4` (`webauthn.h`).
pub const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4: u32 = 4;

/// Selects the highest `WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS`
/// struct version supported by the runtime `WebAuthNGetApiVersionNumber()` value.
#[must_use]
pub const fn select_make_credential_options_version(api_version: u32) -> u32 {
    if api_version >= 3 {
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4
    } else {
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3
    }
}

/// Returns `(require_resident_key, prefer_resident_key)` Win32 `BOOL` values.
///
/// Per `webauthn.h`, `bPreferResidentKey = TRUE` overrides
/// `bRequireResidentKey`, so `Required` must set `(1, 0)`.
#[must_use]
pub const fn map_resident_key(rk: ResidentKeyRequirement) -> (i32, i32) {
    match rk {
        ResidentKeyRequirement::Required => (1, 0),
        ResidentKeyRequirement::Preferred => (0, 1),
        ResidentKeyRequirement::Discouraged => (0, 0),
    }
}

/// Validates and preserves exact COSE algorithm preference order (for example
/// `[-49, -48, -50, -8, -7]`) for `WEBAUTHN_COSE_CREDENTIAL_PARAMETERS`.
pub fn map_cose_params(params: &[PubKeyCredParam]) -> Result<Vec<i32>, PasskeyError> {
    if params.is_empty() {
        return Err(PasskeyError::InvalidOptions("pubKeyCredParams must not be empty".into()));
    }
    let mut out = Vec::with_capacity(params.len());
    for param in params {
        if param.kind != CREDENTIAL_TYPE_PUBLIC_KEY {
            return Err(PasskeyError::InvalidOptions(
                "pubKeyCredParams entry type must be public-key".into(),
            ));
        }
        out.push(param.alg);
    }
    Ok(out)
}

/// Maps a failing Windows `HRESULT` from `webauthn.dll` to a structured
/// [`PasskeyError`] without leaking memory or secret material.
#[must_use]
pub fn map_webauthn_hresult(hr: u32) -> PasskeyError {
    match hr {
        // ERROR_CANCELLED | NTE_USER_CANCELLED
        0x8007_04C7 | 0x8009_0036 => PasskeyError::UserCancelled,
        // ERROR_TIMEOUT
        0x8007_05B4 => PasskeyError::Timeout,
        // NTE_EXISTS
        0x8009_000F => PasskeyError::DuplicateCredential,
        // NTE_NOT_FOUND | NTE_BAD_KEYSET
        0x8009_0011 | 0x8009_0016 => PasskeyError::NoMatchingCredential,
        // NTE_NOT_SUPPORTED
        0x8009_0029 => {
            PasskeyError::NotSupported("operation not supported by Windows Hello".into())
        }
        _ => PasskeyError::PlatformError(format!("webauthn.dll failed (0x{hr:08x})")),
    }
}

/// Builds canonical UTF-8 `clientDataJSON` bytes for Windows Hello ceremonies.
pub fn build_windows_client_data(
    ceremony_type: &str,
    challenge: &str,
    origin: &str,
) -> Result<Vec<u8>, PasskeyError> {
    build_client_data_json(ceremony_type, challenge, origin).map(String::into_bytes)
}

/// Assembles and validates a [`RegistrationResponseJson`] from raw Windows
/// Hello attestation output buffers.
pub fn assemble_registration_response(
    credential_id: &[u8],
    client_data_json: &[u8],
    attestation_object: &[u8],
    attachment: WindowsAuthenticatorAttachment,
) -> Result<RegistrationResponseJson, PasskeyError> {
    let id = URL_SAFE_NO_PAD.encode(credential_id);
    let response = RegistrationResponseJson {
        id: id.clone(),
        raw_id: Some(id),
        kind: CREDENTIAL_TYPE_PUBLIC_KEY.to_owned(),
        response: RegistrationResponsePayload {
            client_data_json: URL_SAFE_NO_PAD.encode(client_data_json),
            attestation_object: URL_SAFE_NO_PAD.encode(attestation_object),
            transports: attachment.transports(),
        },
    };
    response.validate()?;
    Ok(response)
}

/// Assembles and validates an [`AuthenticationResponseJson`] from raw Windows
/// Hello assertion output buffers.
pub fn assemble_assertion_response(
    credential_id: &[u8],
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    user_handle: Option<&[u8]>,
) -> Result<AuthenticationResponseJson, PasskeyError> {
    let id = URL_SAFE_NO_PAD.encode(credential_id);
    let user_handle_encoded =
        user_handle.filter(|bytes| !bytes.is_empty()).map(|bytes| URL_SAFE_NO_PAD.encode(bytes));
    let response = AuthenticationResponseJson {
        id: id.clone(),
        raw_id: Some(id),
        kind: CREDENTIAL_TYPE_PUBLIC_KEY.to_owned(),
        response: AuthenticationResponsePayload {
            client_data_json: URL_SAFE_NO_PAD.encode(client_data_json),
            authenticator_data: URL_SAFE_NO_PAD.encode(authenticator_data),
            signature: URL_SAFE_NO_PAD.encode(signature),
            user_handle: user_handle_encoded,
        },
    };
    response.validate()?;
    Ok(response)
}

#[cfg(target_os = "windows")]
pub use ffi::WindowsHelloPasskeyProvider;

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
mod ffi {
    use std::ffi::{c_char, c_void};
    use std::mem;
    use std::ptr;
    use std::slice;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use pq_auth_native::{
        AuthenticationResponseJson, CREDENTIAL_TYPE_PUBLIC_KEY, NativePasskeyProvider,
        PasskeyError, PublicKeyCredentialCreationOptionsJson, PublicKeyCredentialDescriptor,
        PublicKeyCredentialRequestOptionsJson, RegistrationResponseJson,
    };

    use super::{
        WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4, WindowsHelloConfig,
        assemble_assertion_response, assemble_registration_response, build_windows_client_data,
        encode_wide_nul, map_cose_params, map_resident_key, map_user_verification,
        map_webauthn_hresult, select_make_credential_options_version,
    };

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const S_OK: u32 = 0;

    const WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_CLIENT_DATA_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_CREDENTIAL_CURRENT_VERSION: u32 = 1;
    const WEBAUTHN_ENTERPRISE_ATTESTATION_NONE: u32 = 0;
    const WEBAUTHN_LARGE_BLOB_SUPPORT_NONE: u32 = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
    }

    #[repr(C)]
    struct WebAuthnRpEntityInformation {
        dw_version: u32,
        pwsz_id: *const u16,
        pwsz_name: *const u16,
        pwsz_icon: *const u16,
    }

    #[repr(C)]
    struct WebAuthnUserEntityInformation {
        dw_version: u32,
        cb_id: u32,
        pb_id: *const u8,
        pwsz_name: *const u16,
        pwsz_icon: *const u16,
        pwsz_display_name: *const u16,
    }

    #[repr(C)]
    struct WebAuthnClientData {
        dw_version: u32,
        cb_client_data_json: u32,
        pb_client_data_json: *const u8,
        pwsz_hash_alg_id: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCoseCredentialParameter {
        dw_version: u32,
        pwsz_credential_type: *const u16,
        l_alg: i32,
    }

    #[repr(C)]
    struct WebAuthnCoseCredentialParameters {
        c_credential_parameters: u32,
        p_credential_parameters: *const WebAuthnCoseCredentialParameter,
    }

    #[repr(C)]
    struct WebAuthnCredential {
        dw_version: u32,
        cb_id: u32,
        pb_id: *const u8,
        pwsz_credential_type: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCredentials {
        c_credentials: u32,
        p_credentials: *const WebAuthnCredential,
    }

    #[repr(C)]
    struct WebAuthnExtensions {
        c_extensions: u32,
        p_extensions: *const c_void,
    }

    #[repr(C)]
    struct WebAuthnAuthenticatorMakeCredentialOptionsV4 {
        dw_version: u32,
        dw_timeout_milliseconds: u32,
        credential_list: WebAuthnCredentials,
        extensions: WebAuthnExtensions,
        dw_authenticator_attachment: u32,
        b_require_resident_key: i32,
        dw_user_verification_requirement: u32,
        dw_attestation_conveyance_preference: u32,
        dw_flags: u32,
        p_cancellation_id: *const c_void,
        p_exclude_credential_list: *const c_void,
        dw_enterprise_attestation: u32,
        dw_large_blob_support: u32,
        b_prefer_resident_key: i32,
    }

    #[repr(C)]
    struct WebAuthnCredentialAttestation {
        dw_version: u32,
        pwsz_format_type: *const u16,
        cb_authenticator_data: u32,
        pb_authenticator_data: *const u8,
        cb_attestation: u32,
        pb_attestation: *const u8,
        dw_attestation_decode_type: u32,
        pv_attestation_decode: *mut c_void,
        cb_attestation_object: u32,
        pb_attestation_object: *const u8,
        cb_credential_id: u32,
        pb_credential_id: *const u8,
    }

    #[repr(C)]
    struct WebAuthnAuthenticatorGetAssertionOptionsV4 {
        dw_version: u32,
        dw_timeout_milliseconds: u32,
        credential_list: WebAuthnCredentials,
        extensions: WebAuthnExtensions,
        dw_authenticator_attachment: u32,
        dw_user_verification_requirement: u32,
        dw_flags: u32,
        pwsz_u2f_app_id: *const u16,
        pb_u2f_app_id: *mut i32,
        p_cancellation_id: *const c_void,
        p_allow_credential_list: *const c_void,
    }

    #[repr(C)]
    struct WebAuthnAssertion {
        dw_version: u32,
        cb_authenticator_data: u32,
        pb_authenticator_data: *const u8,
        cb_signature: u32,
        pb_signature: *const u8,
        credential: WebAuthnCredential,
        cb_user_id: u32,
        pb_user_id: *const u8,
    }

    type FnGetApiVersionNumber = unsafe extern "system" fn() -> u32;
    type FnIsAvailable = unsafe extern "system" fn(*mut i32) -> u32;
    type FnMakeCredential = unsafe extern "system" fn(
        *mut c_void,
        *const WebAuthnRpEntityInformation,
        *const WebAuthnUserEntityInformation,
        *const WebAuthnCoseCredentialParameters,
        *const WebAuthnClientData,
        *const WebAuthnAuthenticatorMakeCredentialOptionsV4,
        *mut *mut WebAuthnCredentialAttestation,
    ) -> u32;
    type FnFreeAttestation = unsafe extern "system" fn(*mut WebAuthnCredentialAttestation);
    type FnGetAssertion = unsafe extern "system" fn(
        *mut c_void,
        *const u16,
        *const WebAuthnClientData,
        *const WebAuthnAuthenticatorGetAssertionOptionsV4,
        *mut *mut WebAuthnAssertion,
    ) -> u32;
    type FnFreeAssertion = unsafe extern "system" fn(*mut WebAuthnAssertion);

    struct DllHandle(*mut c_void);

    impl DllHandle {
        fn load_webauthn() -> Result<Self, PasskeyError> {
            let name = encode_wide_nul("webauthn.dll")?;
            // SAFETY: `name` is a valid NUL-terminated UTF-16 string and
            // `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts loading strictly to System32.
            let handle = unsafe {
                LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if handle.is_null() {
                return Err(PasskeyError::NotSupported("webauthn.dll is unavailable".into()));
            }
            Ok(Self(handle))
        }

        fn proc_addr(&self, symbol: &'static [u8]) -> Result<*mut c_void, PasskeyError> {
            debug_assert!(symbol.ends_with(&[0]));
            // SAFETY: `self.0` is a live HMODULE and `symbol` is a static NUL-terminated ASCII name.
            let addr = unsafe { GetProcAddress(self.0, symbol.as_ptr().cast::<c_char>()) };
            if addr.is_null() {
                return Err(PasskeyError::NotSupported(
                    "required webauthn.dll export missing".into(),
                ));
            }
            Ok(addr)
        }
    }

    impl Drop for DllHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `LoadLibraryExW` and is freed exactly once.
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    struct AttestationGuard {
        ptr: *mut WebAuthnCredentialAttestation,
        free_fn: FnFreeAttestation,
    }

    impl Drop for AttestationGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `WebAuthNAuthenticatorMakeCredential`
                // and is released exactly once with `WebAuthNFreeCredentialAttestation`.
                unsafe { (self.free_fn)(self.ptr) };
            }
        }
    }

    struct AssertionGuard {
        ptr: *mut WebAuthnAssertion,
        free_fn: FnFreeAssertion,
    }

    impl Drop for AssertionGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `WebAuthNAuthenticatorGetAssertion`
                // and is released exactly once with `WebAuthNFreeAssertion`.
                unsafe { (self.free_fn)(self.ptr) };
            }
        }
    }

    fn resolve_hwnd(configured: usize) -> *mut c_void {
        if configured != 0 {
            return configured as *mut c_void;
        }
        // SAFETY: `GetForegroundWindow` takes no arguments and returns a nullable HWND.
        unsafe { GetForegroundWindow() }
    }

    fn decode_descriptor_ids(
        descriptors: Option<&[PublicKeyCredentialDescriptor]>,
    ) -> Result<Vec<Vec<u8>>, PasskeyError> {
        let mut ids = Vec::new();
        if let Some(list) = descriptors {
            for desc in list {
                let bytes = URL_SAFE_NO_PAD
                    .decode(&desc.id)
                    .map_err(|_| PasskeyError::InvalidOptions("invalid credential id".into()))?;
                ids.push(bytes);
            }
        }
        Ok(ids)
    }

    fn build_native_credentials(
        ids: &[Vec<u8>],
        cred_type_wide: &[u16],
    ) -> Result<Vec<WebAuthnCredential>, PasskeyError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let cb_id = u32::try_from(id.len())
                .map_err(|_| PasskeyError::InvalidOptions("credential id too large".into()))?;
            out.push(WebAuthnCredential {
                dw_version: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cb_id,
                pb_id: id.as_ptr(),
                pwsz_credential_type: cred_type_wide.as_ptr(),
            });
        }
        Ok(out)
    }

    unsafe fn slice_from_raw<'a>(ptr: *const u8, len: u32) -> Result<&'a [u8], PasskeyError> {
        if len == 0 {
            return Ok(&[]);
        }
        if ptr.is_null() {
            return Err(PasskeyError::InvalidResponse("webauthn.dll returned null buffer".into()));
        }
        isize::try_from(len).map_err(|_| {
            PasskeyError::InvalidResponse("webauthn.dll buffer exceeds isize".into())
        })?;
        let byte_len = usize::try_from(len).map_err(|_| {
            PasskeyError::InvalidResponse("webauthn.dll buffer exceeds usize".into())
        })?;
        // SAFETY: Caller guarantees `ptr` is valid for `byte_len` bytes for lifetime `'a`,
        // and `len` has been verified to fit in both `isize` and `usize`.
        Ok(unsafe { slice::from_raw_parts(ptr, byte_len) })
    }

    /// Windows Hello passkey provider backed by system `webauthn.dll`.
    #[derive(Debug, Clone)]
    pub struct WindowsHelloPasskeyProvider {
        config: WindowsHelloConfig,
    }

    impl WindowsHelloPasskeyProvider {
        /// Creates a new Windows Hello provider for the given validated config.
        #[must_use]
        pub fn new(config: WindowsHelloConfig) -> Self {
            Self { config }
        }
    }

    impl NativePasskeyProvider for WindowsHelloPasskeyProvider {
        fn is_available(&self) -> bool {
            let Ok(dll) = DllHandle::load_webauthn() else {
                return false;
            };
            let Ok(sym) = dll.proc_addr(b"WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable\0")
            else {
                return false;
            };
            // SAFETY: Export signature matches Windows `webauthn.h`.
            let is_avail: FnIsAvailable = unsafe { mem::transmute(sym) };
            let mut available: i32 = 0;
            // SAFETY: `available` is a valid initialized `BOOL` out-parameter.
            let hr = unsafe { is_avail(&mut available) };
            hr == S_OK && available != 0
        }

        fn register_passkey(
            &self,
            options: &PublicKeyCredentialCreationOptionsJson,
        ) -> Result<RegistrationResponseJson, PasskeyError> {
            options.validate()?;
            let dll = DllHandle::load_webauthn()?;
            // SAFETY: Export signatures match Windows `webauthn.h`.
            let make_cred: FnMakeCredential =
                unsafe { mem::transmute(dll.proc_addr(b"WebAuthNAuthenticatorMakeCredential\0")?) };
            let free_att: FnFreeAttestation =
                unsafe { mem::transmute(dll.proc_addr(b"WebAuthNFreeCredentialAttestation\0")?) };
            let api_version = match dll.proc_addr(b"WebAuthNGetApiVersionNumber\0") {
                Ok(sym) => {
                    // SAFETY: Export signature matches Windows `webauthn.h`.
                    let get_ver: FnGetApiVersionNumber = unsafe { mem::transmute(sym) };
                    // SAFETY: `WebAuthNGetApiVersionNumber` takes no arguments.
                    unsafe { get_ver() }
                }
                Err(_) => 1,
            };
            let make_options_version = select_make_credential_options_version(api_version);

            let rp_id = encode_wide_nul(&options.rp.id)?;
            let rp_name = encode_wide_nul(&options.rp.name)?;
            let user_name = encode_wide_nul(&options.user.name)?;
            let user_display_name = encode_wide_nul(&options.user.display_name)?;
            let user_id_bytes = URL_SAFE_NO_PAD
                .decode(&options.user.id)
                .map_err(|_| PasskeyError::InvalidOptions("invalid user.id".into()))?;
            let hash_alg = encode_wide_nul("SHA-256")?;
            let cred_type = encode_wide_nul(CREDENTIAL_TYPE_PUBLIC_KEY)?;
            let client_data_bytes = build_windows_client_data(
                "webauthn.create",
                &options.challenge,
                &self.config.origin,
            )?;

            let algs = map_cose_params(&options.pub_key_cred_params)?;
            let native_params: Vec<WebAuthnCoseCredentialParameter> = algs
                .iter()
                .map(|&l_alg| WebAuthnCoseCredentialParameter {
                    dw_version: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                    pwsz_credential_type: cred_type.as_ptr(),
                    l_alg,
                })
                .collect();

            let excluded_ids = decode_descriptor_ids(options.exclude_credentials.as_deref())?;
            let excluded_creds = build_native_credentials(&excluded_ids, &cred_type)?;

            let rp_info = WebAuthnRpEntityInformation {
                dw_version: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
                pwsz_id: rp_id.as_ptr(),
                pwsz_name: rp_name.as_ptr(),
                pwsz_icon: ptr::null(),
            };
            let user_info = WebAuthnUserEntityInformation {
                dw_version: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
                cb_id: u32::try_from(user_id_bytes.len())
                    .map_err(|_| PasskeyError::InvalidOptions("user.id too large".into()))?,
                pb_id: user_id_bytes.as_ptr(),
                pwsz_name: user_name.as_ptr(),
                pwsz_icon: ptr::null(),
                pwsz_display_name: user_display_name.as_ptr(),
            };
            let cose_params = WebAuthnCoseCredentialParameters {
                c_credential_parameters: u32::try_from(native_params.len())
                    .map_err(|_| PasskeyError::InvalidOptions("too many COSE params".into()))?,
                p_credential_parameters: native_params.as_ptr(),
            };
            let client_data = WebAuthnClientData {
                dw_version: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
                cb_client_data_json: u32::try_from(client_data_bytes.len())
                    .map_err(|_| PasskeyError::InvalidOptions("clientDataJSON too large".into()))?,
                pb_client_data_json: client_data_bytes.as_ptr(),
                pwsz_hash_alg_id: hash_alg.as_ptr(),
            };
            let (require_rk, prefer_rk) =
                map_resident_key(options.authenticator_selection.resident_key);
            let native_options = WebAuthnAuthenticatorMakeCredentialOptionsV4 {
                dw_version: make_options_version,
                dw_timeout_milliseconds: u32::try_from(options.timeout).unwrap_or(u32::MAX),
                credential_list: WebAuthnCredentials {
                    c_credentials: u32::try_from(excluded_creds.len()).map_err(|_| {
                        PasskeyError::InvalidOptions("too many excluded creds".into())
                    })?,
                    p_credentials: if excluded_creds.is_empty() {
                        ptr::null()
                    } else {
                        excluded_creds.as_ptr()
                    },
                },
                extensions: WebAuthnExtensions { c_extensions: 0, p_extensions: ptr::null() },
                dw_authenticator_attachment: self.config.attachment as u32,
                b_require_resident_key: require_rk,
                dw_user_verification_requirement: map_user_verification(
                    options.authenticator_selection.user_verification,
                ),
                dw_attestation_conveyance_preference:
                    WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                dw_flags: 0,
                p_cancellation_id: ptr::null(),
                p_exclude_credential_list: ptr::null(),
                dw_enterprise_attestation: WEBAUTHN_ENTERPRISE_ATTESTATION_NONE,
                dw_large_blob_support: WEBAUTHN_LARGE_BLOB_SUPPORT_NONE,
                b_prefer_resident_key: prefer_rk,
            };

            let mut out_ptr: *mut WebAuthnCredentialAttestation = ptr::null_mut();
            // SAFETY: All pointers reference stack/vec allocations live for the entire call.
            let hr = unsafe {
                make_cred(
                    resolve_hwnd(self.config.window_handle),
                    &rp_info,
                    &user_info,
                    &cose_params,
                    &client_data,
                    &native_options,
                    &mut out_ptr,
                )
            };
            if hr != S_OK {
                return Err(map_webauthn_hresult(hr));
            }
            if out_ptr.is_null() {
                return Err(PasskeyError::InvalidResponse(
                    "webauthn.dll returned null attestation".into(),
                ));
            }
            let guard = AttestationGuard { ptr: out_ptr, free_fn: free_att };
            // SAFETY: `guard.ptr` is non-null and initialized by `WebAuthNAuthenticatorMakeCredential`.
            let att = unsafe { &*guard.ptr };
            let cred_id = unsafe { slice_from_raw(att.pb_credential_id, att.cb_credential_id)? };
            let att_obj =
                unsafe { slice_from_raw(att.pb_attestation_object, att.cb_attestation_object)? };

            assemble_registration_response(
                cred_id,
                &client_data_bytes,
                att_obj,
                self.config.attachment,
            )
        }

        fn authenticate_passkey(
            &self,
            options: &PublicKeyCredentialRequestOptionsJson,
        ) -> Result<AuthenticationResponseJson, PasskeyError> {
            options.validate()?;
            let dll = DllHandle::load_webauthn()?;
            // SAFETY: Export signatures match Windows `webauthn.h`.
            let get_assertion: FnGetAssertion =
                unsafe { mem::transmute(dll.proc_addr(b"WebAuthNAuthenticatorGetAssertion\0")?) };
            let free_assertion: FnFreeAssertion =
                unsafe { mem::transmute(dll.proc_addr(b"WebAuthNFreeAssertion\0")?) };

            let rp_id = encode_wide_nul(&options.rp_id)?;
            let hash_alg = encode_wide_nul("SHA-256")?;
            let cred_type = encode_wide_nul(CREDENTIAL_TYPE_PUBLIC_KEY)?;
            let client_data_bytes =
                build_windows_client_data("webauthn.get", &options.challenge, &self.config.origin)?;

            let allowed_ids = decode_descriptor_ids(options.allow_credentials.as_deref())?;
            let allowed_creds = build_native_credentials(&allowed_ids, &cred_type)?;

            let client_data = WebAuthnClientData {
                dw_version: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
                cb_client_data_json: u32::try_from(client_data_bytes.len())
                    .map_err(|_| PasskeyError::InvalidOptions("clientDataJSON too large".into()))?,
                pb_client_data_json: client_data_bytes.as_ptr(),
                pwsz_hash_alg_id: hash_alg.as_ptr(),
            };
            let native_options = WebAuthnAuthenticatorGetAssertionOptionsV4 {
                dw_version: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
                dw_timeout_milliseconds: u32::try_from(options.timeout).unwrap_or(u32::MAX),
                credential_list: WebAuthnCredentials {
                    c_credentials: u32::try_from(allowed_creds.len()).map_err(|_| {
                        PasskeyError::InvalidOptions("too many allowed creds".into())
                    })?,
                    p_credentials: if allowed_creds.is_empty() {
                        ptr::null()
                    } else {
                        allowed_creds.as_ptr()
                    },
                },
                extensions: WebAuthnExtensions { c_extensions: 0, p_extensions: ptr::null() },
                dw_authenticator_attachment: self.config.attachment as u32,
                dw_user_verification_requirement: map_user_verification(options.user_verification),
                dw_flags: 0,
                pwsz_u2f_app_id: ptr::null(),
                pb_u2f_app_id: ptr::null_mut(),
                p_cancellation_id: ptr::null(),
                p_allow_credential_list: ptr::null(),
            };

            let mut out_ptr: *mut WebAuthnAssertion = ptr::null_mut();
            // SAFETY: All pointers reference stack/vec allocations live for the entire call.
            let hr = unsafe {
                get_assertion(
                    resolve_hwnd(self.config.window_handle),
                    rp_id.as_ptr(),
                    &client_data,
                    &native_options,
                    &mut out_ptr,
                )
            };
            if hr != S_OK {
                return Err(map_webauthn_hresult(hr));
            }
            if out_ptr.is_null() {
                return Err(PasskeyError::InvalidResponse(
                    "webauthn.dll returned null assertion".into(),
                ));
            }
            let guard = AssertionGuard { ptr: out_ptr, free_fn: free_assertion };
            // SAFETY: `guard.ptr` is non-null and initialized by `WebAuthNAuthenticatorGetAssertion`.
            let assertion = unsafe { &*guard.ptr };
            let cred_id =
                unsafe { slice_from_raw(assertion.credential.pb_id, assertion.credential.cb_id)? };
            let auth_data = unsafe {
                slice_from_raw(assertion.pb_authenticator_data, assertion.cb_authenticator_data)?
            };
            let sig = unsafe { slice_from_raw(assertion.pb_signature, assertion.cb_signature)? };
            let user_handle = if assertion.cb_user_id > 0 {
                Some(unsafe { slice_from_raw(assertion.pb_user_id, assertion.cb_user_id)? })
            } else {
                None
            };

            assemble_assertion_response(cred_id, &client_data_bytes, auth_data, sig, user_handle)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_auth_native::{
        ResidentKeyRequirement, UserVerificationRequirement, default_pub_key_cred_params,
    };
    use serde_json::Value;

    const FIXTURE_JSON: &str = include_str!("../../../test/shared/webauthn-dto-vectors.json");

    #[test]
    fn windows_hello_safe_helpers_validate_and_assemble_dtos() {
        let cfg = WindowsHelloConfig::new("https://auth.example.org:443")
            .unwrap()
            .with_attachment(WindowsAuthenticatorAttachment::Platform);
        assert_eq!(cfg.origin, "https://auth.example.org");
        assert!(WindowsHelloConfig::new("http://auth.example.org").is_err());
        assert!(WindowsHelloConfig::new("https://auth.example.org/path").is_err());

        assert!(encode_wide_nul("auth.example.org").unwrap().ends_with(&[0]));
        assert!(encode_wide_nul("bad\0id").is_err());

        let algs = map_cose_params(&default_pub_key_cred_params()).unwrap();
        assert_eq!(algs, vec![-49, -48, -50, -8, -7]);
        assert_eq!(map_user_verification(UserVerificationRequirement::Required), 1);
        assert_eq!(map_resident_key(ResidentKeyRequirement::Required), (1, 0));
        assert_eq!(map_resident_key(ResidentKeyRequirement::Preferred), (0, 1));
        assert_eq!(map_resident_key(ResidentKeyRequirement::Discouraged), (0, 0));
        assert_eq!(WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE, 1);
        assert_eq!(
            select_make_credential_options_version(1),
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3
        );
        assert_eq!(
            select_make_credential_options_version(3),
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4
        );

        assert_eq!(map_webauthn_hresult(0x8007_04C7), PasskeyError::UserCancelled);
        assert_eq!(map_webauthn_hresult(0x8009_0036), PasskeyError::UserCancelled);
        assert_eq!(map_webauthn_hresult(0x8007_05B4), PasskeyError::Timeout);
        assert_eq!(map_webauthn_hresult(0x8009_000F), PasskeyError::DuplicateCredential);
        assert_eq!(map_webauthn_hresult(0x8009_0011), PasskeyError::NoMatchingCredential);
        assert!(matches!(map_webauthn_hresult(0x8009_0029), PasskeyError::NotSupported(_)));

        let fixture: Value = serde_json::from_str(FIXTURE_JSON).unwrap();
        let challenge = fixture["creation_options"]["challenge"].as_str().unwrap();
        let cd = build_windows_client_data("webauthn.create", challenge, &cfg.origin).unwrap();
        let reg = assemble_registration_response(
            &[0x11; 24],
            &cd,
            &[0xa3, 0x01, 0x02],
            WindowsAuthenticatorAttachment::Platform,
        )
        .unwrap();
        assert_eq!(reg.kind, "public-key");
        assert_eq!(reg.raw_id.as_deref(), Some(reg.id.as_str()));
        assert_eq!(reg.response.transports.as_deref(), Some(&["internal".to_owned()][..]));

        let assertion =
            assemble_assertion_response(&[0x22; 24], &cd, &[0x05; 37], &[0x30; 8], Some(b"user-1"))
                .unwrap();
        assert_eq!(assertion.kind, "public-key");
        assert!(assertion.response.user_handle.is_some());
    }
}
