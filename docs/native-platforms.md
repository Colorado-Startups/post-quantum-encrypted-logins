# Native Platforms Guide (macOS, iOS, Windows, Linux)

Setup, entitlements, Universal Links, Windows Hello prerequisites, and manual verification checklists for `crates/pq-auth-native/` and `crates/pq-auth-tauri/`. All examples use placeholder identifiers (`auth.example.org`, `org.example.app`, `TEAMID1234`); replace them with your own app values in your downstream Tauri app.

```mermaid
flowchart TB
  App["Tauri 2 App (WebView JS)"] -->|"Zero tokens across IPC"| Bridge["crates/pq-auth-tauri"]
  Bridge --> Core["crates/pq-auth-native (#![forbid(unsafe_code)])"]
  Core -->|"SessionManager + PKCE S256"| Store["SecretStore (OS Keychain / CredMan / Secret Service)"]
  Core -->|"SystemBrowserAuth"| Loop["Desktop: LoopbackServer (127.0.0.1:0)"]
  Bridge -->|"iOS Swift Plugin (JSON callbacks)"| ASW["ASWebAuthenticationSession + Universal Links"]
  Bridge -->|"iOS/macOS Swift Plugin (JSON callbacks)"| ASA["ASAuthorizationController (Passkeys)"]
  Bridge -->|"Windows cfg-gated FFI (System32 only)"| WH["webauthn.dll (Windows Hello)"]
```

## Platform Capability Matrix

| Platform | Browser Auth (`SystemBrowserAuth`) | Passkeys (`NativePasskeyProvider`) | `SecretStore` (`os-keychain`) | `unsafe` Isolation |
| --- | --- | --- | --- | --- |
| **Linux** | `LoopbackSystemBrowserAuth` (`127.0.0.1:0`) | Bring-your-own or mock (`MockPasskeyProvider`) | Secret Service (pure-Rust D-Bus) | 100% `#![forbid(unsafe_code)]` |
| **macOS** | `LoopbackSystemBrowserAuth` (`127.0.0.1:0`) | `ASAuthorizationController` (`crates/pq-auth-tauri/ios/`) | macOS Keychain | 100% `#![forbid(unsafe_code)]` |
| **iOS** | `IosSystemBrowserAuth` (`ASWebAuthenticationSession` + Universal Links / custom scheme) | `IosPasskeyProvider` (`ASAuthorizationController`) | iOS Protected Data Store | `deny(unsafe_code)` (`tauri::ios_plugin_binding!`, `ios_plugin_init`, and `pthread_main_np` main-thread check) |
| **Windows** | `LoopbackSystemBrowserAuth` (`127.0.0.1:0`) | `WindowsHelloPasskeyProvider` (`webauthn.dll`) | Windows Credential Manager (chunked) | `deny(unsafe_code)` (isolated `windows_passkey::ffi` module only) |

`crates/pq-auth-native` stays **100% `#![forbid(unsafe_code)]`** on every platform and builds on headless Linux CI without Apple or Windows SDKs.

## WebAuthn COSE Algorithm Preference

All DTOs in `crates/pq-auth-native/src/passkey.rs` and `crates/pq-auth-tauri/ios/Sources/PqAuthTauriPlugin/PasskeyModels.swift` match `packages/webauthn/ceremony.ts` and `packages/webauthn/cose.ts` field-for-field:

| Order | Algorithm | COSE ID | Role |
| --- | --- | --- | --- |
| 1 | `ML-DSA-65` | `-49` | Default post-quantum (FIPS 204, RFC 9964 `AKP`) |
| 2 | `ML-DSA-44` | `-48` | Post-quantum fallback |
| 3 | `ML-DSA-87` | `-50` | Post-quantum high-security fallback |
| 4 | `EdDSA` (`Ed25519`) | `-8` | Classical fallback while OS authenticators roll out ML-DSA |
| 5 | `ES256` (`P-256`) | `-7` | Classical fallback (Windows Hello / Apple Passkeys today) |

## iOS & macOS Entitlements

Add the following keys to your downstream app's `.entitlements` file (never commit real Team IDs, bundle IDs, or production domains into this repository):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- Universal Links and Passkey Relying Party binding -->
  <key>com.apple.developer.associated-domains</key>
  <array>
    <string>applinks:auth.example.org</string>
    <string>webcredentials:auth.example.org</string>
  </array>

  <!-- Keychain Sharing group for SecretStore (optional when sharing across app extensions) -->
  <key>keychain-access-groups</key>
  <array>
    <string>$(AppIdentifierPrefix)org.example.app.auth</string>
  </array>
</dict>
</plist>
```

### Universal Links AASA Hosting

Serve `https://auth.example.org/.well-known/apple-app-site-association` with `Content-Type: application/json`, HTTP `200`, and no redirects:

```json
{
  "applinks": {
    "details": [
      {
        "appIDs": ["TEAMID1234.org.example.app"],
        "components": [
          { "/": "/native/callback*" }
        ]
      }
    ]
  },
  "webcredentials": {
    "apps": ["TEAMID1234.org.example.app"]
  }
}
```

### Custom URL Scheme Fallback (iOS < 17.4)

`ASWebAuthenticationSession.Callback.https(host:path:)` requires iOS 17.4+ or macOS 14.4+. On older OS versions, configure a reverse-DNS RFC 8252 private-use scheme (for example `org.example.app`) in `Info.plist`:

> **Bundled federation note:** `packages/federation/` accepts HTTPS Universal Links and loopback HTTP redirects only. On iOS, using bundled federation requires iOS 17.4+ with Universal Links; `IosSystemBrowserAuth::with_custom_scheme` is strictly for external OAuth/OIDC authorization servers configured for private-use scheme redirects.

```xml
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLName</key>
    <string>org.example.app.oauth</string>
    <key>CFBundleURLSchemes</key>
    <array>
      <string>org.example.app</string>
    </array>
  </dict>
</array>
```

Set `prefers_ephemeral_session: true` on `SystemBrowserAuthOptions` when you want `ASWebAuthenticationSession` to skip shared Safari cookies (maps to `prefersEphemeralWebBrowserSession`).

### iOS Threading & Passkey Constraints

- **Off-main-thread requirement:** Call synchronous `TauriIosMobileChannel::invoke_json` from a worker thread (such as `tauri::async_runtime::spawn_blocking`, matching `plugin.rs`), or call `TauriIosMobileChannel::invoke_json_async` from async code. Calling `invoke_json` on the iOS main thread returns `main_thread_blocked` immediately instead of deadlocking `DispatchQueue.main.async`.
- **`excludeCredentials` on iOS < 17.4:** Apple only supports `excludedCredentials` on iOS 17.4+ / macOS 14.4+. The Swift plugin rejects non-empty `excludeCredentials` with `not_supported` on older OS versions so existing passkeys are never silently overwritten (first-time enrollment with empty `excludeCredentials` remains available).
- **Platform algorithm support:** Apple's `ASAuthorizationPlatformPublicKeyCredentialProvider` currently creates ES256 (`-7`) platform passkeys. When `pubKeyCredParams` omits `-7` (such as PQ-only `[-49, -48, -50]`), `registerPasskey` rejects with `not_supported` before presenting Face ID.

## Windows Hello Build Prerequisites

| Requirement | Detail |
| --- | --- |
| OS | Windows 10 2004+ (build 19041+) or Windows 11 with `webauthn.dll` in `System32` |
| Rust target | `x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc` |
| DLL loading safety | `LoadLibraryExW("webauthn.dll", null, LOAD_LIBRARY_SEARCH_SYSTEM32)` prevents DLL search-order hijacking |
| Origin binding | `WindowsHelloConfig::new("https://auth.example.org")` rejects non-HTTPS origins, paths, queries, fragments, and credentials |
| Owner window (`HWND`) | Pass the Tauri WebView window `HWND` via `with_window_handle(hwnd)` so Windows Hello focuses cleanly above your app (defaults to `GetForegroundWindow()`) |
| COSE ordering | `map_cose_params` preserves exact `[-49, -48, -50, -8, -7]` ordering; Windows Hello selects the strongest algorithm the TPM/platform authenticator supports |
| API `< 3` & transports | On WebAuthn API versions `< 3`, `MakeCredentialOptions` falls back to V3 (where `bPreferResidentKey` is ignored on roaming keys). Optional descriptor `transports` are not forwarded because `pExcludeCredentialList`/`pAllowCredentialList` are `NULL` |

## Linux Prerequisites

- Builds out of the box with zero platform SDKs (`crates/pq-auth-native` and `crates/pq-auth-tauri` default features).
- Enable `features = ["os-keychain"]` for pure-Rust D-Bus Secret Service integration (`zbus-secret-service-keyring-store`).
- Desktop OAuth login uses `LoopbackSystemBrowserAuth` bound strictly to `127.0.0.1:0` with constant-time `state` verification and zero-reflection CSP HTML.

## Manual Verification Checklists

### macOS & iOS Simulator

- [ ] Host `apple-app-site-association` on your HTTPS test RP domain and verify with `swcutil` / Apple CDN cache.
- [ ] Run `tauri ios init` / `tauri ios dev` and confirm `crates/pq-auth-tauri/ios/Package.swift` links as static library `pq-auth-tauri`.
- [ ] Launch `IosSystemBrowserAuth` with `prefers_ephemeral_session: false` and `true`; verify cookie isolation matches expectations.
- [ ] Dismiss the `ASWebAuthenticationSession` sheet and confirm `SessionError::LoginCancelled` is returned without leaking URLs or tokens.
- [ ] Complete `registerPasskey` and `authenticatePasskey` in Simulator (Face ID enrolled via **Features -> Face ID -> Enrolled**) and validate the returned JSON against `packages/webauthn/ceremony.ts`.
- [ ] Confirm `pq_auth_session_status` returns only `SessionSummary` (zero tokens, cookies, or emails in WebView JS).

### Windows Hello Hardware Passkeys

- [ ] Build with `cargo test --workspace --locked --target x86_64-pc-windows-msvc` on Windows 10 2004+ / Windows 11.
- [ ] Confirm `WindowsHelloPasskeyProvider::is_available()` returns `true` when Windows Hello PIN or biometrics is configured.
- [ ] Run `register_passkey` with `WindowsAuthenticatorAttachment::Platform` and default `pubKeyCredParams` (`-49, -48, -50, -8, -7`); verify the returned `RegistrationResponseJson` passes `verifyRegistrationResponse` in `packages/webauthn/ceremony.ts`.
- [ ] Cancel the Windows Hello prompt and confirm `PasskeyError::UserCancelled`.
- [ ] Re-register the same credential in `excludeCredentials` and confirm `PasskeyError::DuplicateCredential`.
- [ ] Run `authenticate_passkey`, verify `verifyAuthenticationResponse` passes and advances `signCount`, and verify replaying the older `signCount` returns `SIGN_COUNT_REPLAY`.
