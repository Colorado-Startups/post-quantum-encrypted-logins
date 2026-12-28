//! Tauri 2 plugin adapter wrapping [`PqAuthBridgeApi`] behind `spawn_blocking`.

use std::sync::Arc;

use pq_auth_native::SessionSummary;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Manager, Runtime, State};

use crate::bridge::{IpcError, LogoutResponse, PqAuthBridgeApi};
use crate::proxy::{AuthenticatedFetchRequest, AuthenticatedFetchResponse};

/// Managed Tauri plugin state holding the thread-safe auth bridge.
pub struct PqAuthPluginState(Arc<dyn PqAuthBridgeApi>);

#[cfg(target_os = "ios")]
#[allow(unsafe_code)]
tauri::ios_plugin_binding!(init_plugin_pq_auth_tauri);

/// Returns the raw Swift plugin initializer symbol for downstream iOS apps
/// that enable `tauri`'s `wry` feature and call `PluginApi::register_ios_plugin`.
#[cfg(target_os = "ios")]
#[allow(unsafe_code)]
pub fn ios_plugin_init() -> unsafe fn() -> *const std::ffi::c_void {
    init_plugin_pq_auth_tauri
}

async fn run_blocking<T, F>(state: State<'_, PqAuthPluginState>, op: F) -> Result<T, IpcError>
where
    T: Send + 'static,
    F: FnOnce(&dyn PqAuthBridgeApi) -> Result<T, IpcError> + Send + 'static,
{
    let bridge = Arc::clone(&state.0);
    tauri::async_runtime::spawn_blocking(move || op(bridge.as_ref()))
        .await
        .map_err(|_| IpcError::new("runtime_error", "auth task execution failed"))?
}

#[tauri::command]
async fn pq_auth_start_login(
    state: State<'_, PqAuthPluginState>,
) -> Result<SessionSummary, IpcError> {
    run_blocking(state, |bridge| bridge.pq_auth_start_login()).await
}

#[tauri::command]
async fn pq_auth_session_status(
    state: State<'_, PqAuthPluginState>,
) -> Result<SessionSummary, IpcError> {
    run_blocking(state, |bridge| bridge.pq_auth_session_status()).await
}

#[tauri::command]
async fn pq_auth_logout(state: State<'_, PqAuthPluginState>) -> Result<LogoutResponse, IpcError> {
    run_blocking(state, |bridge| bridge.pq_auth_logout()).await
}

#[tauri::command]
async fn pq_auth_fetch_authenticated(
    state: State<'_, PqAuthPluginState>,
    request: AuthenticatedFetchRequest,
) -> Result<AuthenticatedFetchResponse, IpcError> {
    run_blocking(state, move |bridge| bridge.pq_auth_fetch_authenticated(request)).await
}

/// Initializes the `pq-auth` Tauri 2 plugin with the provided bridge implementation.
pub fn init<R: Runtime>(bridge: impl PqAuthBridgeApi + 'static) -> TauriPlugin<R> {
    let state = PqAuthPluginState(Arc::new(bridge));
    Builder::new("pq-auth-tauri")
        .invoke_handler(tauri::generate_handler![
            pq_auth_start_login,
            pq_auth_session_status,
            pq_auth_logout,
            pq_auth_fetch_authenticated
        ])
        .setup(move |app, _api| {
            app.manage(state);
            Ok(())
        })
        .build()
}
