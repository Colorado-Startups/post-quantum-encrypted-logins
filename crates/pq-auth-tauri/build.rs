#[cfg(feature = "tauri-plugin")]
const COMMANDS: &[&str] = &[
    "pq_auth_start_login",
    "pq_auth_session_status",
    "pq_auth_logout",
    "pq_auth_fetch_authenticated",
];

fn main() {
    #[cfg(feature = "tauri-plugin")]
    tauri_plugin::Builder::new(COMMANDS).ios_path("ios").build();
}
