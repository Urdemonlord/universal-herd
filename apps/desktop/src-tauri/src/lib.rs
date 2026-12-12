//! Universal Herd desktop: Tauri shell connected to the Herd daemon.
//!
//! The desktop talks to the daemon over the same JSON-RPC NDJSON
//! protocol as the CLI (see `client`). Every command returns
//! `Result<Value, String>` so the frontend always gets a human
//! readable error instead of a stack trace.
//!
//! Commands live in the `commands` submodule, not at the crate root:
//! `#[tauri::command]` on a `pub` function emits the wrapper macro
//! with `#[macro_export]`, which collides with the textual definition
//! when the function sits at the crate root (E0255). One module down
//! the export and the definition land in different namespaces.

pub mod client;
pub mod commands;

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            commands::daemon_status,
            commands::start_daemon,
            commands::scan_projects,
            commands::list_projects,
            commands::list_runtimes,
            commands::set_runtime,
            commands::clear_runtime,
            commands::serve_project,
            commands::unserve_project,
            commands::runtimes_use,
            commands::runtimes_which,
            commands::list_services,
            commands::list_domains,
            commands::secure_domain,
            commands::dns_status,
            commands::dns_start,
            commands::dns_stop,
            commands::dns_install,
            commands::dns_uninstall,
            commands::proxy_status,
            commands::proxy_routes,
            commands::proxy_start,
            commands::proxy_stop,
            commands::doctor,
            commands::trust_install,
            commands::trust_uninstall,
            commands::park_project,
            commands::link_project,
            commands::start_service,
            commands::stop_service,
            commands::service_logs,
            commands::create_service,
            commands::mail_status,
            commands::mail_list,
            commands::mail_get,
            commands::mail_delete,
            commands::mail_delete_all,
            commands::mail_config,
            commands::mail_install,
            commands::mail_uninstall,
            commands::mail_start,
            commands::mail_stop,
            commands::mail_wire_env,
            commands::search_status,
            commands::search_config,
            commands::search_install,
            commands::search_uninstall,
            commands::search_start,
            commands::search_stop,
            commands::search_wire_env,
            commands::storage_status,
            commands::storage_config,
            commands::storage_install,
            commands::storage_uninstall,
            commands::storage_start,
            commands::storage_stop,
            commands::storage_wire_env,
            commands::mongo_status,
            commands::mongo_config,
            commands::mongo_install,
            commands::mongo_uninstall,
            commands::mongo_start,
            commands::mongo_stop,
            commands::mongo_wire_env,
            commands::db_admin_status,
            commands::db_admin_config,
            commands::db_admin_install,
            commands::db_admin_uninstall,
            commands::db_admin_start,
            commands::db_admin_stop,
            commands::reverb_status,
            commands::reverb_start,
            commands::reverb_stop,
            commands::reverb_wire_env,
            commands::share_start,
            commands::share_stop,
            commands::share_list,
            commands::share_url,
            commands::share_status,
            commands::share_set_token,
            commands::dumps_capture,
            commands::dumps_list,
            commands::dumps_clear,
            commands::dumps_status
        ])
        .build(tauri::generate_context!())
        .expect("error while building Universal Herd desktop application");
    app.run(|_app_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } = event {
            // Best effort: the app is quitting anyway, and a daemon
            // that is already gone is not an error. Only a daemon
            // this session started is stopped; see
            // `commands::stop_daemon_if_started`.
            let _ = tauri::async_runtime::block_on(commands::stop_daemon_if_started());
        }
    });
}
