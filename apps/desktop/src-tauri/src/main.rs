#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use wire_api::{ApiConfig, AppState};

fn main() {
    // Launch embedded loopback-only Nero Wire API engine on a background Tokio runtime
    // Note: The desktop shell NEVER runs as root; Real Mode delegates to wire-nethelper.
    std::thread::spawn(|| {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let cfg = ApiConfig {
                bind_addr: "127.0.0.1:7878".to_string(),
                auth_token: None,
                data_dir: PathBuf::from(".nerowire"),
                web_dir: None,
                templates_dir: Some(PathBuf::from("templates")),
                rate_limit_per_min: 2400,
            };
            let state = AppState::new(&cfg);
            let _ = wire_api::serve(cfg, state).await;
        });
    });

    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error running Nero Wire desktop application");
}
