#![forbid(unsafe_code)]
//! Binary entry point for `vaelspire-api-app`.

use std::net::SocketAddr;
use std::process::ExitCode;

use tokio::net::TcpListener;
use vaelspire_api_app::{AppConfig, build_router};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = AppConfig::from_env();
    let bind_raw = std::env::var("APP_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "0.0.0.0:8090".to_owned());
    let addr: SocketAddr = match bind_raw.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("invalid APP_BIND '{bind_raw}': {e}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        %addr,
        vaelspire_url = %cfg.vaelspire_url,
        required_role = %cfg.required_role,
        "vaelspire-api-app listening"
    );
    let app = build_router(&cfg);
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
