#![forbid(unsafe_code)]
//! Binary entry point for `vaelspire`.

use std::process::ExitCode;

use clap::Parser as _;
use vaelspire_cli::{Cli, LogFormat, run_cli_with};

#[tokio::main]
async fn main() -> ExitCode {
    vaelspire_app::install_default_tls_provider();
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    match cli.log_format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .init();
        }
        LogFormat::Pretty => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
    }

    match run_cli_with(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
