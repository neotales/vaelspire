//! Live CLI status & watch commands probing running Vaelspire health, discovery, and metrics.

use std::time::Duration;

use clap::Args;
use serde_json::{Value, json};

/// Arguments for `vaelspire status`.
#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    /// Base URL of a running Vaelspire HTTP server (e.g. `http://127.0.0.1:8080`).
    #[arg(long, env = "VAELSPIRE_URL", default_value = "http://127.0.0.1:8080")]
    pub url: String,
    /// Emit machine-readable JSON instead of plain-text summary.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `vaelspire watch`.
#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    /// Base URL of a running Vaelspire HTTP server.
    #[arg(long, env = "VAELSPIRE_URL", default_value = "http://127.0.0.1:8080")]
    pub url: String,
    /// Poll interval in seconds.
    #[arg(long, default_value_t = 2)]
    pub interval: u64,
    /// Fetch once and exit immediately.
    #[arg(long)]
    pub once: bool,
}

async fn probe_json(client: &reqwest::Client, url: &str) -> Option<Value> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

async fn probe_text(client: &reqwest::Client, url: &str) -> Option<String> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.text().await.ok()
}

/// Executes `vaelspire status`.
///
/// # Errors
/// Returns an error if the HTTP client fails to initialize.
pub async fn run_status(args: &StatusArgs) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| e.to_string())?;
    let base = args.url.trim_end_matches('/');
    let u_health = format!("{base}/health");
    let u_ready = format!("{base}/ready");
    let u_disc = format!("{base}/.well-known/vaelspire");
    let u_metrics = format!("{base}/metrics");
    let (health, ready, discovery, metrics) = tokio::join!(
        probe_json(&client, &u_health),
        probe_json(&client, &u_ready),
        probe_json(&client, &u_disc),
        probe_text(&client, &u_metrics),
    );
    let reachable = health.is_some();

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "url": base,
                "reachable": reachable,
                "health": health,
                "ready": ready,
                "discovery": discovery,
                "metrics_bytes": metrics.as_ref().map(String::len),
            }))
            .map_err(|e| e.to_string())?
        );
    } else if !reachable {
        println!("Vaelspire offline at {base}");
    } else {
        let ready_status = ready
            .as_ref()
            .and_then(|v| v["status"].as_str())
            .unwrap_or("unknown");
        let tenant = ready
            .as_ref()
            .and_then(|v| v["tenant_id"].as_str())
            .unwrap_or("-");
        println!("Vaelspire online at {base} (ready={ready_status}, tenant={tenant})");
        if let Some(raw) = metrics {
            for line in raw.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
                println!("  {line}");
            }
        }
    }
    Ok(())
}

/// Executes `vaelspire watch`.
///
/// # Errors
/// Returns an error if probing fails.
pub async fn run_watch(args: &WatchArgs) -> Result<(), String> {
    let status_args = StatusArgs {
        url: args.url.clone(),
        json: false,
    };
    loop {
        run_status(&status_args).await?;
        if args.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(args.interval.max(1))).await;
    }
    Ok(())
}
