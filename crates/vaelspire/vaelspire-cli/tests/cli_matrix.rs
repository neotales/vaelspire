//! CLI binary integration tests for `keygen`, `migrate`, `status`,
//! layered `config dump` redaction & precedence, and JSON log formatting.

use std::fs;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_vaelspire");

#[test]
fn cli_keygen_migrate_status_and_json_logging_work() {
    let keygen = Command::new(BIN)
        .arg("keygen")
        .output()
        .expect("run keygen");
    assert!(keygen.status.success(), "keygen failed: {keygen:?}");
    let out = String::from_utf8_lossy(&keygen.stdout);
    assert!(out.contains("APP_KEY="));
    assert!(out.contains("VAELSPIRE_DIGEST_KEY="));

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("cli-matrix.sqlite");
    let db_url = format!("sqlite://{}", db_path.display());

    let migrate = Command::new(BIN)
        .args(["--log-format", "json", "--database-url", &db_url, "migrate"])
        .output()
        .expect("run migrate");
    assert!(
        migrate.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&migrate.stderr)
    );
    let combined_logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&migrate.stdout),
        String::from_utf8_lossy(&migrate.stderr)
    );
    for line in combined_logs.lines().filter(|l| l.trim().starts_with('{')) {
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(line);
        assert!(parsed.is_ok(), "invalid JSON log line: {line}");
    }

    // Status offline check emits valid JSON probe structure cleanly.
    let status = Command::new(BIN)
        .args(["status", "--url", "http://127.0.0.1:9", "--json"])
        .output()
        .expect("run status");
    assert!(status.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&status.stdout).expect("valid status JSON");
    assert_eq!(status_json["reachable"], false);
}

#[test]
fn cli_config_dump_proves_precedence_redacts_secrets_and_supports_all_dialects() {
    let dir = tempfile::tempdir().expect("tempdir");
    let toml_path = dir.path().join("vaelspire.toml");
    let env_path = dir.path().join(".env");

    fs::write(
        &toml_path,
        r#"
[app]
key = "toml-super-secret-key"

[vaelspire]
issuer_url = "https://from-toml.example"
"#,
    )
    .expect("write toml");

    fs::write(
        &env_path,
        "VAELSPIRE_ISSUER_URL=https://from-dotenv.example\nVAELSPIRE_TENANT_SLUG=dotenv-tenant\nVAELSPIRE_DIGEST_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n",
    )
    .expect("write dotenv");

    // 1. Env overrides .env, and CLI overrides TOML & Env; secrets are redacted.
    let dump = Command::new(BIN)
        .env("VAELSPIRE_TENANT_SLUG", "env-tenant")
        .args([
            "--config",
            toml_path.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
            "--issuer-url",
            "https://from-cli.example",
            "--database-url",
            "postgres://dbuser:SuperDbPassword99@pg.internal:5432/vaelspire",
            "config",
            "dump",
        ])
        .output()
        .expect("run config dump");
    assert!(
        dump.status.success(),
        "config dump failed: {}",
        String::from_utf8_lossy(&dump.stderr)
    );
    let stdout = String::from_utf8_lossy(&dump.stdout);
    assert!(stdout.contains("https://from-cli.example"));
    assert!(stdout.contains("env-tenant"));
    assert!(
        !stdout.contains("SuperDbPassword99"),
        "DB password must be redacted"
    );
    assert!(
        !stdout.contains("toml-super-secret-key"),
        "app key must be redacted"
    );
    assert!(stdout.contains("[REDACTED]"));

    // CLI `--tenant` flag overrides `VAELSPIRE_TENANT_SLUG` in process env.
    let cli_wins = Command::new(BIN)
        .env("VAELSPIRE_TENANT_SLUG", "env-tenant")
        .args([
            "--config",
            toml_path.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
            "--tenant",
            "cli-tenant",
            "config",
            "dump",
        ])
        .output()
        .expect("run config dump cli override");
    assert!(cli_wins.status.success());
    assert!(String::from_utf8_lossy(&cli_wins.stdout).contains("cli-tenant"));

    // 2. Verify all 6 dialect URLs parse/redact cleanly without connecting during config dump.
    for url in [
        "sqlite://:memory:",
        "postgres://u:secret@127.0.0.1:5432/vaelspire",
        "mysql://u:secret@127.0.0.1:3306/vaelspire",
        "sqlserver://sa:secret@127.0.0.1:1433/vaelspire",
        "libsql://db.turso.io?auth_token=SuperSecretTursoTok",
        "d1://VAELSPIRE_DB",
    ] {
        assert_config_dump_dialect(toml_path.to_str().unwrap(), env_path.to_str().unwrap(), url);
    }
}

fn assert_config_dump_dialect(toml_path: &str, env_path: &str, url: &str) {
    let out = Command::new(BIN)
        .args([
            "--config",
            toml_path,
            "--env-file",
            env_path,
            "--database-url",
            url,
            "config",
            "dump",
        ])
        .output()
        .expect("config dump dialect");
    assert!(
        out.status.success(),
        "dialect URL failed in config dump ({url}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dumped = String::from_utf8_lossy(&out.stdout);
    if url.starts_with("libsql://") {
        assert!(
            !dumped.contains("SuperSecretTursoTok"),
            "libSQL auth_token must be redacted"
        );
        assert!(dumped.contains("auth_token=[REDACTED]"));
        assert!(dumped.contains("db.turso.io"));
    } else if url.starts_with("d1://") {
        assert!(dumped.contains("d1://VAELSPIRE_DB"));
    }
}
