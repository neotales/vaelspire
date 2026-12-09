//! Integration tests for sliding vs. fixed session expirations, hard absolute lifetime
//! ceilings, GDPR privacy redaction, live webhook alerts with HMAC signing, and anomalies.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::testing::prelude::*;
use neotales_notification_sinks::sinks::webhook::verify_hmac_sha256;
use neotales_notification_sinks::{AlertsConfig, Severity, SinkConfig, SinkRuleConfig};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_auth::{Auth, Policy, hash_password};
use vaelx_auth_core::AuthStore as _;
use vaelx_auth_core::privacy::{
    AuditIpMode, PiiLogMode, format_email_for_log, format_ip_for_audit,
};
use vaelx_auth_core::{AuthError, Timestamp};
use vaelx_auth_store_sqlite::open;

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-sessions-alerts";

#[tokio::test]
async fn fixed_and_sliding_sessions_honor_ttl_and_max_lifetime() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = open(&dir.path().join("sess.sqlite")).await.expect("sqlite");
    let now = Timestamp::now_utc();
    let tenant = vaelx_auth_core::Id::now_v7();
    pool.create_tenant(tenant, "sess-test", now)
        .await
        .expect("tenant");
    let hash = hash_password(b"correct-horse-battery-staple").expect("hash");

    // 1. Fixed session policy: does NOT slide even past half-TTL.
    let fixed_auth = Auth::new(
        &pool,
        [0x33; 32],
        Policy {
            session_ttl: time::Duration::hours(2),
            session_sliding: false,
            session_max_lifetime: None,
            ..Policy::default()
        },
    );
    let u1 = fixed_auth
        .sign_up(tenant, "fixed@example.test", &hash, now)
        .await
        .unwrap();
    let issued = fixed_auth
        .issue_direct_session(tenant, u1.id, now)
        .await
        .unwrap();
    let s1 = fixed_auth
        .resolve_session(issued.token().expose(), now + time::Duration::minutes(90))
        .await
        .unwrap();
    assert_eq!(s1.expires_at, now + time::Duration::hours(2));

    // 2. Sliding session with hard 3h ceiling clamps & expires after ceiling.
    let sliding_auth = Auth::new(
        &pool,
        [0x33; 32],
        Policy {
            session_ttl: time::Duration::hours(2),
            session_sliding: true,
            session_max_lifetime: Some(time::Duration::hours(3)),
            ..Policy::default()
        },
    );
    let u2 = sliding_auth
        .sign_up(tenant, "sliding@example.test", &hash, now)
        .await
        .unwrap();
    let issued2 = sliding_auth
        .issue_direct_session(tenant, u2.id, now)
        .await
        .unwrap();
    let s2 = sliding_auth
        .resolve_session(issued2.token().expose(), now + time::Duration::minutes(90))
        .await
        .unwrap();
    assert!(s2.expires_at > now + time::Duration::hours(2));
    assert!(s2.expires_at <= now + time::Duration::hours(3) + time::Duration::seconds(2));

    let expired = sliding_auth
        .resolve_session(
            issued2.token().expose(),
            now + time::Duration::hours(3) + time::Duration::minutes(1),
        )
        .await;
    assert!(matches!(expired, Err(AuthError::Unauthorized)));

    // 3. GDPR log & IP redaction helpers.
    assert_eq!(
        format_email_for_log("wfletcher@neotales.com", PiiLogMode::Masked),
        "wf*******@neotales.com"
    );
    assert_eq!(
        format_ip_for_audit(Some("203.0.113.42"), AuditIpMode::Truncated).as_deref(),
        Some("203.0.113.0/24")
    );
    assert_eq!(
        format_ip_for_audit(Some("203.0.113.42"), AuditIpMode::None),
        None
    );
}

#[tokio::test]
async fn alerts_test_and_anomaly_deliver_hmac_signed_webhooks() {
    type WebhookLog = Arc<Mutex<Vec<(Option<String>, Vec<u8>)>>>;
    let captured: WebhookLog = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                if let Some((head, body)) = raw.split_once("\r\n\r\n") {
                    let sig = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        (k.trim().eq_ignore_ascii_case("x-signature-256"))
                            .then(|| v.trim().to_owned())
                    });
                    cap.lock().unwrap().push((sig, body.as_bytes().to_vec()));
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let secret = "whsec-e2e-signing-secret";
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.pii_log_mode = PiiLogMode::Masked;
    cfg.alerts = AlertsConfig {
        dedupe_window_secs: 0,
        sinks: vec![SinkRuleConfig {
            min_severity: Severity::Info,
            categories: Vec::new(),
            max_retries: 0,
            sink: SinkConfig::Webhook {
                name: "test-hook".to_owned(),
                url: format!("http://{addr}/hook"),
                signing_secret: Some(secret.to_owned()),
                headers: std::collections::BTreeMap::default(),
            },
        }],
    };
    let app = build_application(cfg).expect("app");

    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alerts@acme.test", "password": "AlertsPassword123!" }))
        .await
        .assert_status(201);
    let signin = app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alerts@acme.test", "password": "AlertsPassword123!" }))
        .await;
    signin.assert_status(200);
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "alerts@acme.test")
        .await
        .expect("grant admin");

    // 1. Trigger synthetic alert via /admin/alerts/test.
    let alert_resp = app
        .post("/admin/alerts/test")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "severity": "warn", "title": "Synthetic E2E Alert" }))
        .await;
    alert_resp.assert_status(200);
    assert_eq!(alert_resp.json()["succeeded"], 1);

    // 2. Trigger new-device anomaly via /forward-auth across distinct user agents.
    app.get("/forward-auth")
        .with_cookies_from(&signin)
        .header("user-agent", "AgentAlpha/1.0")
        .await
        .assert_status(200);
    app.get("/forward-auth")
        .with_cookies_from(&signin)
        .header("user-agent", "AgentBeta/2.0")
        .await
        .assert_status(200);

    tokio::time::sleep(Duration::from_millis(150)).await;
    let items = captured.lock().unwrap();
    assert!(!items.is_empty(), "expected at least 1 webhook delivery");
    for (sig, body) in items.iter() {
        let sig_str = sig.as_deref().expect("x-signature-256 header");
        assert!(verify_hmac_sha256(secret.as_bytes(), body, sig_str));
        let text = String::from_utf8_lossy(body);
        assert!(
            !text.contains("alerts@acme.test"),
            "raw email PII must not leak"
        );
    }
}
