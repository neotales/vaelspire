//! Concurrency race and parallel SQLite WAL throughput tests for `vaelspire-app`.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::task::JoinSet;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_auth::{Auth, Policy, hash_password};
use vaelx_auth_core::{AuthStore as _, Id, OneTime, Purpose, Timestamp};
use vaelx_laravel_auth::VaelAuth;

const ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-conc-tok";

#[tokio::test]
async fn concurrent_one_time_consume_allows_strictly_one_winner() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let auth = app.resolve::<VaelAuth>().await;
    let now = Timestamp::now_utc();
    let hash = hash_password(b"StrongConcurrency1!").expect("hash");
    let core = Auth::new(auth.store(), [0x42_u8; 32], Policy::default());
    let user = core
        .call()
        .sign_up(auth.tenant_id(), "race@conc.test", &hash, now)
        .await
        .expect("sign_up");

    let digest: [u8; 32] = Sha256::digest(b"single-use-secret-token").into();
    let proof = OneTime {
        id: Id::now_v7(),
        user_id: user.id,
        purpose: Purpose::VerifyEmail,
        token_digest: digest.to_vec(),
        expires_at: now + time::Duration::minutes(10),
    };
    auth.store()
        .create_one_time(&proof, None, now)
        .await
        .expect("create_one_time");

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let a = auth.clone();
        set.spawn(async move {
            a.store()
                .consume_one_time(Purpose::VerifyEmail, &digest, None, None, now)
                .await
                .is_ok()
        });
    }

    let mut winners = 0_usize;
    while let Some(res) = set.join_next().await {
        if res.expect("task") {
            winners += 1;
        }
    }
    assert_eq!(
        winners, 1,
        "strictly one concurrent caller may consume one-time proof"
    );
}

#[tokio::test]
async fn concurrent_refresh_token_rotation_allows_strictly_one_winner() {
    let app = Arc::new(build_application(VaelspireBootstrapConfig::for_testing()).expect("app"));
    app.post("/sign-up")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "rot@conc.test", "password": "StrongConcurrency1!" }))
        .await
        .assert_status(201);
    let signin = app
        .post("/sign-in")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "rot@conc.test", "password": "StrongConcurrency1!" }))
        .await;
    signin.assert_status(200);
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "rot@conc.test")
        .await
        .expect("admin");

    let secret = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "client_id": "conc-client",
            "name": "Conc Client",
            "confidential": true,
            "redirect_uris": ["https://conc.test/cb"],
            "allowed_scopes": ["openid", "offline_access"],
            "require_pkce": true
        }))
        .await
        .json()["client_secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let verifier = "conc-pkce-verifier-0123456789abcdef-48bytes";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "response_type": "code",
            "client_id": "conc-client",
            "redirect_uri": "https://conc.test/cb",
            "scope": "openid offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .await
        .json()["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let refresh = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://conc.test/cb",
            "client_id": "conc-client",
            "client_secret": secret,
            "code_verifier": verifier
        }))
        .await
        .json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let a = Arc::clone(&app);
        let rf = refresh.clone();
        let sec = secret.clone();
        set.spawn(async move {
            let resp = a
                .post("/oauth2/token")
                .json(json!({
                    "grant_type": "refresh_token",
                    "refresh_token": rf,
                    "client_id": "conc-client",
                    "client_secret": sec
                }))
                .await;
            resp.status()
        });
    }

    let mut ok_count = 0_usize;
    while let Some(res) = set.join_next().await {
        if res.expect("task") == 200 {
            ok_count += 1;
        }
    }
    assert_eq!(ok_count, 1, "strictly one concurrent refresh must succeed");
}

#[tokio::test]
async fn sqlite_wal_parallel_forward_auth_burst_updates_metrics_without_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("wal-load.sqlite");
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.database_url = format!("sqlite://{}", db_path.display());
    cfg.rate_limit_enabled = false;
    let app = Arc::new(build_application(cfg).expect("app"));

    app.post("/sign-up")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "burst@conc.test", "password": "StrongConcurrency1!" }))
        .await
        .assert_status(201);
    let signin = Arc::new(
        app.post("/sign-in")
            .header("origin", ORIGIN)
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .json(json!({ "email": "burst@conc.test", "password": "StrongConcurrency1!" }))
            .await,
    );
    signin.assert_status(200);

    let mut set = JoinSet::new();
    for _ in 0..100 {
        let a = Arc::clone(&app);
        let s = Arc::clone(&signin);
        set.spawn(async move { a.get("/forward-auth").with_cookies_from(&s).await.status() });
    }
    while let Some(res) = set.join_next().await {
        assert_eq!(res.expect("burst task"), 200);
    }

    let metrics = app.get("/metrics").await.text();
    assert!(metrics.contains("vaelspire_forward_auth_total{outcome=\"allow\",method=\"session\"}"));
    assert!(metrics.contains("vaelspire_forward_auth_duration_seconds_count"));
}
