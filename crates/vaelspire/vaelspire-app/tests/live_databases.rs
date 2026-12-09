#![allow(missing_docs)]

use laravel::Application;
use laravel::testing::MakesHttpRequests as _;
use serde_json::json;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_laravel_auth::VaelAuth;

const ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "live-db-csrf";

async fn verify_rbac_and_proxy(app: &Application, signin: &laravel::testing::TestResponse) {
    let role = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .json(json!({ "name": "ops-role", "description": "Live DB role" }))
        .await;
    role.assert_status(201);
    let role_id = role.json()["id"].as_str().unwrap().to_owned();

    let roles = app.get("/admin/rbac/roles").with_cookies_from(signin).await;
    roles.assert_status(200);
    assert!(
        roles.json()["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == role_id)
    );

    app.post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .json(json!({
            "slug": "live-portal",
            "name": "Live Portal",
            "external_host": "live-portal.local",
            "upstream_url": "http://127.0.0.1:9999",
            "skip_auth_paths": []
        }))
        .await
        .assert_status(201);

    app.get("/forward-auth")
        .with_cookies_from(signin)
        .header("x-forwarded-host", "live-portal.local")
        .header("x-forwarded-uri", "/home")
        .await
        .assert_status(200);
}

async fn verify_oidc_and_gdpr(app: &Application, signin: &laravel::testing::TestResponse) {
    app.post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .json(json!({
            "client_id": "live-app",
            "name": "Live Client",
            "redirect_uris": ["http://localhost:3000/callback"],
            "allowed_scopes": ["openid", "profile", "email"],
            "require_pkce": true,
            "confidential": true,
            "client_secret": "live-secret-123"
        }))
        .await
        .assert_status(201);

    let clients = app
        .get("/admin/oidc/clients")
        .with_cookies_from(signin)
        .await;
    clients.assert_status(200);
    assert!(
        clients.json()["clients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["client_id"] == "live-app")
    );

    let export = app.get("/account/export").with_cookies_from(signin).await;
    export.assert_status(200);
    assert!(export.json()["audit_pagination"].is_object());

    let erased = app
        .delete("/account/erase")
        .with_cookies_from(signin)
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .await;
    erased.assert_status(200);
    assert_eq!(erased.json()["status"], "erased");
}

async fn exercise_vaelspire_on_db(label: &str, url: &str) {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.database_url = url.to_owned();
    cfg.tenant_slug = format!("live-{label}");
    cfg.outpost_allow_private = true;

    let app = build_application(cfg)
        .unwrap_or_else(|e| panic!("[{label}] failed to build application: {e}"));

    app.get("/readyz").await.assert_status(200);

    app.post("/sign-up")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "admin@live.test", "password": "StrongPassword123!" }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "admin@live.test", "password": "StrongPassword123!" }))
        .await;
    signin.assert_status(200);

    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "admin@live.test")
        .await
        .unwrap_or_else(|e| panic!("[{label}] grant admin failed: {e}"));

    verify_rbac_and_proxy(&app, &signin).await;
    verify_oidc_and_gdpr(&app, &signin).await;
}

#[tokio::test]
async fn live_vaelspire_runs_end_to_end_on_postgres_mysql_and_mssql() {
    let mut ran_any = false;

    if let Ok(url) = std::env::var("VAEL_TEST_POSTGRES_URL") {
        ran_any = true;
        exercise_vaelspire_on_db("postgres", &url).await;
    }
    if let Ok(url) = std::env::var("VAEL_TEST_MYSQL_URL") {
        ran_any = true;
        exercise_vaelspire_on_db("mysql", &url).await;
    }
    if let Ok(url) = std::env::var("VAEL_TEST_MSSQL_URL") {
        ran_any = true;
        exercise_vaelspire_on_db("mssql", &url).await;
    }

    if !ran_any {
        eprintln!(
            "skipping live_databases: none of VAEL_TEST_POSTGRES_URL / VAEL_TEST_MYSQL_URL / VAEL_TEST_MSSQL_URL set"
        );
    }
}
