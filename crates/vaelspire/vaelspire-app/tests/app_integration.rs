//! End-to-end HTTP integration tests for `vaelspire-app`.

use laravel::testing::prelude::*;
use serde_json::json;
use vaelspire_app::{UiMode, VaelspireBootstrapConfig, VaelspireRouteConfig, build_application};
use vaelx_laravel_dbapi::DbapiManager;

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF_TOKEN: &str = "csrf-integration-token";

async fn sign_up_and_in(
    app: &laravel::Application,
    email: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": email, "password": password }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": email, "password": password }))
        .await;
    signin.assert_status(200);
    signin
}

#[tokio::test]
async fn default_routes_auth_forward_auth_oidc_saml_gdpr_and_metrics() {
    let app = build_application(VaelspireBootstrapConfig::for_testing())
        .expect("build default vaelspire application");

    app.get("/healthz").await.assert_status(200);
    app.get("/ready").await.assert_status(200);

    let ui_cfg = app.get("/ui-config.json").await;
    ui_cfg.assert_status(200);
    assert_eq!(ui_cfg.json()["authPrefix"], "");
    assert_eq!(ui_cfg.json()["apiPrefix"], "");
    assert_eq!(ui_cfg.json()["oidcPrefix"], "");

    let well_known = app.get("/.well-known/vaelspire").await;
    well_known.assert_status(200);
    assert_eq!(well_known.json()["service"], "vaelspire");

    let oidc_doc = app.get("/.well-known/openid-configuration").await;
    oidc_doc.assert_status(200);
    assert_eq!(
        oidc_doc.json()["jwks_uri"],
        "http://127.0.0.1:8080/.well-known/jwks.json"
    );

    let jwks = app.get("/.well-known/jwks.json").await;
    jwks.assert_status(200);
    assert_ne!(jwks.json()["keys"].as_array().unwrap().len(), 0);

    let saml_meta = app.get("/saml/metadata").await;
    saml_meta.assert_status(200);
    assert!(saml_meta.text().contains("IDPSSODescriptor"));

    // Unauthenticated /forward-auth returns 401.
    app.get("/forward-auth").await.assert_status(401);

    // Sign up & sign in (grant admin role before creating OIDC clients).
    let signin = sign_up_and_in(&app, "alice@acme.test", "StrongPassword123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "alice@acme.test")
        .await
        .expect("grant admin");

    app.get("/session")
        .with_cookies_from(&signin)
        .await
        .assert_status(200);

    // Authenticated /forward-auth returns 200 with X-Auth-User.
    let fwd = app.get("/forward-auth").with_cookies_from(&signin).await;
    fwd.assert_status(200);
    assert!(fwd.header("x-auth-user").is_some());

    // GDPR export returns portable user payload.
    let export = app.get("/account/export").with_cookies_from(&signin).await;
    export.assert_status(200);
    assert_eq!(export.json()["user"]["email"], "alice@acme.test");

    // Register confidential OIDC client (requires auth) & mint client_credentials token.
    app.post("/admin/oidc/clients")
        .json(json!({
            "client_id": "agent-worker",
            "name": "Agent Worker",
            "confidential": true,
            "redirect_uris": ["https://app.example.test/callback"],
            "allowed_scopes": ["openid", "email", "profile"]
        }))
        .await
        .assert_status(401);

    let created_client = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .with_cookies_from(&signin)
        .json(json!({
            "client_id": "agent-worker",
            "name": "Agent Worker",
            "confidential": true,
            "redirect_uris": ["https://app.example.test/callback"],
            "allowed_scopes": ["openid", "email", "profile"]
        }))
        .await;
    created_client.assert_status(201);
    let client_secret = created_client.json()["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();

    let token_resp = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_id": "agent-worker",
            "client_secret": client_secret,
            "scope": "openid email"
        }))
        .await;
    token_resp.assert_status(200);
    assert!(token_resp.json()["access_token"].is_string());

    // Metrics expose Prometheus counters cleanly.
    let metrics = app.get("/metrics").await;
    metrics.assert_status(200);
    assert!(metrics.text().contains("vaelspire_forward_auth_total"));

    // Sign out revokes session.
    app.post("/sign-out")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .with_cookies_from(&signin)
        .await
        .assert_status(204);

    app.get("/forward-auth")
        .with_cookies_from(&signin)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn routes_relocate_behind_custom_prefixes() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.routes = VaelspireRouteConfig::default()
        .with_auth_prefix("/identity")
        .with_oidc_prefix("/idp")
        .with_api_prefix("/platform")
        .with_ui_mode(UiMode::ApiOnly);

    let app = build_application(cfg).expect("build relocated app");

    // Relocated paths answer 200 / 201.
    app.get("/platform/healthz").await.assert_status(200);

    let ui_cfg = app.get("/ui-config.json").await;
    ui_cfg.assert_status(200);
    assert_eq!(ui_cfg.json()["authPrefix"], "/identity");
    assert_eq!(ui_cfg.json()["apiPrefix"], "/platform");
    assert_eq!(ui_cfg.json()["oidcPrefix"], "/idp");

    let oidc = app.get("/idp/.well-known/openid-configuration").await;
    oidc.assert_status(200);
    assert_eq!(
        oidc.json()["token_endpoint"],
        "http://127.0.0.1:8080/idp/oauth2/token"
    );

    app.post("/identity/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "reloc@acme.test", "password": "RelocPassword123!" }))
        .await
        .assert_status(201);

    let signin = app
        .post("/identity/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "reloc@acme.test", "password": "RelocPassword123!" }))
        .await;
    signin.assert_status(200);

    app.get("/platform/forward-auth")
        .with_cookies_from(&signin)
        .await
        .assert_status(200);

    // Unrelocated legacy paths return 404.
    app.get("/healthz").await.assert_status(404);
    app.get("/.well-known/openid-configuration")
        .await
        .assert_status(404);
    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "miss@acme.test", "password": "RelocPassword123!" }))
        .await
        .assert_status(404);
}

#[tokio::test]
async fn conditional_migrations_skip_disabled_auth_tables() {
    use vaelx_laravel_auth::{VaelApiKeyModel, VaelRoleModel, VaelUserModel};
    use vaelx_laravel_dbapi::DbModel;

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_api_keys = false;
    cfg.enable_roles = false;

    let app = build_application(cfg).expect("build minimal auth feature app");
    app.get("/healthz").await.assert_status(200);

    let dbapi = app.resolve::<DbapiManager>().await;
    let pool = dbapi.default_pool().expect("sqlite pool");

    assert!(
        VaelUserModel::query(&*pool).count().await.is_ok(),
        "auth_user table should exist"
    );
    assert!(
        VaelApiKeyModel::query(&*pool).count().await.is_err(),
        "auth_api_key table should not exist when enable_api_keys = false"
    );
    assert!(
        VaelRoleModel::query(&*pool).count().await.is_err(),
        "auth_role table should not exist when enable_roles = false"
    );
}

#[cfg(feature = "embed-ui")]
#[tokio::test]
async fn embedded_ui_serves_obsidian_forge_console() {
    let app = build_application(VaelspireBootstrapConfig::for_testing())
        .expect("build app with embed-ui");
    let ui_res = app.get("/ui/").await;
    ui_res.assert_status(200);
    assert!(ui_res.text().contains("<html"));
}
