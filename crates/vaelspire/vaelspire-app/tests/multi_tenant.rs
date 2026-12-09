#![allow(missing_docs)]

use laravel::Application;
use laravel::testing::{MakesHttpRequests as _, TestResponse};
use serde_json::json;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_laravel_auth::VaelAuth;

const ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "mt-csrf-token";

async fn sign_up_with_tenant_hdr(
    app: &Application,
    hdr_name: &str,
    hdr_value: &str,
    email: &str,
    password: &str,
) -> (String, String, TestResponse) {
    let signup = app
        .post("/sign-up")
        .header("origin", ORIGIN)
        .header(hdr_name, hdr_value)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await;
    signup.assert_status(201);
    let user_id = signup.json()["user"]["id"].as_str().unwrap().to_owned();
    let tenant_id = signup.json()["user"]["tenant_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let signin = app
        .post("/sign-in")
        .header("origin", ORIGIN)
        .header(hdr_name, hdr_value)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await;
    signin.assert_status(200);
    (user_id, tenant_id, signin)
}

#[tokio::test]
async fn dynamic_header_and_host_tenant_resolution_enforces_strict_isolation() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.tenant_header = Some("x-vael-tenant".to_owned());
    cfg.tenant_host_map
        .insert("acme.example.test".to_owned(), "acme".to_owned());
    cfg.tenant_host_map
        .insert("globex.example.test".to_owned(), "globex".to_owned());
    cfg.tenant_auto_create = true;
    cfg.outpost_allow_private = true;

    let app = build_application(cfg).expect("boot app");

    let (acme_user_id, acme_tenant_id, signin_acme) = sign_up_with_tenant_hdr(
        &app,
        "x-vael-tenant",
        "acme",
        "alice@shared.test",
        "StrongPassword123!",
    )
    .await;
    let (globex_user_id, globex_tenant_id, signin_globex) = sign_up_with_tenant_hdr(
        &app,
        "host",
        "globex.example.test:8080",
        "alice@shared.test",
        "StrongPassword123!",
    )
    .await;

    assert_ne!(acme_user_id, globex_user_id);
    assert_ne!(acme_tenant_id, globex_tenant_id);
    assert_eq!(
        acme_tenant_id,
        VaelAuth::tenant_id_for_slug("acme").to_string()
    );
    assert_eq!(
        globex_tenant_id,
        VaelAuth::tenant_id_for_slug("globex").to_string()
    );

    let sess_acme = app
        .get("/session")
        .with_cookies_from(&signin_acme)
        .header("x-vael-tenant", "acme")
        .await;
    sess_acme.assert_status(200);
    assert_eq!(
        sess_acme.json()["tenant_id"].as_str(),
        Some(acme_tenant_id.as_str())
    );

    app.get("/session")
        .with_cookies_from(&signin_acme)
        .header("host", "globex.example.test")
        .await
        .assert_status(401);
    app.get("/session")
        .with_cookies_from(&signin_acme)
        .await
        .assert_status(401);

    let base_auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(
        &base_auth.for_tenant_slug("acme"),
        "alice@shared.test",
    )
    .await
    .expect("grant admin acme");
    vaelspire_app::rbac::grant_admin_role_by_email(
        &base_auth.for_tenant_slug("globex"),
        "alice@shared.test",
    )
    .await
    .expect("grant admin globex");

    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin_acme)
        .header("host", "globex.example.test")
        .json(json!({ "name": "breach-role" }))
        .await
        .assert_status(401);

    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin_acme)
        .header("x-vael-tenant", "acme")
        .json(json!({ "name": "acme-only-role", "description": "ACME scoped" }))
        .await
        .assert_status(201);

    app.post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin_acme)
        .header("x-vael-tenant", "acme")
        .json(json!({
            "slug": "acme-portal",
            "name": "ACME Portal",
            "external_host": "acme-portal.example.test",
            "upstream_url": "http://127.0.0.1:9999",
            "skip_auth_paths": []
        }))
        .await
        .assert_status(201);

    verify_tenant_isolation(&app, &signin_acme, &signin_globex).await;
}

async fn verify_tenant_isolation(
    app: &Application,
    signin_acme: &TestResponse,
    signin_globex: &TestResponse,
) {
    let acme_roles = app
        .get("/admin/rbac/roles")
        .with_cookies_from(signin_acme)
        .header("x-vael-tenant", "acme")
        .await;
    acme_roles.assert_status(200);
    assert!(
        acme_roles.json()["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "acme-only-role")
    );

    let globex_roles = app
        .get("/admin/rbac/roles")
        .with_cookies_from(signin_globex)
        .header("host", "globex.example.test")
        .await;
    globex_roles.assert_status(200);
    assert!(
        !globex_roles.json()["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "acme-only-role")
    );

    let acme_apps = app
        .get("/admin/proxy/apps")
        .with_cookies_from(signin_acme)
        .header("x-vael-tenant", "acme")
        .await;
    acme_apps.assert_status(200);
    assert_eq!(acme_apps.json()["apps"].as_array().unwrap().len(), 1);

    let globex_apps = app
        .get("/admin/proxy/apps")
        .with_cookies_from(signin_globex)
        .header("host", "globex.example.test")
        .await;
    globex_apps.assert_status(200);
    assert_eq!(globex_apps.json()["apps"].as_array().unwrap().len(), 0);
}
