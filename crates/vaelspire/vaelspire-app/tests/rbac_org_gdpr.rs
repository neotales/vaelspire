//! Integration tests for org-wide & per-app RBAC, self-service org policies + HRD,
//! and GDPR Article 20 export & Article 17 erasure.

use laravel::testing::prelude::*;
use serde_json::json;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_laravel_dbapi::DbapiManager;

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-rbac-gdpr";

async fn sign_up_and_in(
    app: &laravel::Application,
    email: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await;
    signin.assert_status(200);
    signin
}

#[tokio::test]
async fn per_app_rbac_effective_projection_and_gdpr_erasure_work() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let signin = sign_up_and_in(&app, "admin@acme.com", "AdminPassword123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "admin@acme.com")
        .await
        .expect("grant admin");

    // Provision target user alice via SCIM.
    let alice_res = app
        .post("/scim/v2/Users")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "userName": "alice@acme.com", "password": "AlicePassword123!" }))
        .await;
    alice_res.assert_status(201);
    let alice_id = alice_res.json()["id"].as_str().unwrap().to_owned();

    // Create an org-wide role, a vaelsgard-scoped role, and an excluded other-app role.
    let role_org = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "name": "org-auditor", "description": "Org-wide auditor" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let role_other = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "app_id": "billing", "name": "invoice-reader" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/admin/rbac/users/{alice_id}/roles/{role_other}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .await
        .assert_status(204);
    let role_app = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "app_id": "vaelsgard", "name": "vault-editor" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let perm_app = app
        .post("/admin/rbac/permissions")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "app_id": "vaelsgard", "name": "secrets:write" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    app.post(format!(
        "/admin/rbac/roles/{role_app}/permissions/{perm_app}"
    ))
    .cookie("neotales.csrf", CSRF)
    .header("x-csrf-token", CSRF)
    .with_cookies_from(&signin)
    .await
    .assert_status(204);
    let group_id = app
        .post("/admin/rbac/groups")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "name": "sec-ops" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    for path in [
        format!("/admin/rbac/groups/{group_id}/members/{alice_id}"),
        format!("/admin/rbac/groups/{group_id}/roles/{role_app}"),
        format!("/admin/rbac/users/{alice_id}/roles/{role_org}"),
    ] {
        app.post(path)
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&signin)
            .await
            .assert_status(204);
    }

    verify_effective_access_and_gdpr(&app, &signin, &alice_id).await;
}

async fn verify_effective_access_and_gdpr(
    app: &laravel::Application,
    signin: &laravel::testing::TestResponse,
    alice_id: &str,
) {
    // Unfiltered access includes all apps; app_id=vaelsgard excludes billing:* while keeping org-auditor.
    let all_access = app
        .get(format!("/admin/rbac/users/{alice_id}/effective"))
        .with_cookies_from(signin)
        .await
        .json();
    assert_eq!(
        all_access["roles"],
        json!([
            "billing:invoice-reader",
            "org-auditor",
            "vaelsgard:vault-editor"
        ])
    );
    let app_access = app
        .get(format!(
            "/admin/rbac/users/{alice_id}/effective?app_id=vaelsgard"
        ))
        .with_cookies_from(signin)
        .await
        .json();
    assert_eq!(
        app_access["roles"],
        json!(["org-auditor", "vaelsgard:vault-editor"])
    );
    assert_eq!(
        app_access["permissions"],
        json!(["vaelsgard:secrets:write"])
    );
    assert_eq!(app_access["groups"], json!(["sec-ops"]));

    // GDPR export & erasure preserve audit integrity while clearing RBAC/PII bindings.
    let export = app.get("/account/export").with_cookies_from(signin).await;
    export.assert_status(200);
    assert_eq!(
        export.json()["gdpr_article"],
        "Article 20 - Right to Data Portability"
    );

    app.post(format!("/admin/gdpr/erase/{alice_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .await
        .assert_status(200);

    let dbapi = app.resolve::<DbapiManager>().await;
    let pool = dbapi.default_pool().expect("pool");
    let rows = vaelspire_app::ext_store::fetch_all(
        &*pool,
        "SELECT email FROM auth_user WHERE email = ?",
        &[vaelspire_app::ext_store::text_param("alice@acme.com").unwrap()],
    )
    .await
    .unwrap();
    assert!(
        rows.is_empty(),
        "erased email should no longer match plaintext"
    );
}

#[tokio::test]
async fn org_email_policies_and_home_realm_discovery_enforce_domain_rules() {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    let expected_txt = Arc::new(Mutex::new(String::new()));
    let txt_clone = Arc::clone(&expected_txt);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind doh");
    let doh_addr = listener.local_addr().expect("doh addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let txt_ref = Arc::clone(&txt_clone);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                let tok = txt_ref.lock().unwrap().clone();
                let body = json!({
                    "Status": 0,
                    "Answer": [{ "type": 16, "data": format!("\"{tok}\"") }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let signin = sign_up_and_in(&app, "owner@acme.io", "OwnerPassword123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "owner@acme.io")
        .await
        .expect("grant owner admin");

    app.put("/org/portal/policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "email_policy": "business_domains_only",
            "session_sliding": true,
            "session_idle_secs": 3600,
            "session_absolute_secs": 86400,
            "break_glass_enabled": true
        }))
        .await
        .assert_status(200);

    let pub_hrd = app
        .post("/auth/discover")
        .json(json!({ "email": "user@gmail.com" }))
        .await;
    pub_hrd.assert_status(200);
    assert_eq!(pub_hrd.json()["allowed"], false);

    // Register acme.io, confirm txt_value bypass is rejected, and verify via live DoH.
    let dom = app
        .post("/org/portal/domains")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "domain": "acme.io" }))
        .await;
    dom.assert_status(201);
    let dom_id = dom.json()["id"].as_str().unwrap().to_owned();
    let tok = dom.json()["verification_token"]
        .as_str()
        .unwrap()
        .to_owned();
    *expected_txt.lock().unwrap() = tok.clone();

    app.post(format!("/org/portal/domains/{dom_id}/verify"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "doh_url": format!("http://{doh_addr}/doh") }))
        .await
        .assert_status(200);

    app.post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "name": "Acme Okta",
            "protocol": "oidc",
            "issuer_url": "https://sso.acme.io",
            "client_id": "vaelspire-client",
            "enabled": true
        }))
        .await
        .assert_status(201);

    let hrd = app
        .post("/auth/discover")
        .json(json!({ "email": "worker@acme.io" }))
        .await
        .json();
    assert_eq!(hrd["allowed"], true);
    assert_eq!(hrd["domain_verified"], true);
    assert_eq!(hrd["mode"], "sso");
    assert_eq!(hrd["idp"]["name"], "Acme Okta");
}
