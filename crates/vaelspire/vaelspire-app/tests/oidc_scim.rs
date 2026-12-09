//! End-to-end integration tests for OIDC 1.0 (persistent clients, PKCE S256 consent,
//! refresh token rotation & reuse detection, RBAC userinfo claims) and SCIM 2.0 (Users & Groups).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-oidc-scim";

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
async fn persisted_oidc_pkce_consent_refresh_reuse_and_userinfo_work_across_restarts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("oidc-persist.sqlite");
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.database_url = format!("sqlite://{}", db_path.display());

    // Boot instance #1, sign in as admin, and register an OIDC client.
    let app1 = build_application(cfg.clone()).expect("app1");
    let signin1 = sign_up_and_in(&app1, "alice@oidc.test", "StrongOidcPassword1!").await;
    let auth1 = app1.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth1, "alice@oidc.test")
        .await
        .expect("grant admin");
    let create_client = app1
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin1)
        .json(json!({
            "client_id": "vaelsgard-web",
            "name": "Vaelsgard Web",
            "confidential": true,
            "redirect_uris": ["https://vaelsgard.test/cb"],
            "allowed_scopes": ["openid", "email", "profile", "offline_access"]
        }))
        .await;
    create_client.assert_status(201);
    let client_secret = create_client.json()["client_secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    drop(app1);

    // Boot fresh instance #2 against same SQLite DB; client must still exist!
    let app2 = build_application(cfg).expect("app2");
    let signin2 = app2
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alice@oidc.test", "password": "StrongOidcPassword1!" }))
        .await;
    signin2.assert_status(200);

    let list_clients = app2
        .get("/admin/oidc/clients")
        .with_cookies_from(&signin2)
        .await;
    list_clients.assert_status(200);
    assert!(
        list_clients.json()["clients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["client_id"] == "vaelsgard-web")
    );

    // Interactive PKCE S256 consent + token exchange + refresh rotation.
    verify_pkce_and_refresh(&app2, &signin2, &client_secret).await;
}

async fn verify_pkce_and_refresh(
    app2: &laravel::Application,
    signin2: &laravel::testing::TestResponse,
    client_secret: &str,
) {
    let verifier = "vaelspire-pkce-verifier-0123456789abcdef-48bytes";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let authz_q = format!(
        "/oauth2/authorize?response_type=code&client_id=vaelsgard-web&redirect_uri=https://vaelsgard.test/cb&scope=openid%20email%20offline_access&code_challenge={challenge}&code_challenge_method=S256"
    );
    let consent_prompt = app2.get(&authz_q).with_cookies_from(signin2).await;
    consent_prompt.assert_status(200);
    assert_eq!(consent_prompt.json()["consent_required"], true);

    let approved = app2
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin2)
        .json(json!({
            "response_type": "code",
            "client_id": "vaelsgard-web",
            "redirect_uri": "https://vaelsgard.test/cb",
            "scope": "openid email offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .await;
    approved.assert_status(200);
    let code = approved.json()["code"].as_str().expect("code").to_owned();

    let tok1 = app2
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://vaelsgard.test/cb",
            "client_id": "vaelsgard-web",
            "client_secret": client_secret,
            "code_verifier": verifier
        }))
        .await;
    tok1.assert_status(200);
    let access_token = tok1.json()["access_token"].as_str().unwrap().to_owned();
    let refresh1 = tok1.json()["refresh_token"].as_str().unwrap().to_owned();

    let userinfo = app2
        .get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {access_token}"))
        .await;
    userinfo.assert_status(200);
    assert_eq!(userinfo.json()["email"], "alice@oidc.test");

    // Introspect & refresh rotation.
    let introspect = app2
        .post("/oauth2/introspect")
        .json(json!({
            "token": access_token,
            "client_id": "vaelsgard-web",
            "client_secret": client_secret
        }))
        .await;
    introspect.assert_status(200);
    assert_eq!(introspect.json()["active"], true);

    let rot = app2
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh1,
            "client_id": "vaelsgard-web",
            "client_secret": client_secret
        }))
        .await;
    rot.assert_status(200);

    // Reusing rotated refresh token must fail (RFC 6749 400 invalid_grant) and increment anomaly metric.
    app2.post("/oauth2/token")
        .json(json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh1,
            "client_id": "vaelsgard-web",
            "client_secret": client_secret
        }))
        .await
        .assert_status(400);
    let metrics = app2.get("/metrics").await.text();
    assert!(metrics.contains("vaelspire_anomalies_total"));
}

#[tokio::test]
async fn scim_users_and_groups_crud_work_with_per_org_scim_token() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let signin = sign_up_and_in(&app, "scim-admin@acme.test", "StrongScimAdmin123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "scim-admin@acme.test")
        .await
        .expect("grant scim admin");

    // Issue dedicated vs_scim_* token from org portal.
    let tok_res = app
        .post("/org/portal/scim-tokens")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "name": "okta-sync" }))
        .await;
    tok_res.assert_status(201);
    let scim_token = tok_res.json()["token"].as_str().unwrap().to_owned();
    assert!(scim_token.starts_with("vs_scim_"));
    let bearer = format!("Bearer {scim_token}");

    app.get("/scim/v2/ServiceProviderConfig")
        .await
        .assert_status(200);

    let created_u = app
        .post("/scim/v2/Users")
        .header("authorization", &bearer)
        .json(json!({
            "userName": "bob@acme.test",
            "password": "BobScimPassword123!"
        }))
        .await;
    created_u.assert_status(201);
    let bob_id = created_u.json()["id"].as_str().unwrap().to_owned();

    let created_g = app
        .post("/scim/v2/Groups")
        .header("authorization", &bearer)
        .json(json!({
            "displayName": "engineering",
            "externalId": "grp-eng",
            "members": [{ "value": bob_id }]
        }))
        .await;
    created_g.assert_status(201);
    let grp_id = created_g.json()["id"].as_str().unwrap().to_owned();

    let groups: Value = app
        .get("/scim/v2/Groups")
        .header("authorization", &bearer)
        .await
        .json();
    assert_eq!(groups["totalResults"], 1);

    app.patch(format!("/scim/v2/Users/{bob_id}"))
        .header("authorization", &bearer)
        .json(json!({ "active": false }))
        .await
        .assert_status(200);

    app.delete(format!("/scim/v2/Groups/{grp_id}"))
        .header("authorization", &bearer)
        .await
        .assert_status(204);
}
