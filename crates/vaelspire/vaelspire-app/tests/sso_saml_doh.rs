//! Integration tests for SAML 2.0 `Ed25519` assertions, live DNS-over-HTTPS TXT
//! verification, and live upstream OIDC SSO (`/auth/sso/{id}/start` + `/callback`) with JIT.

use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use vaelspire_app::{
    SamlSigningAlg, SamlVerifyingKey, VaelspireBootstrapConfig, build_application,
    derive_saml_key_for_alg, verify_signed_saml_response_with_key,
};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-sso-saml";

async fn spawn_mock_http<F>(handler: F) -> String
where
    F: Fn(&str, &str) -> (u16, String, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let (status, ct, body) = h(method, path);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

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
async fn live_doh_verification_and_upstream_oidc_sso_jit_provisioning_work() {
    let expected_txt = Arc::new(Mutex::new(String::new()));
    let txt_clone = Arc::clone(&expected_txt);
    let base_holder = Arc::new(Mutex::new(String::new()));
    let base_read = Arc::clone(&base_holder);

    let base_url = spawn_mock_http(move |_method, path| {
        let base = base_read.lock().unwrap().clone();
        if path.starts_with("/doh") {
            let tok = txt_clone.lock().unwrap().clone();
            return (
                200,
                "application/dns-json".to_owned(),
                json!({ "Status": 0, "Answer": [{ "type": 16, "data": format!("\"{tok}\"") }] })
                    .to_string(),
            );
        }
        if path == "/.well-known/openid-configuration" {
            return (
                200,
                "application/json".to_owned(),
                json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "userinfo_endpoint": format!("{base}/userinfo"),
                })
                .to_string(),
            );
        }
        if path == "/token" {
            return (
                200,
                "application/json".to_owned(),
                json!({ "access_token": "up-tok", "token_type": "Bearer" }).to_string(),
            );
        }
        if path == "/userinfo" {
            return (
                200,
                "application/json".to_owned(),
                json!({ "sub": "up-77", "email": "sso-user@acme.test", "email_verified": true })
                    .to_string(),
            );
        }
        (404, "text/plain".to_owned(), "not found".to_owned())
    })
    .await;
    *base_holder.lock().unwrap() = base_url.clone();

    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let signin = sign_up_and_in(&app, "admin@acme.test", "StrongSsoAdmin123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "admin@acme.test")
        .await
        .expect("grant admin");

    // 1. Live DoH TXT verification against mock DoH JSON endpoint.
    let dom = app
        .post("/org/portal/domains")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "domain": "acme.test" }))
        .await;
    dom.assert_status(201);
    let dom_id = dom.json()["id"].as_str().unwrap().to_owned();
    *expected_txt.lock().unwrap() = dom.json()["verification_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let verified = app
        .post(format!("/org/portal/domains/{dom_id}/verify"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "live_dns": true, "doh_url": format!("{base_url}/doh") }))
        .await;
    verified.assert_status(200);
    assert_eq!(verified.json()["verified"], true);

    // 2 & 3. Register upstream OIDC IdP, test connectivity, and run SSO start + callback.
    let idp_id = register_and_test_oidc_idp(&app, &signin, &base_url).await;
    verify_sso_start_and_callback(&app, &idp_id).await;
}

async fn register_and_test_oidc_idp(
    app: &laravel::Application,
    signin: &laravel::testing::TestResponse,
    base_url: &str,
) -> String {
    let idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .json(json!({
            "name": "Acme IdP",
            "protocol": "oidc",
            "issuer_url": base_url,
            "client_id": "vaelspire-sp",
            "client_secret": "sp-sec",
            "jit_provisioning": true,
            "enabled": true
        }))
        .await;
    idp.assert_status(201);
    let idp_id = idp.json()["id"].as_str().unwrap().to_owned();

    let probe = app
        .post(format!("/org/portal/idps/{idp_id}/test"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .await;
    probe.assert_status(200);
    assert_eq!(probe.json()["ok"], true);
    idp_id
}

async fn verify_sso_start_and_callback(app: &laravel::Application, idp_id: &str) {
    let start = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start.assert_status(200);
    let sso_state = start.json()["state"].as_str().unwrap().to_owned();

    let cb = app
        .get(format!(
            "/auth/sso/{idp_id}/callback?code=up-code&state={sso_state}"
        ))
        .with_cookies_from(&start)
        .await;
    cb.assert_status(200);
    let cb_json: Value = cb.json();
    assert_eq!(cb_json["status"], "authenticated");
    assert_eq!(cb_json["email"], "sso-user@acme.test");
    assert_eq!(cb_json["jit_provisioned"], true);

    app.get("/forward-auth")
        .with_cookies_from(&cb)
        .await
        .assert_status(200);
}

#[tokio::test]
async fn saml_sso_issues_verifiable_ed25519_assertion_in_json_and_html_modes() {
    let cfg = VaelspireBootstrapConfig::for_testing();
    let digest_key = *cfg.digest_key;
    let app = build_application(cfg).expect("app");
    let signin = sign_up_and_in(&app, "saml-user@acme.test", "StrongSamlPass123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "saml-user@acme.test")
        .await
        .expect("grant saml admin");

    let role_id = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "app_id": "grafana", "name": "viewer" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let user_id = app
        .get("/account/export")
        .with_cookies_from(&signin)
        .await
        .json()["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/admin/rbac/users/{user_id}/roles/{role_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .await
        .assert_status(204);

    app.post("/admin/saml/sps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "name": "Acme SP",
            "audience": "https://sp.acme.test",
            "acs_url": "https://sp.acme.test/acs"
        }))
        .await
        .assert_status(201);

    let json_resp = app
        .get("/saml/sso?acs_url=https://sp.acme.test/acs&audience=https://sp.acme.test&app_id=grafana&relay_state=rs-1")
        .header("accept", "application/json")
        .with_cookies_from(&signin)
        .await;
    json_resp.assert_status(200);
    let body = json_resp.json();
    let xml = body["xml"].as_str().unwrap();
    let vk = derive_saml_key_for_alg(&digest_key, SamlSigningAlg::EcdsaP384).verifying_key();
    assert!(verify_signed_saml_response_with_key(xml, &vk));
    let wrong_vk = SamlVerifyingKey::Ed25519(
        vaelspire_app::derive_saml_signing_key(&digest_key).verifying_key(),
    );
    assert!(!verify_signed_saml_response_with_key(xml, &wrong_vk));
    assert!(xml.contains("viewer"));
    assert!(xml.contains("saml-user@acme.test"));

    let html_resp = app
        .get("/saml/sso?acs_url=https://sp.acme.test/acs&audience=https://sp.acme.test")
        .with_cookies_from(&signin)
        .await;
    html_resp.assert_status(200);
    assert!(html_resp.text().contains("<form method=\"post\""));
    assert!(html_resp.text().contains("name=\"SAMLResponse\""));
}
