//! Adversarial regression tests verifying Critical/High security & resource-bound fixes.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use vaelspire_app::security::AnomalyDetector;
use vaelspire_app::state::VaelspireState;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

const ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-regression-tok";

async fn sign_up_and_in(
    app: &laravel::Application,
    email: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    app.post("/sign-up")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await;
    signin.assert_status(200);
    signin
}

async fn setup_proxy_security_apps(
    app: &laravel::Application,
    admin: &laravel::testing::TestResponse,
) {
    for payload in [
        json!({
            "slug": "public-app",
            "name": "Public App",
            "external_host": "public.reg.test",
            "path_prefix": "/",
            "skip_paths": ["/"]
        }),
        json!({
            "slug": "vault-app",
            "name": "Vault App",
            "external_host": "vault.reg.test",
            "path_prefix": "/",
            "app_id": "vault",
            "required_roles": ["vault-admin"],
            "skip_paths": ["/public"]
        }),
    ] {
        app.post("/admin/proxy/apps")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(admin)
            .json(payload)
            .await
            .assert_status(201);
    }
}

#[tokio::test]
async fn crit_01_02_04_forward_auth_traversal_app_override_and_csrf_blocked() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let admin = sign_up_and_in(&app, "admin-c1@reg.test", "StrongPass123!").await;
    let member = sign_up_and_in(&app, "member-c1@reg.test", "StrongPass123!").await;
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "admin-c1@reg.test")
        .await
        .expect("grant admin");

    // CRIT-04: Cookie-authenticated mutation without x-csrf-token must return 403.
    app.post("/admin/rbac/roles")
        .with_cookies_from(&admin)
        .json(json!({ "name": "no-csrf-role" }))
        .await
        .assert_status(403);

    setup_proxy_security_apps(&app, &admin).await;

    // CRIT-01: Untrusted X-Vaelspire-App-Id header must NOT override X-Forwarded-Host policy.
    app.get("/forward-auth")
        .with_cookies_from(&member)
        .header("x-forwarded-host", "vault.reg.test")
        .header("x-forwarded-uri", "/secrets")
        .header("x-vaelspire-app-id", "public-app")
        .await
        .assert_status(403);

    // CRIT-01: public_skip must emit explicit empty identity headers to wipe spoofed downstream values.
    let skip_resp = app
        .get("/forward-auth")
        .header("x-forwarded-host", "vault.reg.test")
        .header("x-forwarded-uri", "/public/logo.png")
        .await;
    skip_resp.assert_status(200);
    assert_eq!(
        skip_resp.header("x-vaelspire-auth-method"),
        Some("public_skip")
    );
    assert_eq!(skip_resp.header("x-vaelspire-email"), Some(""));
    assert_eq!(skip_resp.header("x-vaelspire-roles"), Some(""));
    assert_eq!(skip_resp.header("x-auth-user"), Some(""));

    // CRIT-02: Path traversal & encoded dot segments must NOT bypass skip_paths.
    for smuggled in [
        "/public/../secrets",
        "/public/%2e%2e/secrets",
        "/public/%2e%2e%2fsecrets",
        "/public\\..\\secrets",
    ] {
        let res = app
            .get("/forward-auth")
            .with_cookies_from(&member)
            .header("x-forwarded-host", "vault.reg.test")
            .header("x-forwarded-uri", smuggled)
            .await;
        assert!(res.status() == 400 || res.status() == 403);
    }

    // CRIT-04: GET /oauth2/authorize?approve=1 must NEVER mint a code.
    app.post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "csrf-oidc",
            "name": "CSRF OIDC",
            "confidential": false,
            "redirect_uris": ["https://rp.reg.test/cb"],
            "allowed_scopes": ["openid"],
            "require_pkce": true
        }))
        .await
        .assert_status(201);

    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(
        b"pkce-verifier-length-at-least-43-bytes-long",
    ));
    let get_authz = app
        .get(format!(
            "/oauth2/authorize?response_type=code&approve=1&client_id=csrf-oidc&redirect_uri=https://rp.reg.test/cb&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
        ))
        .with_cookies_from(&member)
        .await;
    get_authz.assert_status(200);
    assert_eq!(get_authz.json()["consent_required"], true);
    assert!(get_authz.json()["code"].is_null());
}

#[tokio::test]
async fn crit_03_and_high_01_02_03_04_domain_idp_sso_and_saml_hardening() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.rate_limit_enabled = false;
    let app = build_application(cfg).expect("app");
    let admin = sign_up_and_in(&app, "admin-sso@reg.test", "StrongPass123!").await;
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "admin-sso@reg.test")
        .await
        .expect("grant admin");

    let dom = app
        .post("/org/portal/domains")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({ "domain": "verify.reg.test" }))
        .await;
    dom.assert_status(201);
    let dom_id = dom.json()["id"].as_str().unwrap().to_owned();
    let tok = dom.json()["verification_token"]
        .as_str()
        .unwrap()
        .to_owned();

    app.post(format!("/org/portal/domains/{dom_id}/verify"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({ "txt_value": tok, "doh_url": "http://169.254.169.254/latest/meta-data" }))
        .await
        .assert_status(400);

    app.get("/saml/sso?acs_url=https://evil-sp.reg.test/acs&audience=https://evil-sp.reg.test")
        .header("accept", "application/json")
        .with_cookies_from(&admin)
        .await
        .assert_status(403);
    let state = app.resolve::<VaelspireState>().await;
    assert!(state.record_saml_assertion_id("_assert_1", Duration::from_secs(60)));
    assert!(!state.record_saml_assertion_id("_assert_1", Duration::from_secs(60)));

    verify_oidc_sso_security(&app, &admin).await;
}

struct MockOidcHandle {
    base_url: String,
    email_verified: Arc<Mutex<bool>>,
    last_nonce: Arc<Mutex<String>>,
}

async fn spawn_signed_mock_oidc() -> MockOidcHandle {
    let signing_key = SigningKey::from_bytes(&[0x5A_u8; 32]);
    let jwk_x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    let base_holder = Arc::new(Mutex::new(String::new()));
    let email_verified = Arc::new(Mutex::new(false));
    let last_nonce = Arc::new(Mutex::new(String::from("bad-nonce")));

    let base_ref = Arc::clone(&base_holder);
    let verified_ref = Arc::clone(&email_verified);
    let nonce_store = Arc::clone(&last_nonce);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mock_base = format!("http://{addr}");
    (*base_holder.lock().unwrap()).clone_from(&mock_base);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let base = base_ref.lock().unwrap().clone();
            let ev = *verified_ref.lock().unwrap();
            let sk = signing_key.clone();
            let jx = jwk_x.clone();
            let nonce_val = nonce_store.lock().unwrap().clone();
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let path = raw
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                let (ct, body) = mock_oidc_response(path, &base, &jx, &sk, &nonce_val, ev);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    MockOidcHandle {
        base_url: mock_base,
        email_verified,
        last_nonce,
    }
}

fn mock_oidc_response(
    path: &str,
    base: &str,
    jwk_x: &str,
    sk: &SigningKey,
    nonce_val: &str,
    ev: bool,
) -> (&'static str, String) {
    match path {
        "/.well-known/openid-configuration" => (
            "application/json",
            json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "userinfo_endpoint": format!("{base}/userinfo"),
                "jwks_uri": format!("{base}/jwks.json")
            })
            .to_string(),
        ),
        "/jwks.json" => (
            "application/json",
            json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig", "x": jwk_x }] })
                .to_string(),
        ),
        "/token" => {
            let h = URL_SAFE_NO_PAD
                .encode(json!({ "alg": "EdDSA", "kid": "k1", "typ": "JWT" }).to_string().as_bytes());
            let exp = time::OffsetDateTime::now_utc().unix_timestamp() + 300;
            let p = URL_SAFE_NO_PAD.encode(
                json!({
                    "iss": base, "sub": "ext-user-42", "aud": "sp-reg", "exp": exp,
                    "nonce": nonce_val, "email": "fed@reg.test", "email_verified": ev
                })
                .to_string()
                .as_bytes(),
            );
            let sig = sk.sign(format!("{h}.{p}").as_bytes());
            let id_tok = format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
            (
                "application/json",
                json!({ "access_token": "at-1", "id_token": id_tok, "token_type": "Bearer" })
                    .to_string(),
            )
        }
        "/userinfo" => (
            "application/json",
            json!({ "sub": "ext-user-42", "email": "fed@reg.test", "email_verified": ev })
                .to_string(),
        ),
        _ => ("text/plain", "not found".to_owned()),
    }
}

fn extract_query_param(url_str: &str, key: &str) -> String {
    url::Url::parse(url_str)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .expect("query param")
}

async fn verify_oidc_sso_security(
    app: &laravel::Application,
    admin: &laravel::testing::TestResponse,
) {
    let mock = spawn_signed_mock_oidc().await;
    let idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(admin)
        .json(json!({
            "name": "Reg IdP",
            "protocol": "oidc",
            "issuer_url": mock.base_url,
            "client_id": "sp-reg",
            "client_secret": "super-secret-value",
            "jit_provisioning": true,
            "enabled": true
        }))
        .await;
    idp.assert_status(201);
    let idp_id = idp.json()["id"].as_str().unwrap().to_owned();

    let dbapi = app.resolve::<DbapiManager>().await;
    let pool = dbapi.default_pool().expect("pool");
    let rows =
        vaelspire_app::ext_store::fetch_all(&*pool, "SELECT client_secret FROM vs_org_idp", &[])
            .await
            .expect("select idp");
    let stored = rows[0].read::<String>("client_secret").expect("secret col");
    assert!(stored.starts_with("enc:v1:"));
    assert!(!stored.contains("super-secret-value"));

    let start = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start.assert_status(200);
    let sso_state = start.json()["state"].as_str().unwrap().to_owned();
    *mock.last_nonce.lock().unwrap() =
        extract_query_param(start.json()["authorization_url"].as_str().unwrap(), "nonce");

    // 1. Missing vs_sso_state cookie -> 401; 2. email_verified=false -> 403.
    app.get(format!(
        "/auth/sso/{idp_id}/callback?code=c1&state={sso_state}"
    ))
    .await
    .assert_status(401);
    app.get(format!(
        "/auth/sso/{idp_id}/callback?code=c1&state={sso_state}"
    ))
    .with_cookies_from(&start)
    .await
    .assert_status(403);

    // 3. email_verified=true -> 200 & persists vs_user_identity.
    *mock.email_verified.lock().unwrap() = true;
    let start2 = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start2.assert_status(200);
    let state2 = start2.json()["state"].as_str().unwrap().to_owned();
    *mock.last_nonce.lock().unwrap() = extract_query_param(
        start2.json()["authorization_url"].as_str().unwrap(),
        "nonce",
    );

    let ok_cb = app
        .get(format!(
            "/auth/sso/{idp_id}/callback?code=c2&state={state2}"
        ))
        .with_cookies_from(&start2)
        .await;
    ok_cb.assert_status(200);
    assert_eq!(ok_cb.json()["email"], "fed@reg.test");
    let ident_rows = vaelspire_app::ext_store::fetch_all(
        &*pool,
        "SELECT external_sub FROM vs_user_identity",
        &[],
    )
    .await
    .expect("vs_user_identity rows");
    assert_eq!(
        ident_rows
            .first()
            .and_then(|r| r.read::<String>("external_sub").ok())
            .as_deref(),
        Some("ext-user-42")
    );
}

async fn verify_outpost_strip_and_limits() {
    let cap = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_ref = Arc::clone(&cap);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let c = Arc::clone(&cap_ref);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                c.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let resp = "HTTP/1.1 200 OK\r\nSet-Cookie: upstream_secret=leak; HttpOnly\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg2 = VaelspireBootstrapConfig::for_testing();
    cfg2.outpost_allow_private = true;
    let app2 = build_application(cfg2).expect("app2");
    let admin2 = sign_up_and_in(&app2, "outpost-sec@reg.test", "StrongPass123!").await;
    let auth2 = app2.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth2, "outpost-sec@reg.test")
        .await
        .expect("grant admin");
    app2.post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin2)
        .json(json!({
            "slug": "strip",
            "name": "Strip",
            "external_host": "strip.reg.test",
            "upstream_url": format!("http://{up_addr}")
        }))
        .await
        .assert_status(201);

    let out = app2
        .get("/outpost/strip/hello")
        .with_cookies_from(&admin2)
        .header("authorization", "Bearer super-secret-client-jwt")
        .await;
    out.assert_status(200);
    let has_upstream_cookie = out
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.contains("upstream_secret"));
    assert!(!has_upstream_cookie);
    let sent = cap.lock().unwrap().last().cloned().unwrap();
    let lower = sent.to_ascii_lowercase();
    assert!(!lower.contains("\ncookie:") && !lower.contains("\nauthorization:"));

    let huge = format!(r#"{{"name":"{}"}}"#, "a".repeat(1_200_000));
    app2.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin2)
        .header("content-type", "application/json")
        .body(huge)
        .await
        .assert_status(413);
}

#[tokio::test]
async fn high_05_07_and_perf_bounds_enforced() {
    let prod = VaelspireBootstrapConfig::production_defaults();
    assert!(prod.cookie_secure && !prod.allow_insecure_upstream && !prod.outpost_allow_private);
    assert!(prod.validate_runtime_security().is_err());

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.outpost_allow_private = false;
    let app = build_application(cfg).expect("app");
    let admin = sign_up_and_in(&app, "ssrf-adv@reg.test", "StrongPass123!").await;
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "ssrf-adv@reg.test")
        .await
        .expect("grant admin");

    for (idx, bad) in [
        "http://[::ffff:169.254.169.254]/latest",
        "http://[2002:7f00:0001::1]/admin",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.64.0.10:8080",
    ]
    .into_iter()
    .enumerate()
    {
        app.post("/admin/proxy/apps")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin)
            .json(json!({
                "slug": format!("ssrf-adv-{idx}"),
                "name": "SSRF Adv",
                "external_host": format!("adv-{idx}.reg.test"),
                "upstream_url": bad
            }))
            .await
            .assert_status(400);
    }

    verify_outpost_strip_and_limits().await;

    let detector = AnomalyDetector::new(Duration::from_secs(60), 3);
    let mut fired = BTreeSet::new();
    for i in 0..12_000_u32 {
        let ip = format!("198.51.{}.{}", (i >> 8) & 0xff, i & 0xff);
        if detector.record_failure(Some(&ip), "u@test").is_some() {
            fired.insert(i);
        }
    }
    assert!(fired.is_empty());
}

#[derive(Clone, Copy)]
enum Es384TestMode {
    Valid,
    TamperedSig,
    CurveConfusionP256,
}

#[allow(clippy::too_many_arguments)]
fn serve_es384_mock_request(
    path: &str,
    base: &str,
    mode: Es384TestMode,
    sk: &p384::ecdsa::SigningKey,
    jwk_x: &str,
    jwk_y: &str,
    nonce_cell: &Mutex<String>,
) -> (&'static str, String) {
    use p384::ecdsa::{Signature as P384Sig, signature::Signer as _};

    match path {
        "/.well-known/openid-configuration" => (
            "application/json",
            json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "userinfo_endpoint": format!("{base}/userinfo"),
                "jwks_uri": format!("{base}/jwks.json")
            })
            .to_string(),
        ),
        "/jwks.json" => {
            let crv = match mode {
                Es384TestMode::CurveConfusionP256 => "P-256",
                _ => "P-384",
            };
            (
                "application/json",
                json!({
                    "keys": [{ "kty": "EC", "crv": crv, "kid": "es384-1", "use": "sig", "x": jwk_x, "y": jwk_y }]
                })
                .to_string(),
            )
        }
        "/token" => {
            let hdr = URL_SAFE_NO_PAD.encode(
                json!({ "alg": "ES384", "kid": "es384-1", "typ": "JWT" })
                    .to_string()
                    .as_bytes(),
            );
            let exp = time::OffsetDateTime::now_utc().unix_timestamp() + 300;
            let nonce_val = nonce_cell.lock().unwrap().clone();
            let pay = URL_SAFE_NO_PAD.encode(
                json!({
                    "iss": base, "sub": "p384-user-1", "aud": "sp-es384", "exp": exp,
                    "nonce": nonce_val, "email": "p384@reg.test", "email_verified": true
                })
                .to_string()
                .as_bytes(),
            );
            let signing_input = format!("{hdr}.{pay}");
            let sig: P384Sig = sk.sign(signing_input.as_bytes());
            let mut sig_bytes = sig.to_bytes().to_vec();
            if matches!(mode, Es384TestMode::TamperedSig) {
                sig_bytes[0] ^= 0xff;
            }
            let id_tok = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig_bytes));
            (
                "application/json",
                json!({ "access_token": "at-384", "id_token": id_tok, "token_type": "Bearer" })
                    .to_string(),
            )
        }
        "/userinfo" => (
            "application/json",
            json!({ "sub": "p384-user-1", "email": "p384@reg.test", "email_verified": true })
                .to_string(),
        ),
        _ if path.starts_with("/nonce?") => {
            path.trim_start_matches("/nonce?")
                .clone_into(&mut nonce_cell.lock().unwrap());
            ("text/plain", "ok".to_owned())
        }
        _ => ("text/plain", "not found".to_owned()),
    }
}

async fn spawn_es384_mock_oidc(mode: Es384TestMode) -> String {
    let sk = p384::ecdsa::SigningKey::from_slice(&[0x19_u8; 48]).expect("p384 key");
    let pt = sk.verifying_key().to_sec1_point(false);
    let bytes = pt.as_bytes();
    let jwk_x = URL_SAFE_NO_PAD.encode(&bytes[1..49]);
    let jwk_y = URL_SAFE_NO_PAD.encode(&bytes[49..97]);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let base_cl = base.clone();
    let shared_nonce = Arc::new(Mutex::new(String::new()));
    let nonce_cl = Arc::clone(&shared_nonce);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let b = base_cl.clone();
            let nc = Arc::clone(&nonce_cl);
            let sk = sk.clone();
            let (jx, jy) = (jwk_x.clone(), jwk_y.clone());
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let path = raw
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                let (ct, body) = serve_es384_mock_request(path, &b, mode, &sk, &jx, &jy, &nc);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    base
}

async fn run_es384_sso_case(mode: Es384TestMode) -> u16 {
    let base = spawn_es384_mock_oidc(mode).await;
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let admin = sign_up_and_in(&app, "p384-admin@reg.test", "StrongPass123!").await;
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "p384-admin@reg.test")
        .await
        .expect("grant admin");

    let idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "name": "ES384 IdP",
            "protocol": "oidc",
            "issuer_url": base,
            "client_id": "sp-es384",
            "client_secret": "sp-sec",
            "jit_provisioning": true,
            "enabled": true
        }))
        .await;
    idp.assert_status(201);
    let idp_id = idp.json()["id"].as_str().unwrap().to_owned();

    let start = app.get(format!("/auth/sso/{idp_id}/start")).await;
    start.assert_status(302);
    let loc = start.header("location").expect("loc");
    let state_param = extract_query_param(loc, "state");
    let nonce_param = extract_query_param(loc, "nonce");
    let _ = reqwest::Client::new()
        .get(format!("{base}/nonce?{nonce_param}"))
        .send()
        .await;

    let cb = app
        .get(format!(
            "/auth/sso/{idp_id}/callback?code=c-384&state={state_param}"
        ))
        .with_cookies_from(&start)
        .await;
    cb.status().as_u16()
}

#[tokio::test]
async fn upstream_oidc_es384_p384_jws_verifies_and_rejects_tamper_and_curve_mismatch() {
    assert_eq!(run_es384_sso_case(Es384TestMode::Valid).await, 200);
    assert_eq!(run_es384_sso_case(Es384TestMode::TamperedSig).await, 401);
    assert_eq!(
        run_es384_sso_case(Es384TestMode::CurveConfusionP256).await,
        401
    );
}
