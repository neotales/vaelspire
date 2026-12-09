//! Adversarial security hardening tests for `vaelspire-app`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use vaelspire_app::{
    SamlSigningAlg, VaelspireBootstrapConfig, build_application, derive_saml_key_for_alg,
    verify_signed_saml_response_with_key,
};
use vaelx_laravel_auth::VaelAuth;

const ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-hardening-tok";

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

#[tokio::test]
async fn admin_and_scim_routes_enforce_401_and_403_matrix() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");

    // Unauthenticated callers receive 401 across all privileged surfaces.
    for path in [
        "/admin/rbac/roles",
        "/org/portal/policy",
        "/admin/proxy/apps",
        "/admin/oidc/clients",
        "/scim/v2/Users",
    ] {
        app.get(path).await.assert_status(401);
    }

    // Standard authenticated member (no admin role) receives 403 on admin routes
    // and 401 on bearer-protected SCIM routes.
    let member = sign_up_and_in(&app, "member@sec.test", "StrongMemberPass1!").await;
    app.get("/admin/rbac/roles")
        .with_cookies_from(&member)
        .await
        .assert_status(403);
    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&member)
        .json(json!({ "name": "rogue" }))
        .await
        .assert_status(403);
    app.get("/org/portal/policy")
        .with_cookies_from(&member)
        .await
        .assert_status(403);
    app.get("/admin/proxy/apps")
        .with_cookies_from(&member)
        .await
        .assert_status(403);
    app.get("/admin/oidc/clients")
        .with_cookies_from(&member)
        .await
        .assert_status(403);
    app.get("/scim/v2/Users")
        .header("authorization", "Bearer wrong-scim-token")
        .await
        .assert_status(401);
}

#[tokio::test]
async fn oidc_client_auth_open_redirect_pkce_downgrade_and_replay_defenses() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let admin = sign_up_and_in(&app, "oidc-sec@sec.test", "StrongOidcAdmin1!").await;
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "oidc-sec@sec.test")
        .await
        .expect("grant admin");

    let reg = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "hardened-app",
            "name": "Hardened App",
            "confidential": true,
            "redirect_uris": ["https://client.sec.test/cb"],
            "allowed_scopes": ["openid", "email", "offline_access"],
            "require_pkce": true
        }))
        .await;
    reg.assert_status(201);
    let secret = reg.json()["client_secret"].as_str().unwrap().to_owned();

    // Unregistered redirect_uri on /oauth2/authorize must be rejected (open redirect defense).
    app.get("/oauth2/authorize?response_type=code&client_id=hardened-app&redirect_uri=https://evil.example/steal&scope=openid")
        .with_cookies_from(&admin)
        .await
        .assert_status(400);

    let verifier = "hardened-pkce-verifier-0123456789abcdef-48b";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let approved = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "response_type": "code",
            "client_id": "hardened-app",
            "redirect_uri": "https://client.sec.test/cb",
            "scope": "openid email offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .await;
    approved.assert_status(200);
    let code = approved.json()["code"].as_str().unwrap().to_owned();

    // PKCE downgrade (wrong code_verifier) must fail with 400.
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://client.sec.test/cb",
            "client_id": "hardened-app",
            "client_secret": secret,
            "code_verifier": "wrong-verifier-attack-attempt"
        }))
        .await
        .assert_status(400);

    verify_token_auth_and_replay(&app, &admin, &secret, verifier, &challenge).await;
}

async fn verify_token_auth_and_replay(
    app: &laravel::Application,
    admin: &laravel::testing::TestResponse,
    secret: &str,
    verifier: &str,
    challenge: &str,
) {
    let code = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(admin)
        .json(json!({
            "response_type": "code",
            "client_id": "hardened-app",
            "redirect_uri": "https://client.sec.test/cb",
            "scope": "openid email offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .await
        .json()["code"]
        .as_str()
        .unwrap()
        .to_owned();

    let tok = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://client.sec.test/cb",
            "client_id": "hardened-app",
            "client_secret": secret,
            "code_verifier": verifier
        }))
        .await;
    tok.assert_status(200);
    let access = tok.json()["access_token"].as_str().unwrap().to_owned();
    let refresh1 = tok.json()["refresh_token"].as_str().unwrap().to_owned();

    // Missing or invalid client credentials on /oauth2/introspect and /oauth2/revoke -> 401.
    app.post("/oauth2/introspect")
        .json(json!({ "token": access }))
        .await
        .assert_status(401);
    app.post("/oauth2/introspect")
        .json(json!({ "token": access, "client_id": "hardened-app", "client_secret": "wrong" }))
        .await
        .assert_status(401);
    app.post("/oauth2/revoke")
        .json(json!({ "token": refresh1, "client_id": "hardened-app", "client_secret": "wrong" }))
        .await
        .assert_status(401);

    // Valid client auth on introspect -> 200 active=true.
    let intro = app
        .post("/oauth2/introspect")
        .json(json!({ "token": access, "client_id": "hardened-app", "client_secret": secret }))
        .await;
    intro.assert_status(200);
    assert_eq!(intro.json()["active"], true);

    // Rotate refresh1 -> refresh2, then replay refresh1; family must be revoked (refresh2 also fails).
    let rot = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh1,
            "client_id": "hardened-app",
            "client_secret": secret
        }))
        .await;
    rot.assert_status(200);
    let refresh2 = rot.json()["refresh_token"].as_str().unwrap().to_owned();

    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh1,
            "client_id": "hardened-app",
            "client_secret": secret
        }))
        .await
        .assert_status(400);
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh2,
            "client_id": "hardened-app",
            "client_secret": secret
        }))
        .await
        .assert_status(400);
}

#[tokio::test]
async fn csrf_origin_ssrf_and_saml_tamper_enforced() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.outpost_allow_private = false;
    cfg.rate_limit_enabled = false;
    let digest_key = *cfg.digest_key;
    let app = build_application(cfg).expect("app");

    // 1. CSRF / Origin enforcement on auth mutations.
    app.post("/sign-up")
        .header("origin", ORIGIN)
        .json(json!({ "email": "nocsrf@sec.test", "password": "StrongPassword123!" }))
        .await
        .assert_status(403);
    app.post("/sign-up")
        .header("origin", "https://attacker.example")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "badorig@sec.test", "password": "StrongPassword123!" }))
        .await
        .assert_status(403);

    // 2. Outpost SSRF blocks loopback, link-local metadata, and RFC1918 when disallowed.
    let admin = sign_up_and_in(&app, "ssrf-admin@sec.test", "StrongPassword123!").await;
    let auth = app.resolve::<VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "ssrf-admin@sec.test")
        .await
        .expect("grant admin");
    for (idx, bad_upstream) in [
        "http://127.0.0.1:8080",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1:9000",
    ]
    .into_iter()
    .enumerate()
    {
        app.post("/admin/proxy/apps")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin)
            .json(json!({
                "slug": format!("ssrf-{idx}"),
                "name": "SSRF Probe",
                "external_host": format!("ssrf-{idx}.sec.test"),
                "upstream_url": bad_upstream
            }))
            .await
            .assert_status(400);
    }

    // 3. Register allowlisted SAML SP & confirm SAML signature detects assertion tampering.
    app.post("/admin/saml/sps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "name": "Sec SP",
            "audience": "https://sp.sec.test",
            "acs_url": "https://sp.sec.test/acs"
        }))
        .await
        .assert_status(201);

    let saml = app
        .get("/saml/sso?acs_url=https://sp.sec.test/acs&audience=https://sp.sec.test")
        .header("accept", "application/json")
        .with_cookies_from(&admin)
        .await;
    saml.assert_status(200);
    let xml = saml.json()["xml"].as_str().unwrap().to_owned();
    let vk = derive_saml_key_for_alg(&digest_key, SamlSigningAlg::EcdsaP384).verifying_key();
    assert!(verify_signed_saml_response_with_key(&xml, &vk));
    let tampered = xml.replace("ssrf-admin@sec.test", "escalated@sec.test");
    assert_ne!(tampered, xml);
    assert!(!verify_signed_saml_response_with_key(&tampered, &vk));
}

#[tokio::test]
async fn auth_rate_limiter_returns_429_with_retry_after() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.rate_limit_enabled = true;
    cfg.rate_limit_auth_per_min = 3;
    let app = build_application(cfg).expect("app");

    let mut saw_429 = false;
    for _ in 0..8 {
        let resp = app
            .post("/sign-in")
            .header("origin", ORIGIN)
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .json(json!({ "email": "nobody@sec.test", "password": "wrong-password" }))
            .await;
        if resp.status() == 429 {
            assert!(resp.header("retry-after").is_some());
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "expected 429 rate limit response after exceeding burst"
    );
}
