#![allow(missing_docs)]
#![cfg(feature = "passkey")]
//! Integration tests verifying WebAuthn / Passkey registration and authentication ceremony
//! initiation routes under `--features passkey`.

use laravel::testing::prelude::*;
use serde_json::json;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF_TOKEN: &str = "passkey-csrf-token";

#[tokio::test]
async fn passkey_register_and_login_ceremony_begin_work() {
    let app = build_application(VaelspireBootstrapConfig::for_testing())
        .expect("build vaelspire application with passkeys");

    // Unauthenticated registration begin must be rejected.
    app.post("/passkey/register/begin")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "rp_id": "localhost",
            "origin": LOCAL_ORIGIN
        }))
        .await
        .assert_status(401);

    // Sign up & sign in a user.
    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "passkey@acme.test",
            "password": "StrongPassword123!"
        }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "passkey@acme.test",
            "password": "StrongPassword123!"
        }))
        .await;
    signin.assert_status(200);

    // Begin registration produces a valid WebAuthn PublicKeyCredentialCreationOptions challenge.
    let reg_begin = app
        .post("/passkey/register/begin")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "rp_id": "localhost",
            "origin": LOCAL_ORIGIN
        }))
        .await;
    reg_begin.assert_status(200);
    let challenge = reg_begin.json();
    assert!(challenge["publicKey"]["challenge"].is_string());
    assert_eq!(challenge["publicKey"]["rp"]["id"], "localhost");

    // Login begin with a user who has no registered passkeys yet returns an explicit error
    // (404/400/401) rather than 500 or panicking.
    let login_begin = app
        .post("/passkey/login/begin")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "rp_id": "localhost",
            "origin": LOCAL_ORIGIN,
            "email": "passkey@acme.test"
        }))
        .await;
    assert!(
        matches!(login_begin.status().as_u16(), 400 | 401 | 404),
        "unexpected status for login without registered passkey: {}",
        login_begin.status()
    );
}
