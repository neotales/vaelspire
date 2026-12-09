//! End-to-end integration tests for Phases 1–3 Bot & AI Agent enablement:
//! 1. Known bot-domain registration (mail.grokbot.com / agentmail.to) allowed & tagged by default
//! 2. Opt-in `block_known_bot_domains` toggle
//! 3. Global & tenant exact/domain/wildcard email blocklist across `/sign-up`, `/sign-in`, SCIM & `/auth/discover` + `revoke_existing`
//! 4. Manual admin `account_kind` classification override
//! 5. RFC 9728 Protected Resource Metadata + updated OIDC Discovery
//! 6. RFC 8707 `resource` -> JWT `aud` binding verified offline via `vaelx_auth_verify::TokenVerifier`
//! 7. CIMD URL `client_id` resolution (with SSRF/scheme & mismatch enforcement)
//! 8. RFC 8628 Device Authorization Grant (`authorization_pending`, `slow_down`, `session_scoped`, JWT)
//! 9. RFC 8693 Token Exchange (`act` delegation + strict scope attenuation)
//! 10. Ephemeral `/agent-sessions` instant revocation across `/oauth2/userinfo` & `/forward-auth`
//! 11. Owner offboarding cascade (SCIM deactivate & GDPR erase auto-suspend owned bot clients)
//! 12. Bot guardrails (`restrict_bot_sensitive_actions`, dedicated bot rate-limit tier, webhook alerts)

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use laravel::testing::prelude::*;
use neotales_notification_sinks::{AlertsConfig, Severity, SinkConfig, SinkRuleConfig};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use vaelspire_app::{
    CleanupReport, VaelspireBootstrapConfig, VaelspireState, build_application,
    cleanup_expired_bot_artifacts,
};
use vaelx_auth_verify::TokenVerifier;
use vaelx_laravel_dbapi::DbapiManager;

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-bots-agents";

async fn sign_up_user(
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
}

async fn sign_in_user(
    app: &laravel::Application,
    email: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await
}

async fn bootstrap_admin(
    app: &laravel::Application,
    email: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    sign_up_user(app, email, password).await.assert_status(201);
    let signin = sign_in_user(app, email, password).await;
    signin.assert_status(200);
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, email)
        .await
        .expect("grant admin");
    signin
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn bot_emails_allowed_and_tagged_by_default_and_admin_can_block_domains_and_manual_tag() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let admin = bootstrap_admin(&app, "admin@acme.test", "StrongAdminPass123!").await;

    // 1. Known bot domain email is ALLOWED by default and auto-tagged as `bot`.
    let grok_reg = sign_up_user(&app, "helper@mail.grokbot.com", "StrongBotPass123!").await;
    grok_reg.assert_status(201);
    let grok_login = sign_in_user(&app, "helper@mail.grokbot.com", "StrongBotPass123!").await;
    grok_login.assert_status(200);

    let bot_list = app
        .get("/admin/users/bots?kind=bot")
        .with_cookies_from(&admin)
        .await;
    bot_list.assert_status(200);
    let bot_users = bot_list.json()["users"].as_array().cloned().unwrap();
    assert_eq!(bot_users.len(), 1);
    assert_eq!(bot_users[0]["email"], "helper@mail.grokbot.com");
    assert_eq!(bot_users[0]["account_kind"], "bot");
    assert_eq!(bot_users[0]["bot_signal"], "email_domain");
    assert_eq!(bot_users[0]["matched_domain"], "mail.grokbot.com");
    let grok_uid = bot_users[0]["id"].as_str().unwrap().to_owned();

    // Verify /forward-auth emits X-Vaelspire-Is-Bot and X-Vaelspire-Account-Kind.
    let fwd = app
        .get("/forward-auth")
        .with_cookies_from(&grok_login)
        .await;
    fwd.assert_status(200);
    assert_eq!(fwd.header("x-vaelspire-account-kind"), Some("bot"));
    assert_eq!(fwd.header("x-vaelspire-is-bot"), Some("true"));

    // 2. Manual admin override toggles human -> bot -> service_account.
    sign_up_user(&app, "worker@acme.test", "WorkerPassword123!")
        .await
        .assert_status(201);
    let all_users = app.get("/admin/users/bots").with_cookies_from(&admin).await;
    let worker_uid = all_users.json()["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["email"] == "worker@acme.test")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.put(format!("/admin/users/{worker_uid}/account-kind"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({ "account_kind": "service_account", "manual_override": true }))
        .await
        .assert_status(200);
    let check_worker = app
        .get("/admin/users/bots?kind=service_account")
        .with_cookies_from(&admin)
        .await;
    check_worker.assert_status(200);
    assert_eq!(check_worker.json()["users"][0]["id"], worker_uid);

    // 3. Opt-in `block_known_bot_domains` blocks new bot-domain signups & /auth/discover.
    app.put("/admin/bot-policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "block_known_bot_domains": true,
            "block_existing_on_login": true
        }))
        .await
        .assert_status(200);

    sign_up_user(&app, "newbot@agentmail.to", "StrongBotPass123!")
        .await
        .assert_status(403);
    // Existing bot login is also rejected while `block_existing_on_login` is true.
    sign_in_user(&app, "helper@mail.grokbot.com", "StrongBotPass123!")
        .await
        .assert_status(403);

    let disc = app
        .post("/auth/discover")
        .header("origin", LOCAL_ORIGIN)
        .json(json!({ "email": "probe@mail.grokbot.com" }))
        .await;
    disc.assert_status(200);
    assert_eq!(disc.json()["allowed"], false);
    assert_eq!(disc.json()["account_kind"], "bot");

    // Re-allowing known bot domains works cleanly again.
    app.put("/admin/bot-policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "block_known_bot_domains": false,
            "block_existing_on_login": true
        }))
        .await
        .assert_status(200);
    sign_up_user(&app, "newbot@agentmail.to", "StrongBotPass123!")
        .await
        .assert_status(201);

    // 4. Global wildcard + tenant exact blocklist + revoke_existing across SCIM & login.
    let rule_resp = app
        .post("/admin/email-rules")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "scope": "global",
            "rule_kind": "block_domain",
            "pattern": "*.grokbot.com",
            "note": "Block wildcard grokbot subdomains",
            "revoke_existing": true
        }))
        .await;
    rule_resp.assert_status(201);
    assert_eq!(rule_resp.json()["revoked_users"], 1);
    let rule_id = rule_resp.json()["rule"]["id"].as_str().unwrap().to_owned();

    // Previous active session for helper@mail.grokbot.com was revoked immediately!
    app.get("/forward-auth")
        .with_cookies_from(&grok_login)
        .await
        .assert_status(401);

    // SCIM user creation is also blocked for *.grokbot.com.
    app.post("/scim/v2/Users")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({ "userName": "scim-bot@sub.grokbot.com", "password": "StrongScimBotPass1!" }))
        .await
        .assert_status(403);

    // Deleting the rule restores enrollment cleanly.
    app.delete(format!("/admin/email-rules/{rule_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .await
        .assert_status(204);
    assert_ne!(grok_uid, "");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mcp_discovery_rfc8707_audience_and_cimd_work_with_ssrf_guards() {
    // Local mock server serving CIMD JSON document.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind cimd");
    let addr = listener.local_addr().unwrap();
    let cimd_url = format!("http://{addr}/oauth/cursor-mcp.json");
    let mismatch_url = format!("http://{addr}/oauth/wrong.json");
    let cimd_url_srv = cimd_url.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let url_copy = cimd_url_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let doc = if req.contains("wrong.json") {
                    json!({
                        "client_id": "https://other.invalid/id.json",
                        "redirect_uris": ["http://127.0.0.1:4567/cb"]
                    })
                } else {
                    json!({
                        "client_id": url_copy,
                        "client_name": "Local Cursor MCP",
                        "redirect_uris": ["http://127.0.0.1:4567/cb"],
                        "token_endpoint_auth_method": "none",
                        "scope": "openid email agent:read",
                        "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"]
                    })
                };
                let body = doc.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cfg = VaelspireBootstrapConfig::for_testing();
    let app = build_application(cfg.clone()).expect("app");
    let admin = bootstrap_admin(&app, "mcp@acme.test", "StrongMcpPass123!").await;

    // 1. RFC 9728 + OIDC discovery
    let prm = app.get("/.well-known/oauth-protected-resource").await;
    prm.assert_status(200);
    assert_eq!(prm.json()["resource_indicators_supported"], true);
    assert_eq!(prm.json()["client_id_metadata_document_supported"], true);

    let disc = app.get("/.well-known/openid-configuration").await;
    disc.assert_status(200);
    assert!(
        disc.json()["device_authorization_endpoint"]
            .as_str()
            .is_some()
    );

    // 2. Register confidential client with allowed_resources & verify RFC 8707 aud binding.
    let reg = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "vaelway-mcp",
            "name": "Vaelway MCP Server",
            "confidential": true,
            "redirect_uris": ["https://app.acme.test/cb"],
            "allowed_scopes": ["openid", "email", "agent:read"],
            "allowed_resources": ["https://mcp.acme.test/tools"]
        }))
        .await;
    reg.assert_status(201);
    let sec = reg.json()["client_secret"].as_str().unwrap().to_owned();

    // Disallowed resource target returns 400 invalid_target.
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_id": "vaelway-mcp",
            "client_secret": sec,
            "scope": "agent:read",
            "resource": "https://other-service.evil/mcp"
        }))
        .await
        .assert_status(400);

    // Allowed resource target mints aud-bound JWT verified offline via vaelx-auth-verify!
    let cc = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_id": "vaelway-mcp",
            "client_secret": sec,
            "scope": "agent:read",
            "resource": "https://mcp.acme.test/tools"
        }))
        .await;
    cc.assert_status(200);
    assert_eq!(cc.json()["aud"], "https://mcp.acme.test/tools");
    let cc_tok = cc.json()["access_token"].as_str().unwrap().to_owned();

    let jwks_raw = app.get("/.well-known/jwks.json").await.text();
    let now_odt = time::OffsetDateTime::now_utc();
    let verified = TokenVerifier::from_jwks_json(&jwks_raw)
        .unwrap()
        .require_issuer(&cfg.issuer_url)
        .require_audience("https://mcp.acme.test/tools")
        .verify(&cc_tok, now_odt)
        .expect("offline aud verify");
    assert!(verified.has_scope("agent:read"));
    assert!(
        TokenVerifier::from_jwks_json(&jwks_raw)
            .unwrap()
            .require_audience("https://wrong.acme.test")
            .verify(&cc_tok, now_odt)
            .is_err(),
        "wrong audience must fail offline verification"
    );

    // 3. CIMD URL client_id completes PKCE flow without manual pre-registration.
    let pkce_verifier = "cimd-pkce-verifier-0123456789abcdef0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));
    app.get(format!(
        "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid+agent:read&resource={}",
        url::form_urlencoded::byte_serialize(cimd_url.as_bytes()).collect::<String>(),
        url::form_urlencoded::byte_serialize(b"http://127.0.0.1:4567/cb").collect::<String>(),
        url::form_urlencoded::byte_serialize(b"https://mcp.acme.test/tools").collect::<String>(),
    ))
    .with_cookies_from(&admin)
    .await
    .assert_status(200);

    // Mismatched CIMD document client_id is rejected.
    app.get(format!(
        "/oauth2/authorize?response_type=code&client_id={}&redirect_uri=http://127.0.0.1:4567/cb",
        url::form_urlencoded::byte_serialize(mismatch_url.as_bytes()).collect::<String>(),
    ))
    .with_cookies_from(&admin)
    .await
    .assert_status(401);

    let auth_post = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": cimd_url,
            "redirect_uri": "http://127.0.0.1:4567/cb",
            "scope": "openid agent:read",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://mcp.acme.test/tools"
        }))
        .await;
    auth_post.assert_status(200);
    let code = auth_post.json()["code"].as_str().unwrap().to_owned();

    // Resource mismatch at token exchange returns 400 invalid_target.
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "client_id": cimd_url,
            "code": code,
            "redirect_uri": "http://127.0.0.1:4567/cb",
            "code_verifier": pkce_verifier,
            "resource": "https://different.example/mcp"
        }))
        .await
        .assert_status(400);

    // Re-issue code for clean exchange + offline audience verification.
    let code2 = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": cimd_url,
            "redirect_uri": "http://127.0.0.1:4567/cb",
            "scope": "openid agent:read",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://mcp.acme.test/tools"
        }))
        .await
        .json()["code"]
        .as_str()
        .unwrap()
        .to_owned();

    let cimd_tok_resp = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "client_id": cimd_url,
            "code": code2,
            "redirect_uri": "http://127.0.0.1:4567/cb",
            "code_verifier": pkce_verifier
        }))
        .await;
    cimd_tok_resp.assert_status(200);
    assert_eq!(cimd_tok_resp.json()["aud"], "https://mcp.acme.test/tools");

    // SSRF guard: with allow_insecure_local_cimd = false, loopback CIMD URL is blocked.
    let mut strict_cfg = VaelspireBootstrapConfig::for_testing();
    strict_cfg.allow_insecure_local_cimd = false;
    let strict_app = build_application(strict_cfg).expect("strict app");
    strict_app
        .get(format!(
            "/oauth2/authorize?response_type=code&client_id={}&redirect_uri=http://127.0.0.1:4567/cb",
            url::form_urlencoded::byte_serialize(cimd_url.as_bytes()).collect::<String>(),
        ))
        .await
        .assert_status(401);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn device_flow_token_exchange_ephemeral_sessions_and_owner_offboarding_work() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    let app = build_application(cfg.clone()).expect("app");
    let admin = bootstrap_admin(&app, "owner@acme.test", "StrongOwnerPass123!").await;

    // Sign up regular human owner user.
    sign_up_user(&app, "alice@acme.test", "AliceStrongPass123!")
        .await
        .assert_status(201);
    let alice_login = sign_in_user(&app, "alice@acme.test", "AliceStrongPass123!").await;
    alice_login.assert_status(200);
    let alice_id = alice_login.json()["user_id"].as_str().unwrap().to_owned();

    // Register local CLI/agent client (owner = alice, device_flow + token_exchange enabled).
    let reg = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "vaelway-cli-agent",
            "name": "Vaelway Agent CLI",
            "confidential": true,
            "redirect_uris": ["http://127.0.0.1:9999/cb"],
            "allowed_scopes": ["openid", "agent:read"],
            "owner_user_id": alice_id,
            "client_kind": "agent",
            "allow_device_flow": true,
            "allow_token_exchange": true
        }))
        .await;
    reg.assert_status(201);
    let agent_secret = reg.json()["client_secret"].as_str().unwrap().to_owned();

    // 1. RFC 8628 Device Flow -> pending -> slow_down -> approve(session_scoped) -> verified JWT.
    let dev_init = app
        .post("/oauth2/device_authorization")
        .json(json!({
            "client_id": "vaelway-cli-agent",
            "scope": "openid agent:read",
            "resource": "https://api.acme.test/v1"
        }))
        .await;
    dev_init.assert_status(200);
    let dev_code = dev_init.json()["device_code"].as_str().unwrap().to_owned();
    let user_code = dev_init.json()["user_code"].as_str().unwrap().to_owned();

    let poll1 = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "vaelway-cli-agent",
            "device_code": dev_code
        }))
        .await;
    poll1.assert_status(400);
    assert_eq!(poll1.json()["error"], "authorization_pending");

    let poll2 = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "vaelway-cli-agent",
            "device_code": dev_code
        }))
        .await;
    poll2.assert_status(400);
    assert_eq!(poll2.json()["error"], "slow_down");

    let inspect = app
        .get(format!("/oauth2/device?user_code={user_code}"))
        .with_cookies_from(&alice_login)
        .await;
    inspect.assert_status(200);
    assert_eq!(inspect.json()["client_id"], "vaelway-cli-agent");

    let approve = app
        .post("/oauth2/device/approve")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&alice_login)
        .json(json!({
            "user_code": user_code,
            "approve": true,
            "session_scoped": true,
            "session_label": "local-project-a"
        }))
        .await;
    approve.assert_status(200);
    let grant_id = approve.json()["session_grant_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let poll_ok = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "vaelway-cli-agent",
            "device_code": dev_code
        }))
        .await;
    poll_ok.assert_status(200);
    let dev_token = poll_ok.json()["access_token"].as_str().unwrap().to_owned();

    // 2. RFC 8693 Token Exchange carries sub + act and attenuates scopes strictly.
    let bad_ex = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "vaelway-cli-agent",
            "client_secret": agent_secret,
            "subject_token": dev_token,
            "scope": "agent:read admin:delete"
        }))
        .await;
    bad_ex.assert_status(400);
    assert_eq!(bad_ex.json()["error"], "invalid_scope");

    let good_ex = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "vaelway-cli-agent",
            "client_secret": agent_secret,
            "subject_token": dev_token,
            "scope": "agent:read",
            "resource": "https://downstream.acme.test/mcp"
        }))
        .await;
    good_ex.assert_status(200);
    let ex_token = good_ex.json()["access_token"].as_str().unwrap().to_owned();

    let jwks_raw = app.get("/.well-known/jwks.json").await.text();
    let claims = TokenVerifier::from_jwks_json(&jwks_raw)
        .unwrap()
        .require_issuer(&cfg.issuer_url)
        .require_audience("https://downstream.acme.test/mcp")
        .verify(&ex_token, time::OffsetDateTime::now_utc())
        .expect("verify exchanged token");
    assert_eq!(claims.sub, alice_id);
    assert_eq!(claims.scope.as_deref(), Some("agent:read"));

    // /forward-auth exposes X-Vaelspire-Actor & X-Vaelspire-Agent-Session.
    let fwd = app
        .get("/forward-auth")
        .header("authorization", format!("Bearer {ex_token}"))
        .await;
    fwd.assert_status(200);
    assert_eq!(fwd.header("x-vaelspire-user-id"), Some(alice_id.as_str()));
    assert_eq!(fwd.header("x-vaelspire-is-bot"), Some("true"));
    assert_eq!(
        fwd.header("x-vaelspire-actor"),
        Some("agent:vaelway-cli-agent")
    );
    assert_eq!(
        fwd.header("x-vaelspire-agent-session"),
        Some(grant_id.as_str())
    );

    // 3. Revoking /agent-sessions/{id} immediately invalidates device & exchanged tokens!
    app.delete(format!("/agent-sessions/{grant_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&alice_login)
        .await
        .assert_status(204);

    app.get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {ex_token}"))
        .await
        .assert_status(401);
    app.get("/forward-auth")
        .header("authorization", format!("Bearer {ex_token}"))
        .await
        .assert_status(401);

    // 4. Create another ephemeral agent session, verify it works, then offboard owner via SCIM deactivate.
    let created_sess = app
        .post("/agent-sessions")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&alice_login)
        .json(json!({
            "client_id": "vaelway-cli-agent",
            "scope": "agent:read",
            "label": "project-b",
            "ttl_secs": 300
        }))
        .await;
    created_sess.assert_status(201);
    let sess_tok = created_sess.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    app.get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {sess_tok}"))
        .await
        .assert_status(200);

    // SCIM deactivate Alice -> automatically suspends owned client `vaelway-cli-agent` & revokes grants!
    app.patch(format!("/scim/v2/Users/{alice_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({ "Operations": [{ "op": "replace", "value": { "active": false } }] }))
        .await
        .assert_status(200);

    app.get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {sess_tok}"))
        .await
        .assert_status(401);
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_id": "vaelway-cli-agent",
            "client_secret": agent_secret,
            "scope": "agent:read"
        }))
        .await
        .assert_status(401);
    let _ = &mut cfg;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn bot_guardrails_restrict_sensitive_mutations_enforce_rate_limit_and_emit_alerts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hook");
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = Arc::clone(&captured);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 4096];
                while let Ok(n) = stream.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        let cl = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            cap.lock().unwrap().push(
                                String::from_utf8_lossy(&buf[pos + 4..pos + 4 + cl]).into_owned(),
                            );
                            break;
                        }
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.rate_limit_auth_per_min = 0; // keep standard throttle off to test bot-tier in isolation
    cfg.alerts = AlertsConfig {
        dedupe_window_secs: 0,
        sinks: vec![SinkRuleConfig {
            min_severity: Severity::Info,
            categories: Vec::new(),
            max_retries: 0,
            sink: SinkConfig::Webhook {
                name: "bot-alerts".to_owned(),
                url: format!("http://{addr}/hook"),
                signing_secret: Some("bot-alert-secret".to_owned()),
                headers: BTreeMap::default(),
            },
        }],
    };
    let app = build_application(cfg).expect("app");
    let admin = bootstrap_admin(&app, "guard-admin@acme.test", "StrongAdminPass123!").await;

    // Turn on sensitive-action restriction + dedicated bot tier limit (2 req/min).
    app.put("/admin/bot-policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "block_known_bot_domains": false,
            "block_existing_on_login": false,
            "restrict_bot_sensitive_actions": true,
            "bot_rate_limit_per_min": 2,
            "require_client_owner": true
        }))
        .await
        .assert_status(200);

    // `require_client_owner` blocks creating a bot client without owner_user_id!
    app.post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "ownerless-bot",
            "name": "Ownerless Bot",
            "confidential": true,
            "redirect_uris": ["https://bot.acme.test/cb"],
            "client_kind": "bot"
        }))
        .await
        .assert_status(400);

    // Bot registration triggers `bot_account_registered` alert.
    sign_up_user(&app, "ops@mail.grokbot.com", "StrongBotPass123!")
        .await
        .assert_status(201);
    let bot_login = sign_in_user(&app, "ops@mail.grokbot.com", "StrongBotPass123!").await;
    bot_login.assert_status(200);

    // Even if bot has admin role, sensitive control-plane mutation returns 403.
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "ops@mail.grokbot.com")
        .await
        .expect("grant admin");
    app.put("/org/portal/policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&bot_login)
        .json(json!({ "email_policy": "allow_public" }))
        .await
        .assert_status(403);

    // Dedicated bot rate limit returns 429 on 3rd request; human admin stays unaffected!
    app.get("/admin/bot-policy")
        .with_cookies_from(&bot_login)
        .await
        .assert_status(200);
    app.get("/admin/bot-policy")
        .with_cookies_from(&bot_login)
        .await
        .assert_status(200);
    app.get("/admin/bot-policy")
        .with_cookies_from(&bot_login)
        .await
        .assert_status(429);

    app.get("/admin/bot-policy")
        .with_cookies_from(&admin)
        .await
        .assert_status(200);

    // Verify masked alert payload arrived cleanly.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let body_text = captured.lock().unwrap().join("\n");
    assert!(
        body_text.contains("bot_account_registered"),
        "expected bot registration alert webhook payload, got: {body_text}"
    );
    assert!(
        !body_text.contains("ops@mail.grokbot.com"),
        "raw bot email PII must be masked in alert payloads"
    );
}

fn sign_ed25519_jws(key: &EdSigningKey, hdr: &Value, payload: &Value) -> String {
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(hdr).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h_b64}.{p_b64}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn ed25519_jwk(key: &EdSigningKey, kid: Option<&str>) -> Value {
    let mut obj = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
    });
    if let Some(k) = kid
        && let Some(m) = obj.as_object_mut()
    {
        m.insert("kid".to_owned(), json!(k));
    }
    obj
}

fn sign_p384_jws(key: &P384SigningKey, hdr: &Value, payload: &Value) -> String {
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(hdr).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h_b64}.{p_b64}");
    let sig: P384Signature = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn p384_jwk(key: &P384SigningKey) -> Value {
    let pt = key.verifying_key().to_sec1_point(false);
    json!({
        "kty": "EC",
        "crv": "P-384",
        "x": URL_SAFE_NO_PAD.encode(pt.x().expect("p384 x").as_slice()),
        "y": URL_SAFE_NO_PAD.encode(pt.y().expect("p384 y").as_slice()),
    })
}

fn build_dpop_proof_ed(
    key: &EdSigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    access_token: Option<&str>,
) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let hdr = json!({
        "typ": "dpop+jwt",
        "alg": "EdDSA",
        "jwk": ed25519_jwk(key, None),
    });
    let mut payload = json!({
        "htm": htm,
        "htu": htu,
        "iat": now,
        "jti": jti,
    });
    if let Some(tok) = access_token
        && let Some(m) = payload.as_object_mut()
    {
        m.insert(
            "ath".to_owned(),
            json!(URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()))),
        );
    }
    sign_ed25519_jws(key, &hdr, &payload)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rfc8414_gated_dcr_policy_ceilings_and_persistent_jti_revocation_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("revocation.sqlite");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. Default config keeps DCR disabled (403) while advertising RFC 8414 discovery alias.
    let mut cfg_disabled = VaelspireBootstrapConfig::for_testing();
    cfg_disabled.database_url = db_url.clone();
    let app_disabled = build_application(cfg_disabled).expect("app disabled");
    let rfc8414 = app_disabled
        .get("/.well-known/oauth-authorization-server")
        .await;
    rfc8414.assert_status(200);
    let disc = rfc8414.json();
    assert_eq!(
        disc["dpop_signing_alg_values_supported"],
        json!(["ES384", "ES256", "EdDSA", "RS256"])
    );
    assert_eq!(
        disc["token_endpoint_auth_signing_alg_values_supported"],
        json!(["ES384", "ES256", "EdDSA", "RS256"])
    );
    assert!(
        disc["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "private_key_jwt")
    );
    assert!(disc.get("registration_endpoint").is_none());

    app_disabled
        .post("/oauth2/register")
        .json(json!({
            "client_name": "Disabled DCR Bot",
            "redirect_uris": ["http://127.0.0.1:9000/cb"]
        }))
        .await
        .assert_status(403);

    // 2. Enable gated DCR with Initial Access Token + test bot policy ceilings & persistent JTI revoke.
    let mut cfg_enabled = VaelspireBootstrapConfig::for_testing();
    cfg_enabled.database_url = db_url.clone();
    cfg_enabled.enable_dcr = true;
    cfg_enabled.dcr_initial_access_token = Some("dcr-iat-secret-42".to_owned());
    let app = build_application(cfg_enabled).expect("app enabled");
    let admin = bootstrap_admin(&app, "dcr-admin@acme.test", "StrongAdminPass123!").await;

    let disc_on = app.get("/.well-known/oauth-authorization-server").await;
    disc_on.assert_status(200);
    assert_eq!(
        disc_on.json()["registration_endpoint"],
        "http://127.0.0.1:8080/oauth2/register"
    );

    // Missing or bad Initial Access Token -> 401.
    app.post("/oauth2/register")
        .json(json!({ "redirect_uris": ["http://127.0.0.1:9000/cb"] }))
        .await
        .assert_status(401);
    app.post("/oauth2/register")
        .header("authorization", "Bearer wrong-token")
        .json(json!({ "redirect_uris": ["http://127.0.0.1:9000/cb"] }))
        .await
        .assert_status(401);

    // Configure tenant bot policy ceilings: max TTL 180s, forbidden scopes: admin, scim, billing:delete.
    app.put("/admin/bot-policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "block_known_bot_domains": false,
            "block_existing_on_login": false,
            "restrict_bot_sensitive_actions": false,
            "bot_rate_limit_per_min": 0,
            "require_client_owner": false,
            "bot_max_token_ttl_secs": 180,
            "bot_forbidden_scopes": ["admin", "scim", "billing:delete"]
        }))
        .await
        .assert_status(200);

    // DCR rejects forbidden scopes (both default privileged `admin` and tenant `billing:delete`) & bad redirect_uri.
    app.post("/oauth2/register")
        .header("authorization", "Bearer dcr-iat-secret-42")
        .json(json!({
            "client_name": "Evil Bot",
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "scope": "openid billing:delete"
        }))
        .await
        .assert_status(400);
    app.post("/oauth2/register")
        .header("authorization", "Bearer dcr-iat-secret-42")
        .json(json!({
            "client_name": "Bad Redirect Bot",
            "redirect_uris": ["http://evil.example.com/cb"]
        }))
        .await
        .assert_status(400);

    // Valid confidential DCR client with client_credentials allowed + resource ceiling check.
    let reg = app
        .post("/oauth2/register")
        .header("authorization", "Bearer dcr-iat-secret-42")
        .json(json!({
            "client_name": "Allowed MCP Bot",
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials", "authorization_code"],
            "redirect_uris": ["https://mcp.acme.test/cb"],
            "scope": "openid agent:read billing:delete"
        }))
        .await;
    // `billing:delete` rejected above; register cleanly with safe scopes:
    reg.assert_status(400);

    let reg_ok = app
        .post("/oauth2/register")
        .header("authorization", "Bearer dcr-iat-secret-42")
        .json(json!({
            "client_name": "Allowed MCP Bot",
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials", "authorization_code"],
            "redirect_uris": ["https://mcp.acme.test/cb"],
            "scope": "openid agent:read",
            "allowed_resources": ["https://mcp.acme.test/api"]
        }))
        .await;
    reg_ok.assert_status(201);
    let reg_body = reg_ok.json();
    let dcr_cid = reg_body["client_id"].as_str().unwrap().to_owned();
    let dcr_secret = reg_body["client_secret"].as_str().unwrap().to_owned();
    assert_eq!(reg_body["client_kind"], "bot");
    assert_eq!(reg_body["dcr_registered"], true);

    // Mint client_credentials token with resource -> clamped to bot_max_token_ttl_secs (180s)!
    let tok_resp = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_id": dcr_cid,
            "client_secret": dcr_secret,
            "scope": "agent:read",
            "resource": "https://mcp.acme.test/api/v1"
        }))
        .await;
    tok_resp.assert_status(200);
    let tok_json = tok_resp.json();
    assert_eq!(tok_json["expires_in"], 180);
    let access_jwt = tok_json["access_token"].as_str().unwrap().to_owned();

    // Active before revocation.
    app.get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {access_jwt}"))
        .await
        .assert_status(200);

    // Revoke via POST /oauth2/revoke -> persists to `vs_revoked_token`.
    app.post("/oauth2/revoke")
        .json(json!({
            "client_id": dcr_cid,
            "client_secret": dcr_secret,
            "token": access_jwt
        }))
        .await
        .assert_status(200);
    app.get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {access_jwt}"))
        .await
        .assert_status(401);

    // Simulate full process restart against the SAME SQLite file: revocation MUST survive!
    drop(app);
    let mut cfg_restarted = VaelspireBootstrapConfig::for_testing();
    cfg_restarted.database_url = db_url;
    let app_restarted = build_application(cfg_restarted).expect("restarted app");
    app_restarted
        .get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {access_jwt}"))
        .await
        .assert_status(401);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rfc9449_dpop_and_rfc7523_private_key_jwt_enforce_proof_binding_and_replay_guards() {
    // Prepare mock remote JWKS endpoint for `jwks_uri` private_key_jwt client.
    let remote_ed_key = EdSigningKey::from_bytes(&[0x55_u8; 32]);
    let remote_jwks_doc = json!({ "keys": [ed25519_jwk(&remote_ed_key, Some("remote-k1"))] });
    let jwks_body = serde_json::to_vec(&remote_jwks_doc).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind jwks");
    let jwks_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = jwks_body.clone();
            tokio::spawn(async move {
                let mut tmp = [0_u8; 1024];
                let _ = sock.read(&mut tmp).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let admin = bootstrap_admin(&app, "crypto-admin@acme.test", "StrongAdminPass123!").await;

    // Register Client A with inline P-384 + Ed25519 public JWKS (private_key_jwt).
    let inline_p384_key =
        P384SigningKey::from_bytes(&[0x33_u8; 48].into()).expect("deterministic p384 key");
    let mut inline_p384_jwk = p384_jwk(&inline_p384_key);
    inline_p384_jwk
        .as_object_mut()
        .unwrap()
        .insert("kid".to_owned(), json!("p384-inline"));

    let create_a = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "pkjwt-inline-bot",
            "name": "PKJWT Inline Bot",
            "confidential": false,
            "redirect_uris": ["https://bot.acme.test/cb"],
            "allowed_scopes": ["openid", "agent:read"],
            "grant_types": ["client_credentials"],
            "client_kind": "bot",
            "allow_token_exchange": true,
            "allowed_resources": ["https://mcp.acme.test"],
            "jwks": { "keys": [inline_p384_jwk] }
        }))
        .await;
    create_a.assert_status(201);
    assert_eq!(create_a.json()["has_jwks"], true);

    // Register Client B with remote jwks_uri.
    app.post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "pkjwt-remote-bot",
            "name": "PKJWT Remote Bot",
            "confidential": false,
            "redirect_uris": ["https://bot.acme.test/cb2"],
            "allowed_scopes": ["openid", "agent:read"],
            "grant_types": ["client_credentials"],
            "client_kind": "bot",
            "jwks_uri": format!("http://{jwks_addr}/jwks.json")
        }))
        .await
        .assert_status(201);

    // Calling token endpoint WITHOUT client_assertion MUST fail (cannot bypass private_key_jwt).
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_id": "pkjwt-inline-bot",
            "scope": "agent:read"
        }))
        .await
        .assert_status(401);

    // Sign RFC 7523 assertion with ES384 (P-384) + attach RFC 9449 DPoP Ed25519 proof!
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let assertion_a = sign_p384_jws(
        &inline_p384_key,
        &json!({ "typ": "JWT", "alg": "ES384", "kid": "p384-inline" }),
        &json!({
            "iss": "pkjwt-inline-bot",
            "sub": "pkjwt-inline-bot",
            "aud": "http://127.0.0.1:8080/oauth2/token",
            "exp": now + 300,
            "iat": now,
            "jti": "pkjwt-jti-1"
        }),
    );
    let dpop_key = EdSigningKey::from_bytes(&[0x77_u8; 32]);
    let tok_dpop_proof = build_dpop_proof_ed(
        &dpop_key,
        "POST",
        "http://127.0.0.1:8080/oauth2/token",
        "dpop-jti-tok-1",
        None,
    );

    let tok_a = app
        .post("/oauth2/token")
        .header("dpop", tok_dpop_proof)
        .json(json!({
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion_a,
            "scope": "agent:read",
            "resource": "https://mcp.acme.test/tools"
        }))
        .await;
    tok_a.assert_status(200);
    let tok_a_json = tok_a.json();
    assert_eq!(tok_a_json["token_type"], "DPoP");
    let dpop_access_jwt = tok_a_json["access_token"].as_str().unwrap().to_owned();

    // Offline JWKS verify proves `aud` + `cnf.jkt`.
    let jwks_raw = app.get("/.well-known/jwks.json").await.text();
    let now_odt = time::OffsetDateTime::now_utc();
    let _verified = TokenVerifier::from_jwks_json(&jwks_raw)
        .expect("jwks")
        .require_issuer("http://127.0.0.1:8080")
        .require_audience("https://mcp.acme.test/tools")
        .verify(&dpop_access_jwt, now_odt)
        .expect("offline verify");
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(dpop_access_jwt.split('.').nth(1).unwrap().as_bytes())
        .unwrap();
    let pay_val: Value = serde_json::from_slice(&pay_bytes).unwrap();
    let cnf_jkt = pay_val["cnf"]["jkt"]
        .as_str()
        .expect("cnf.jkt claim")
        .to_owned();

    // Replay of exact same `client_assertion` jti -> 401!
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion_a,
            "scope": "agent:read"
        }))
        .await
        .assert_status(401);

    // Remote `jwks_uri` private_key_jwt client succeeds with EdDSA assertion.
    let assertion_b = sign_ed25519_jws(
        &remote_ed_key,
        &json!({ "typ": "JWT", "alg": "EdDSA", "kid": "remote-k1" }),
        &json!({
            "iss": "pkjwt-remote-bot",
            "sub": "pkjwt-remote-bot",
            "aud": "http://127.0.0.1:8080",
            "exp": now + 300,
            "iat": now,
            "jti": "remote-jti-1"
        }),
    );
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion_b,
            "scope": "agent:read"
        }))
        .await
        .assert_status(200);

    // DPoP Enforcement checks on /oauth2/userinfo & /forward-auth:
    // 1. Stolen Bearer replay without DPoP proof -> REJECTED 401!
    app.get("/oauth2/userinfo")
        .header("authorization", format!("Bearer {dpop_access_jwt}"))
        .await
        .assert_status(401);
    app.get("/forward-auth")
        .header("authorization", format!("Bearer {dpop_access_jwt}"))
        .await
        .assert_status(401);

    // 2. Wrong DPoP key -> REJECTED 401!
    let attacker_key = EdSigningKey::from_bytes(&[0x99_u8; 32]);
    let bad_proof = build_dpop_proof_ed(
        &attacker_key,
        "GET",
        "http://127.0.0.1:8080/oauth2/userinfo",
        "bad-key-jti",
        Some(&dpop_access_jwt),
    );
    app.get("/oauth2/userinfo")
        .header("authorization", format!("DPoP {dpop_access_jwt}"))
        .header("dpop", bad_proof)
        .await
        .assert_status(401);

    // 3. Valid DPoP proof (with matching `ath` & `htu`) succeeds on /oauth2/userinfo & /forward-auth!
    let ui_proof = build_dpop_proof_ed(
        &dpop_key,
        "GET",
        "http://127.0.0.1:8080/oauth2/userinfo",
        "ui-proof-jti-1",
        Some(&dpop_access_jwt),
    );
    app.get("/oauth2/userinfo")
        .header("authorization", format!("DPoP {dpop_access_jwt}"))
        .header("dpop", ui_proof.clone())
        .await
        .assert_status(200);

    // Replay of `ui_proof` jti -> REJECTED 401!
    app.get("/oauth2/userinfo")
        .header("authorization", format!("DPoP {dpop_access_jwt}"))
        .header("dpop", ui_proof)
        .await
        .assert_status(401);

    // Forward-auth succeeds with valid DPoP proof and emits `X-Vaelspire-Token-Binding: dpop:<jkt>`.
    let fwd_proof = build_dpop_proof_ed(
        &dpop_key,
        "GET",
        "http://127.0.0.1:8080/forward-auth",
        "fwd-proof-jti-1",
        Some(&dpop_access_jwt),
    );
    let fwd_ok = app
        .get("/forward-auth")
        .header("authorization", format!("DPoP {dpop_access_jwt}"))
        .header("dpop", fwd_proof)
        .await;
    fwd_ok.assert_status(200);
    assert_eq!(
        fwd_ok.header("x-vaelspire-token-binding"),
        Some(format!("dpop:{cnf_jkt}").as_str())
    );
}

const TEST_RSA2048_PKCS8_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCSBck964eftFQWwhm/JpSA18GK+AK5D3DFiPcTEGkRppBVO2OnzmSTtxbmkRJW/IBj4Gl+IrSw1Iqo3lAK3a59JgFrGnRzzxNrGBaKj2vZmMYAJehTKADwuluCpD/kyQBPr14vA6+GBf71vmUCLUwgjx7gxfg0gYkEdfVF6qvJAWV8poKwn8abSWp6vUtcga7ZJW8VM/TKcoAfHPYNUiynGXGnR7v1hW0Cc4pS7rgMa5+L6w8nVeOv7+fu1dNV+JRvq/PPoM/pmxBmkOlXq+TFJ8CvaG4S8k0dQjCT3+bxuslIe8trtUXoK+wTKS/WBfDIHdFzhCmLc1+U25apRO+lAgMBAAECggEAC9Y1PHQ5v7vt7xRX4vNdKV6T/VBiZB74zMJwCNcVNU2TuJ0CVIl6BLFcRV9wJaX9QFtiIcvtasIn5U10HpVevh1VExoHY5XfJJjExwGeQ/rK3hs0jH0bKmho35ux5DlY8ZytHVGGqm4U/1WqOXVzjNYdMipKFvODKF3pfnvp5fa8IAvuZdWbNyhDuqHpRG24uNkwMP1cM+ur2FAl77MCCaNrlUAUrsiHd16J8vX/ENlnrRdzMWCmlnFFPEYQJFE0ceTpwKTZ6EN/lMmFJZS47yJv9s0Z8QdIXM2vJuf1bJu4ZEIoeqUyzY7bTGw+F9LnL/WVQjMHQes4Qm6QKTROFwKBgQDL22Kj7Z1LoF4aDimR4POGyPIwq2sFy/6769PX6D4ce0K39yWEz+829KtX/4p+ZzE+7mCmTLK4T2qRmQwte/uwaqyUjPn35HZH1ixkcwhnKQwEaI+s0BxTi9qA1imoKOyOxdZxTB6xiaedngDm1iuzlYRKPN9TmnJhe2qfbCDMJwKBgQC3X2Oa0+AYfqqy/4UzW8Bo2VeZk6hyB0CskJQQAkoFx5XOHJLJTuwL5N61kQC3FjsZWFxBccNijE6Due67lxX78LFrqoQ31jyrDx9xyBfpp5uAdrHIdX62E4LRkJo1Nz79MRvoYnDZxaHHzmZmJm1nx1HWcgWl4E7IrOfjzlupUwKBgG8uTKL5MgOQCCKPvM5J8Kd/Ks+ufeUgd+LH4LbtfAqOkznAOh8wRNglItoQjdkYsLwQyHeKdyKcdZPI8+JOr1ttIoi2RpKTcIsHXRi/wEJ7GYnB+TIYIorSSK5hn0COaU4IykbqbAcJ+3e0N+utvRHppsfSYT64ik9uPx2JnG2bAoGBAIRyOZdTAcGve8veE2+NDeStV0BuDnSOGICLzOXjQWP7TJCawsr0XjoZDWNHYKTdQcKEt93tNZqwjOVIHs8Pyak3qG6DswxBiYBkY+njBKKXlRGsqayIcQVCAnMrZraZOL3YArhOogQpYzjWM9AEYXFb3hhuMvYklcMMYFGCc2JRAoGAXOdGaxMMeW7PRIobFLJf8kg7Jq2rJuNC0jvo8pbU5RibVjYw9GfpQzpZa2AGRXNUuiO6orI6KjB7A3KG6W2q4NrjGp7G27k/t3ggjD8x8FHKCxTYH9/iLrbiRV4ZwH1ddz2Nb7qbvKhYg9hyWfVycdVvU+26al/4jUVBqQdAwW8=";

fn p256_jwk_and_pair() -> (ring::signature::EcdsaKeyPair, Value) {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
    });
    (kp, jwk)
}

fn sign_p256_jws(kp: &ring::signature::EcdsaKeyPair, hdr: &Value, payload: &Value) -> String {
    let rng = ring::rand::SystemRandom::new();
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(hdr).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h_b64}.{p_b64}");
    let sig = kp.sign(&rng, input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn rsa2048_jwk_and_pair() -> (ring::signature::RsaKeyPair, Value) {
    use base64::engine::general_purpose::STANDARD;
    use ring::rsa::PublicKeyComponents;
    use ring::signature::RsaKeyPair;
    let der = STANDARD.decode(TEST_RSA2048_PKCS8_B64).unwrap();
    let kp = RsaKeyPair::from_pkcs8(&der).unwrap();
    let comps = PublicKeyComponents::<Vec<u8>>::from(kp.public());
    let jwk = json!({
        "kty": "RSA",
        "n": URL_SAFE_NO_PAD.encode(&comps.n),
        "e": URL_SAFE_NO_PAD.encode(&comps.e),
    });
    (kp, jwk)
}

fn sign_rs256_jws(kp: &ring::signature::RsaKeyPair, hdr: &Value, payload: &Value) -> String {
    let rng = ring::rand::SystemRandom::new();
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(hdr).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h_b64}.{p_b64}");
    let mut sig = vec![0_u8; kp.public().modulus_len()];
    kp.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &rng,
        input.as_bytes(),
        &mut sig,
    )
    .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn build_dpop_proof_jws(
    alg: &str,
    jwk: &Value,
    sign_fn: impl FnOnce(&Value, &Value) -> String,
    target: (&str, &str, &str),
    access_token: Option<&str>,
    nonce: Option<&str>,
) -> String {
    let (htm, htu, jti) = target;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let hdr = json!({
        "typ": "dpop+jwt",
        "alg": alg,
        "jwk": jwk,
    });
    let mut payload = json!({
        "htm": htm,
        "htu": htu,
        "iat": now,
        "jti": jti,
    });
    if let Some(tok) = access_token
        && let Some(m) = payload.as_object_mut()
    {
        m.insert(
            "ath".to_owned(),
            json!(URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()))),
        );
    }
    if let Some(n) = nonce
        && let Some(m) = payload.as_object_mut()
    {
        m.insert("nonce".to_owned(), json!(n));
    }
    sign_fn(&hdr, &payload)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rfc9728_www_authenticate_loopback_ports_dpop_nonce_jkt_and_es256_rs256_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.database_url = format!("sqlite://{}", dir.path().join("core-bots.sqlite").display());
    cfg.require_dpop_nonce = true;
    cfg.outpost_allow_private = true;

    let app = build_application(cfg.clone()).expect("build app");
    let admin = bootstrap_admin(&app, "admin@acme.test", "StrongPass!123").await;

    // 1. Register an outpost proxy site -> unauthenticated /forward-auth & /outpost return
    //    401 Unauthorized with `WWW-Authenticate: Bearer resource_metadata="..."`.
    app.post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "slug": "mcp-tools",
            "name": "MCP Tools",
            "external_host": "tools.acme.test",
            "path_prefix": "/",
            "upstream_url": "https://internal.acme.test/tools",
            "allow_bots": true
        }))
        .await
        .assert_status(201);

    let expected_prm = format!("{}/.well-known/oauth-protected-resource", cfg.issuer_url);
    let expected_bearer_hdr = format!("Bearer resource_metadata=\"{expected_prm}\"");

    let unauth_fwd = app
        .get("/forward-auth")
        .header("x-forwarded-host", "tools.acme.test")
        .header("x-forwarded-uri", "/v1/ping")
        .await;
    unauth_fwd.assert_status(401);
    assert_eq!(
        unauth_fwd.header("www-authenticate"),
        Some(expected_bearer_hdr.as_str())
    );

    let unauth_outpost = app.get("/outpost/mcp-tools/v1/ping").await;
    unauth_outpost.assert_status(401);
    assert_eq!(
        unauth_outpost.header("www-authenticate"),
        Some(expected_bearer_hdr.as_str())
    );

    // 2. ES256 & RS256 private_key_jwt + DPoP-Nonce challenge/retry flow.
    let (p256_kp, mut p256_jwk) = p256_jwk_and_pair();
    p256_jwk
        .as_object_mut()
        .unwrap()
        .insert("kid".to_owned(), json!("p256-k1"));
    let (rsa_kp, mut rsa_jwk) = rsa2048_jwk_and_pair();
    rsa_jwk
        .as_object_mut()
        .unwrap()
        .insert("kid".to_owned(), json!("rsa-k1"));

    // Reject weak (<2048-bit) RSA keys directly.
    let tiny_rsa_jwk = json!({
        "kty": "RSA",
        "n": URL_SAFE_NO_PAD.encode(vec![0xab_u8; 128]),
        "e": "AQAB",
    });
    assert!(vaelspire_app::agent_oauth::compute_jwk_thumbprint(&tiny_rsa_jwk).is_err());

    for (cid, jwk) in [("es256-agent", &p256_jwk), ("rs256-agent", &rsa_jwk)] {
        app.post("/admin/oidc/clients")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin)
            .json(json!({
                "client_id": cid,
                "name": cid,
                "kind": "confidential",
                "redirect_uris": ["http://127.0.0.1/cb"],
                "allowed_scopes": ["openid", "agent:read"],
                "token_endpoint_auth_method": "private_key_jwt",
                "client_kind": "bot",
                "jwks": { "keys": [jwk] }
            }))
            .await
            .assert_status(201);
    }

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let es256_assertion_1 = sign_p256_jws(
        &p256_kp,
        &json!({ "typ": "JWT", "alg": "ES256", "kid": "p256-k1" }),
        &json!({
            "iss": "es256-agent",
            "sub": "es256-agent",
            "aud": format!("{}/oauth2/token", cfg.issuer_url),
            "exp": now + 300,
            "iat": now,
            "jti": "es256-pkjwt-1"
        }),
    );
    let no_nonce_dpop = build_dpop_proof_jws(
        "ES256",
        &p256_jwk,
        |h, p| sign_p256_jws(&p256_kp, h, p),
        (
            "POST",
            &format!("{}/oauth2/token", cfg.issuer_url),
            "es256-dpop-no-nonce",
        ),
        None,
        None,
    );
    let tok_need_nonce = app
        .post("/oauth2/token")
        .header("dpop", no_nonce_dpop)
        .json(json!({
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": es256_assertion_1,
            "scope": "agent:read"
        }))
        .await;
    tok_need_nonce.assert_status(400);
    assert_eq!(tok_need_nonce.json()["error"], "use_dpop_nonce");
    let nonce_hdr = tok_need_nonce
        .header("dpop-nonce")
        .expect("DPoP-Nonce header on use_dpop_nonce")
        .to_owned();

    let es256_assertion_2 = sign_p256_jws(
        &p256_kp,
        &json!({ "typ": "JWT", "alg": "ES256", "kid": "p256-k1" }),
        &json!({
            "iss": "es256-agent",
            "sub": "es256-agent",
            "aud": format!("{}/oauth2/token", cfg.issuer_url),
            "exp": now + 300,
            "iat": now,
            "jti": "es256-pkjwt-2"
        }),
    );
    let with_nonce_dpop = build_dpop_proof_jws(
        "ES256",
        &p256_jwk,
        |h, p| sign_p256_jws(&p256_kp, h, p),
        (
            "POST",
            &format!("{}/oauth2/token", cfg.issuer_url),
            "es256-dpop-nonce-2",
        ),
        None,
        Some(&nonce_hdr),
    );
    let es256_tok = app
        .post("/oauth2/token")
        .header("dpop", with_nonce_dpop)
        .json(json!({
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": es256_assertion_2,
            "scope": "agent:read"
        }))
        .await;
    es256_tok.assert_status(200);
    let es256_access = es256_tok.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Missing nonce on /oauth2/userinfo -> 401 + WWW-Authenticate: DPoP error="use_dpop_nonce", resource_metadata="..."
    let ui_no_nonce = build_dpop_proof_jws(
        "ES256",
        &p256_jwk,
        |h, p| sign_p256_jws(&p256_kp, h, p),
        (
            "GET",
            &format!("{}/oauth2/userinfo", cfg.issuer_url),
            "es256-ui-1",
        ),
        Some(&es256_access),
        None,
    );
    let ui_challenge = app
        .get("/oauth2/userinfo")
        .header("authorization", format!("DPoP {es256_access}"))
        .header("dpop", ui_no_nonce)
        .await;
    ui_challenge.assert_status(401);
    let ui_www = ui_challenge
        .header("www-authenticate")
        .expect("www-authenticate on DPoP nonce challenge");
    assert!(ui_www.starts_with("DPoP error=\"use_dpop_nonce\""));
    assert!(ui_www.contains(&expected_prm));
    let ui_nonce = ui_challenge.header("dpop-nonce").unwrap().to_owned();

    let ui_ok_proof = build_dpop_proof_jws(
        "ES256",
        &p256_jwk,
        |h, p| sign_p256_jws(&p256_kp, h, p),
        (
            "GET",
            &format!("{}/oauth2/userinfo", cfg.issuer_url),
            "es256-ui-2",
        ),
        Some(&es256_access),
        Some(&ui_nonce),
    );
    app.get("/oauth2/userinfo")
        .header("authorization", format!("DPoP {es256_access}"))
        .header("dpop", ui_ok_proof)
        .await
        .assert_status(200);

    // RS256 private_key_jwt + DPoP flow also succeeds!
    let rs256_assertion = sign_rs256_jws(
        &rsa_kp,
        &json!({ "typ": "JWT", "alg": "RS256", "kid": "rsa-k1" }),
        &json!({
            "iss": "rs256-agent",
            "sub": "rs256-agent",
            "aud": format!("{}/oauth2/token", cfg.issuer_url),
            "exp": now + 300,
            "iat": now,
            "jti": "rs256-pkjwt-1"
        }),
    );
    let rs256_dpop = build_dpop_proof_jws(
        "RS256",
        &rsa_jwk,
        |h, p| sign_rs256_jws(&rsa_kp, h, p),
        (
            "POST",
            &format!("{}/oauth2/token", cfg.issuer_url),
            "rs256-dpop-1",
        ),
        None,
        Some(&ui_nonce),
    );
    let rs256_tok = app
        .post("/oauth2/token")
        .header("dpop", rs256_dpop)
        .json(json!({
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": rs256_assertion,
            "scope": "agent:read"
        }))
        .await;
    rs256_tok.assert_status(200);
    let rs256_access = rs256_tok.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let rs256_fwd_proof = build_dpop_proof_jws(
        "RS256",
        &rsa_jwk,
        |h, p| sign_rs256_jws(&rsa_kp, h, p),
        (
            "GET",
            &format!("{}/forward-auth", cfg.issuer_url),
            "rs256-fwd-1",
        ),
        Some(&rs256_access),
        Some(&ui_nonce),
    );
    app.get("/forward-auth")
        .header("authorization", format!("DPoP {rs256_access}"))
        .header("dpop", rs256_fwd_proof)
        .await
        .assert_status(200);

    // 3 & 4: RFC 8252 §7.3 loopback ephemeral-port redirect matching + `dpop_jkt` on /oauth2/authorize.
    app.post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "loopback-cli",
            "name": "Loopback CLI",
            "confidential": false,
            "redirect_uris": ["http://127.0.0.1/callback", "http://[::1]/callback"],
            "allowed_scopes": ["openid", "profile"],
            "require_pkce": true,
            "client_kind": "bot"
        }))
        .await
        .assert_status(201);

    let ed_key = EdSigningKey::from_bytes(&[0x5a_u8; 32]);
    let ed_jwk = ed25519_jwk(&ed_key, None);
    let ed_jkt = vaelspire_app::agent_oauth::compute_jwk_thumbprint(&ed_jwk).unwrap();

    let verifier = "loopback-verifier-with-sufficient-entropy-0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // Non-matching path on loopback host is rejected.
    app.get(format!(
        "/oauth2/authorize?response_type=code&client_id=loopback-cli&redirect_uri=http://127.0.0.1:43123/evil&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    ))
    .await
    .assert_status(400);

    // Approve code for http://127.0.0.1:43123/callback bound to `ed_jkt`.
    let approve_v4 = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "loopback-cli",
            "redirect_uri": "http://127.0.0.1:43123/callback",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "dpop_jkt": ed_jkt
        }))
        .await;
    approve_v4.assert_status(200);
    let v4_json = approve_v4.json();
    let code_v4 = v4_json["code"].as_str().unwrap().to_owned();
    assert!(
        v4_json["redirect_to"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:43123/callback?code=")
    );

    // Redeeming with mismatched loopback port fails!
    let mismatch_dpop = build_dpop_proof_jws(
        "EdDSA",
        &ed_jwk,
        |h, p| sign_ed25519_jws(&ed_key, h, p),
        (
            "POST",
            &format!("{}/oauth2/token", cfg.issuer_url),
            "lb-mismatch-port",
        ),
        None,
        Some(&ui_nonce),
    );
    app.post("/oauth2/token")
        .header("dpop", mismatch_dpop)
        .json(json!({
            "grant_type": "authorization_code",
            "client_id": "loopback-cli",
            "code": code_v4,
            "redirect_uri": "http://127.0.0.1:49999/callback",
            "code_verifier": verifier
        }))
        .await
        .assert_status(400);

    // Approve code for IPv6 loopback http://[::1]:43124/callback with `dpop_jkt`.
    let approve_v6 = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "loopback-cli",
            "redirect_uri": "http://[::1]:43124/callback",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "dpop_jkt": ed_jkt
        }))
        .await;
    approve_v6.assert_status(200);
    let code_v6 = approve_v6.json()["code"].as_str().unwrap().to_owned();

    // Redeeming without DPoP proof fails because code was bound via `dpop_jkt`.
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "authorization_code",
            "client_id": "loopback-cli",
            "code": code_v6,
            "redirect_uri": "http://[::1]:43124/callback",
            "code_verifier": verifier
        }))
        .await
        .assert_status(400);

    // Approve fresh code and redeem with matching keypair + nonced DPoP + exact loopback redirect_uri.
    let approve_v6_ok = app
        .post("/oauth2/authorize")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "client_id": "loopback-cli",
            "redirect_uri": "http://[::1]:43124/callback",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "dpop_jkt": ed_jkt
        }))
        .await;
    approve_v6_ok.assert_status(200);
    let code_v6_ok = approve_v6_ok.json()["code"].as_str().unwrap().to_owned();
    let lb_dpop_ok = build_dpop_proof_jws(
        "EdDSA",
        &ed_jwk,
        |h, p| sign_ed25519_jws(&ed_key, h, p),
        (
            "POST",
            &format!("{}/oauth2/token", cfg.issuer_url),
            "lb-ok-1",
        ),
        None,
        Some(&ui_nonce),
    );
    let lb_tok = app
        .post("/oauth2/token")
        .header("dpop", lb_dpop_ok)
        .json(json!({
            "grant_type": "authorization_code",
            "client_id": "loopback-cli",
            "code": code_v6_ok,
            "redirect_uri": "http://[::1]:43124/callback",
            "code_verifier": verifier
        }))
        .await;
    lb_tok.assert_status(200);
    assert_eq!(lb_tok.json()["token_type"], "DPoP");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn proxy_bot_policy_delegation_depth_cycle_guards_and_cleanup_reaper_work() {
    use vaelspire_app::agent_oauth::{ActorClaim, validate_delegation_chain};
    use vaelspire_app::ext_store::{exec, text_param};

    // Unit checks on validate_delegation_chain: self-attenuation vs cycle vs depth cap.
    let hop_a = ActorClaim {
        sub: "agent:a".to_owned(),
        client_id: Some("a".to_owned()),
        act: None,
    };
    assert_eq!(
        validate_delegation_chain(Some(&hop_a), "agent:a"),
        Ok(false)
    );
    assert_eq!(validate_delegation_chain(Some(&hop_a), "agent:b"), Ok(true));
    let nested_actor = ActorClaim {
        sub: "agent:b".to_owned(),
        client_id: Some("b".to_owned()),
        act: Some(Box::new(hop_a.clone())),
    };
    assert!(validate_delegation_chain(Some(&nested_actor), "agent:a").is_err());

    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.database_url = format!(
        "sqlite://{}",
        dir.path().join("policy-reaper.sqlite").display()
    );
    let app = build_application(cfg).expect("build app");
    let admin = bootstrap_admin(&app, "admin@acme.test", "StrongPass!123").await;

    // Enroll a human user and a bot-domain user.
    sign_up_user(&app, "human@acme.test", "StrongPass!123").await;
    let human = sign_in_user(&app, "human@acme.test", "StrongPass!123").await;
    sign_up_user(&app, "worker@mail.grokbot.com", "StrongPass!123").await;
    let bot_user = sign_in_user(&app, "worker@mail.grokbot.com", "StrongPass!123").await;

    // 5. Create human-only proxy app (`allow_bots: false`).
    let created_proxy = app
        .post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin)
        .json(json!({
            "slug": "payroll",
            "name": "Payroll Portal",
            "external_host": "payroll.acme.test",
            "path_prefix": "/",
            "allow_bots": false
        }))
        .await;
    created_proxy.assert_status(201);
    assert_eq!(created_proxy.json()["allow_bots"], false);

    // Human passes /forward-auth; bot-tagged user gets 403 Forbidden.
    app.get("/forward-auth")
        .with_cookies_from(&human)
        .header("x-forwarded-host", "payroll.acme.test")
        .header("x-forwarded-uri", "/")
        .await
        .assert_status(200);
    app.get("/forward-auth")
        .with_cookies_from(&bot_user)
        .header("x-forwarded-host", "payroll.acme.test")
        .header("x-forwarded-uri", "/")
        .await
        .assert_status(403);

    // 6. RFC 8693 multi-hop chain up to depth 5 + rejection at depth 6 & cycles.
    let mut agent_secrets = Vec::new();
    for idx in 1..=6 {
        let cid = format!("hop-{idx}");
        let res = app
            .post("/admin/oidc/clients")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin)
            .json(json!({
                "client_id": cid,
                "name": cid,
                "confidential": true,
                "redirect_uris": ["http://127.0.0.1/cb"],
                "allowed_scopes": ["openid", "agent:read"],
                "client_kind": "bot",
                "allow_device_flow": true,
                "allow_token_exchange": true
            }))
            .await;
        res.assert_status(201);
        agent_secrets.push(res.json()["client_secret"].as_str().unwrap().to_owned());
    }

    // Mint an initial user-delegated token for `human@acme.test` via device flow with `hop-1`.
    let dev = app
        .post("/oauth2/device_authorization")
        .json(json!({ "client_id": "hop-1", "scope": "openid agent:read" }))
        .await;
    dev.assert_status(200);
    let dev_json = dev.json();
    app.post("/oauth2/device/approve")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&human)
        .json(json!({ "user_code": dev_json["user_code"] }))
        .await
        .assert_status(200);
    let mut current_tok = app
        .post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "hop-1",
            "client_secret": agent_secrets[0],
            "device_code": dev_json["device_code"]
        }))
        .await
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Delegated agent token representing `human@acme.test` is ALSO blocked by `allow_bots: false`.
    app.get("/forward-auth")
        .header("authorization", format!("Bearer {current_tok}"))
        .header("x-forwarded-host", "payroll.acme.test")
        .header("x-forwarded-uri", "/")
        .await
        .assert_status(403);

    // Depth is currently 1 (`hop-1`). Exchange through `hop-2`..`hop-5` (total depth 5).
    let mut hop3_tok = String::new();
    for idx in 2..=5 {
        let ex = app
            .post("/oauth2/token")
            .json(json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "client_id": format!("hop-{idx}"),
                "client_secret": agent_secrets[idx - 1],
                "subject_token": current_tok,
                "scope": "agent:read"
            }))
            .await;
        ex.assert_status(200);
        current_tok = ex.json()["access_token"].as_str().unwrap().to_owned();
        if idx == 3 {
            hop3_tok.clone_from(&current_tok);
        }
    }

    // Cycle: `hop-2` trying to re-exchange `hop3_tok` (depth 3 containing `hop-2`) fails 400!
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "hop-2",
            "client_secret": agent_secrets[1],
            "subject_token": hop3_tok,
            "scope": "agent:read"
        }))
        .await
        .assert_status(400);

    // Depth 6 (`hop-6` extending depth-5 token) fails 400!
    app.post("/oauth2/token")
        .json(json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "hop-6",
            "client_secret": agent_secrets[5],
            "subject_token": current_tok,
            "scope": "agent:read"
        }))
        .await
        .assert_status(400);

    // 7. Expired bot artifact reaper cleans up 1 expired row of each kind and keeps active ones.
    let dbapi = app.resolve::<DbapiManager>().await;
    let state = app.resolve::<VaelspireState>().await;
    let pool = dbapi.default_pool().expect("sqlite pool");
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    let tid = auth.tenant_id().to_string();
    let uid = vaelx_auth_core::Id::now_v7().to_string();

    for (cid, dcr_exp) in [
        ("exp-dcr", "2020-01-01T00:00:00Z"),
        ("live-dcr", "2099-01-01T00:00:00Z"),
    ] {
        app.post("/admin/oidc/clients")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin)
            .json(json!({
                "client_id": cid,
                "name": cid,
                "confidential": false,
                "redirect_uris": ["http://127.0.0.1/cb"],
                "allowed_scopes": ["openid"],
                "client_kind": "bot"
            }))
            .await
            .assert_status(201);
        exec(
            &*pool,
            "UPDATE vs_oidc_client_meta SET dcr_registered = 1, dcr_expires_at = ? WHERE client_id = ?",
            &[text_param(dcr_exp).unwrap(), text_param(cid).unwrap()],
        )
        .await
        .unwrap();
    }

    for (dig, code, exp) in [
        ("dev-exp", "AAAA-0001", "2020-01-01T00:00:00Z"),
        ("dev-live", "AAAA-0002", "2099-01-01T00:00:00Z"),
    ] {
        exec(
            &*pool,
            "INSERT INTO vs_device_code \
             (device_code_digest, user_code, tenant_id, client_id, expires_at, created_at) \
             VALUES (?, ?, ?, 'hop-1', ?, '2020-01-01T00:00:00Z')",
            &[
                text_param(dig).unwrap(),
                text_param(code).unwrap(),
                text_param(&tid).unwrap(),
                text_param(exp).unwrap(),
            ],
        )
        .await
        .unwrap();
    }

    for (gid, exp) in [
        (
            vaelx_auth_core::Id::now_v7().to_string(),
            "2020-01-01T00:00:00Z",
        ),
        (
            vaelx_auth_core::Id::now_v7().to_string(),
            "2099-01-01T00:00:00Z",
        ),
    ] {
        exec(
            &*pool,
            "INSERT INTO vs_agent_session_grant \
             (id, tenant_id, user_id, client_id, expires_at, created_at) \
             VALUES (?, ?, ?, 'hop-1', ?, '2020-01-01T00:00:00Z')",
            &[
                text_param(&gid).unwrap(),
                text_param(&tid).unwrap(),
                text_param(&uid).unwrap(),
                text_param(exp).unwrap(),
            ],
        )
        .await
        .unwrap();
    }

    for (jti, exp) in [
        ("jti-exp", "2020-01-01T00:00:00Z"),
        ("jti-live", "2099-01-01T00:00:00Z"),
    ] {
        exec(
            &*pool,
            "INSERT INTO vs_revoked_token (jti_digest, tenant_id, expires_at, revoked_at) \
             VALUES (?, ?, ?, '2020-01-01T00:00:00Z')",
            &[
                text_param(jti).unwrap(),
                text_param(&tid).unwrap(),
                text_param(exp).unwrap(),
            ],
        )
        .await
        .unwrap();
    }

    let report = cleanup_expired_bot_artifacts(
        &*pool,
        Some(&state.oidc),
        vaelx_auth_core::Timestamp::now_utc(),
    )
    .await;
    assert_eq!(
        report,
        CleanupReport {
            expired_dcr_clients: 1,
            expired_device_codes: 1,
            expired_agent_grants: 1,
            expired_revoked_tokens: 1,
        }
    );
    assert_eq!(report.total(), 4);
    assert!(state.oidc.get_client("exp-dcr").is_err());
    assert!(state.oidc.get_client("live-dcr").is_ok());
}
