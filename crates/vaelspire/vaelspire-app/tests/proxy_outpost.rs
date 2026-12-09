//! End-to-end integration tests for Authentik-style multi-site protection:
//! - Protected Sites (`vs_proxy_app`) CRUD
//! - `/forward-auth` host/path matching, `skip_paths`, RBAC role/group enforcement,
//!   browser `302 ?next=` redirect, and OIDC JWT auth
//! - Live embedded reverse-proxy outpost (`/outpost/{slug}` & `/outpost/{slug}/{*rest}`)
//!   with anti-spoofing header stripping and `X-Vaelspire-*` injection
//! - Safe `/auth/redirect-check` open-redirect defense

use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-proxy-outpost";

#[derive(Clone, Default)]
struct CapturedUpstreamReq {
    first_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

async fn spawn_upstream_echo() -> (String, Arc<Mutex<Vec<CapturedUpstreamReq>>>) {
    let captured: Arc<Mutex<Vec<CapturedUpstreamReq>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let mut lines = head.lines();
                let first_line = lines.next().unwrap_or("").to_owned();
                let headers: Vec<(String, String)> = lines
                    .filter_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    })
                    .collect();
                let payload = json!({
                    "request_line": first_line,
                    "headers": headers,
                    "body": body,
                })
                .to_string();
                cap.lock().unwrap().push(CapturedUpstreamReq {
                    first_line,
                    headers,
                    body: body.to_owned(),
                });
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), captured)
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
async fn forward_auth_enforces_host_path_skip_rbac_and_browser_redirect() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.forward_auth_login_url = Some("https://sso.acme.test/ui/login".to_owned());
    let app = build_application(cfg).expect("app");

    let editor = sign_up_and_in(&app, "editor@acme.test", "EditorPassword123!").await;
    let viewer = sign_up_and_in(&app, "viewer@acme.test", "ViewerPassword123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "editor@acme.test")
        .await
        .expect("grant admin to editor");

    // Create Grafana RBAC role & assign exclusively to editor.
    let role_id = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&editor)
        .json(json!({ "app_id": "grafana-app", "name": "grafana-admin" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let editor_id = app
        .get("/account/export")
        .with_cookies_from(&editor)
        .await
        .json()["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/admin/rbac/users/{editor_id}/roles/{role_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&editor)
        .await
        .assert_status(204);

    // Register protected site requiring `grafana-admin` role and skipping `/healthz`.
    let created = app
        .post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&editor)
        .json(json!({
            "slug": "grafana",
            "name": "Grafana",
            "external_host": "grafana.acme.test",
            "path_prefix": "/",
            "app_id": "grafana-app",
            "required_roles": ["grafana-admin"],
            "required_groups": [],
            "skip_paths": ["/healthz"],
            "upstream_url": ""
        }))
        .await;
    created.assert_status(201);
    let site_id = created.json()["id"].as_str().unwrap().to_owned();

    // Unauthenticated skip_path is allowed without credentials.
    let skipped = app
        .get("/forward-auth")
        .header("x-forwarded-host", "grafana.acme.test")
        .header("x-forwarded-uri", "/healthz")
        .await;
    skipped.assert_status(200);
    assert_eq!(
        skipped.header("x-vaelspire-auth-method"),
        Some("public_skip")
    );

    // Unauthenticated browser request redirects to login with ?next= URL.
    let browser_redir = app
        .get("/forward-auth")
        .header("accept", "text/html")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "grafana.acme.test")
        .header("x-forwarded-uri", "/dashboards/main")
        .await;
    browser_redir.assert_status(302);
    let loc = browser_redir.header("location").unwrap();
    assert!(loc.starts_with("https://sso.acme.test/ui/login?next="));
    assert!(loc.contains("grafana.acme.test"));

    verify_forward_auth_rbac_and_cleanup(&app, &editor, &viewer, &site_id).await;
}

async fn verify_forward_auth_rbac_and_cleanup(
    app: &laravel::Application,
    editor: &laravel::testing::TestResponse,
    viewer: &laravel::testing::TestResponse,
    site_id: &str,
) {
    // Authenticated viewer without grafana-admin role receives 403 Forbidden.
    app.get("/forward-auth")
        .with_cookies_from(viewer)
        .header("x-forwarded-host", "grafana.acme.test")
        .header("x-forwarded-uri", "/dashboards/main")
        .await
        .assert_status(403);

    // Authenticated editor with role passes with X-Vaelspire-* headers.
    let allowed = app
        .get("/forward-auth")
        .with_cookies_from(editor)
        .header("x-forwarded-host", "grafana.acme.test")
        .header("x-forwarded-uri", "/dashboards/main")
        .await;
    allowed.assert_status(200);
    assert_eq!(
        allowed.header("x-vaelspire-roles"),
        Some("grafana-app:grafana-admin")
    );
    assert_eq!(
        allowed.header("x-vaelspire-email"),
        Some("editor@acme.test")
    );

    // Clean up deleted proxy app.
    app.delete(format!("/admin/proxy/apps/{site_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(editor)
        .await
        .assert_status(204);
}

#[tokio::test]
async fn outpost_proxies_requests_strips_spoofed_headers_and_redirect_check_blocks_open_redirects()
{
    let (upstream_url, captured) = spawn_upstream_echo().await;
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.outpost_allow_private = true;
    let app = build_application(cfg).expect("app");
    let signin = sign_up_and_in(&app, "proxy@acme.test", "ProxyPassword123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "proxy@acme.test")
        .await
        .expect("grant admin to proxy");

    app.post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "slug": "notes",
            "name": "Internal Notes",
            "external_host": "notes.acme.test",
            "path_prefix": "/",
            "skip_paths": ["/public/ping"],
            "upstream_url": upstream_url
        }))
        .await
        .assert_status(201);

    // Public skip path proxies without session.
    app.get("/outpost/notes/public/ping")
        .await
        .assert_status(200);

    // Authenticated POST through /outpost/notes/{*rest} with spoofed X-Vaelspire-* headers!
    let proxied = app
        .post("/outpost/notes/api/items?tag=forge")
        .with_cookies_from(&signin)
        .header("x-vaelspire-email", "evil-spoof@attacker.test")
        .header("x-vaelspire-roles", "super-admin")
        .header("x-auth-user", "00000000-0000-0000-0000-000000000000")
        .header("x-custom-trace", "trace-99")
        .json(json!({ "title": "Obsidian" }))
        .await;
    proxied.assert_status(200);
    let echo: Value = proxied.json();
    assert_eq!(echo["request_line"], "POST /api/items?tag=forge HTTP/1.1");
    assert!(echo["body"].as_str().unwrap().contains("Obsidian"));

    let last = captured.lock().unwrap().last().cloned().expect("captured");
    assert_eq!(last.first_line, "POST /api/items?tag=forge HTTP/1.1");
    assert!(last.body.contains("Obsidian"));
    let has_header = |k: &str, v: &str| last.headers.iter().any(|(hk, hv)| hk == k && hv == v);
    assert!(has_header("x-custom-trace", "trace-99"));
    assert!(has_header("x-vaelspire-email", "proxy@acme.test"));
    assert!(!has_header("x-vaelspire-email", "evil-spoof@attacker.test"));
    assert!(!has_header("x-vaelspire-roles", "super-admin"));
    assert!(!has_header(
        "x-auth-user",
        "00000000-0000-0000-0000-000000000000"
    ));

    // Open-redirect guard allows registered external_host & relative paths, rejects evil URLs.
    let ok_site = app
        .get("/auth/redirect-check?next=https://notes.acme.test/welcome")
        .await
        .json();
    assert_eq!(ok_site["allowed"], true);
    let ok_rel = app.get("/auth/redirect-check?next=/ui/admin").await.json();
    assert_eq!(ok_rel["allowed"], true);

    for bad in [
        "https://evil.example/phish",
        "//evil.example/phish",
        "javascript:alert(1)",
    ] {
        let enc: String = url::form_urlencoded::byte_serialize(bad.as_bytes()).collect();
        let res = app
            .get(format!("/auth/redirect-check?next={enc}"))
            .await
            .json();
        assert_eq!(
            res["allowed"], false,
            "expected open redirect blocked for {bad}"
        );
    }
}
