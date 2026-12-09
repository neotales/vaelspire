#![forbid(unsafe_code)]
//! Standalone API-driven web application consuming Vaelspire over HTTP.
//!
//! Uses Vaelspire for authentication (`/auth/sign-up`, `/auth/sign-in`, `/auth/session`,
//! `/auth/api-keys`, `/auth/api-keys/verify`, `/auth/sign-out`), SCIM user lifecycle
//! (`/scim/v2/Users`), groups (`/admin/rbac/groups`), and roles/permissions (`/admin/rbac/roles`,
//! `/admin/rbac/permissions`, `/admin/rbac/users/{id}/effective`).

pub mod client;

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::client::{ApiClientError, EffectiveAccess, VaelspireClient};

const CONSOLE_HTML: &str = include_str!("ui.html");

/// Runtime configuration for `vaelspire-api-app`.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Upstream Vaelspire base URL (e.g. `http://vaelspire:8080`).
    pub vaelspire_url: String,
    /// Optional `VAELSPIRE_AUTH_PREFIX` if Vaelspire mounts auth routes under a prefix (defaults to `""`).
    pub auth_prefix: String,
    /// `Origin` header sent on state-changing `/sign-in`, `/sign-up`, `/api-keys` requests.
    pub vaelspire_origin: String,
    /// Optional service API key used when callers do not supply their own session/key on
    /// directory/RBAC endpoints.
    pub service_api_key: Option<String>,
    /// Role name required by `/api/secret-report`.
    pub required_role: String,
    /// Optional `app_id` scope used when checking `/admin/rbac/users/{id}/effective`.
    pub required_app_id: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            vaelspire_url: "http://127.0.0.1:8080".to_owned(),
            auth_prefix: String::new(),
            vaelspire_origin: "http://localhost:8080".to_owned(),
            service_api_key: None,
            required_role: "report-reader".to_owned(),
            required_app_id: None,
        }
    }
}

impl AppConfig {
    /// Loads application settings from environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let vaelspire_url = std::env::var("VAELSPIRE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
        let auth_prefix = std::env::var("VAELSPIRE_AUTH_PREFIX").unwrap_or_default();
        let vaelspire_origin = std::env::var("VAELSPIRE_ORIGIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| vaelspire_url.clone());
        let service_api_key = std::env::var("VAELSPIRE_SERVICE_API_KEY")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let required_role = std::env::var("REQUIRED_ROLE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "report-reader".to_owned());
        let required_app_id = std::env::var("REQUIRED_APP_ID")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Self {
            vaelspire_url,
            auth_prefix,
            vaelspire_origin,
            service_api_key,
            required_role,
            required_app_id,
        }
    }
}

/// Shared Axum router state.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Typed client talking to Vaelspire.
    pub client: VaelspireClient,
    /// Required role for `/api/secret-report`.
    pub required_role: String,
    /// Optional app scope for `/api/secret-report`.
    pub required_app_id: Option<String>,
}

/// Builds the `axum::Router` wired to Vaelspire APIs.
pub fn build_router(cfg: &AppConfig) -> Router {
    let client = VaelspireClient::with_auth_prefix(
        &cfg.vaelspire_url,
        &cfg.auth_prefix,
        &cfg.vaelspire_origin,
        cfg.service_api_key.clone(),
    );
    let state = Arc::new(AppState {
        client,
        required_role: cfg.required_role.clone(),
        required_app_id: cfg.required_app_id.clone(),
    });

    Router::new()
        .route("/", get(index_html))
        .route("/healthz", get(healthz))
        .route("/api/auth/register", post(auth_register))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/api-keys", post(auth_create_api_key))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{id}", delete(delete_user))
        .route("/api/groups", get(list_groups).post(create_group))
        .route(
            "/api/groups/{group_id}/members/{user_id}",
            post(add_group_member).delete(remove_group_member),
        )
        .route(
            "/api/groups/{group_id}/roles/{role_id}",
            post(assign_role_to_group),
        )
        .route("/api/roles", get(list_roles).post(create_role))
        .route(
            "/api/permissions",
            get(list_permissions).post(create_permission),
        )
        .route(
            "/api/roles/{role_id}/permissions/{perm_id}",
            post(grant_permission_to_role),
        )
        .route(
            "/api/users/{user_id}/roles/{role_id}",
            post(assign_role_to_user),
        )
        .route("/api/users/{user_id}/access", get(get_user_access))
        .route("/api/secret-report", get(secret_report))
        .with_state(state)
}

/// Checks whether an effective access projection grants `required_role` (matching either exact
/// role name or `app_id:role_name`).
#[must_use]
pub fn has_role(access: &EffectiveAccess, required_role: &str, app_id: Option<&str>) -> bool {
    access.roles.iter().any(|held| {
        held == required_role || app_id.is_some_and(|aid| held == &format!("{aid}:{required_role}"))
    })
}

async fn index_html() -> Html<&'static str> {
    Html(CONSOLE_HTML)
}

async fn healthz(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "vaelspire_url": state.client.base_url(),
        "required_role": state.required_role,
    }))
}

#[derive(Deserialize)]
struct CredentialsInput {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct CreateApiKeyInput {
    user_id: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default = "default_expiry")]
    expires_at: String,
}

fn default_expiry() -> String {
    "2030-01-01T00:00:00Z".to_owned()
}

#[derive(Deserialize)]
struct CreateUserInput {
    #[serde(alias = "userName")]
    email: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
struct AccessQuery {
    #[serde(default)]
    app_id: Option<String>,
}

#[allow(clippy::needless_pass_by_value)]
fn map_err(err: ApiClientError) -> Response {
    (err.status, Json(json!({ "error": err.message }))).into_response()
}

async fn auth_register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CredentialsInput>,
) -> Response {
    match state
        .client
        .sign_up(&body.email, &body.password, &headers)
        .await
    {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn auth_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CredentialsInput>,
) -> Response {
    let login = match state
        .client
        .sign_in(&body.email, &body.password, &headers)
        .await
    {
        Ok(ok) => ok,
        Err(err) => return map_err(err),
    };
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "session": login.session,
            "csrf_token": login.csrf_token,
        })),
    )
        .into_response();
    for raw_cookie in login.set_cookies {
        if let Ok(hv) = HeaderValue::from_str(&raw_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    if let Ok(hv) = HeaderValue::from_str(&format!(
        "neotales.csrf={}; Path=/; SameSite=Lax",
        login.csrf_token
    )) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

async fn auth_me(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let caller = match state.client.authenticate_caller(&headers).await {
        Ok(c) => c,
        Err(err) => return map_err(err),
    };
    let access = match state
        .client
        .effective_access(&caller.user_id, state.required_app_id.as_deref(), &headers)
        .await
    {
        Ok(a) => a,
        Err(err) => return map_err(err),
    };
    (
        StatusCode::OK,
        Json(json!({
            "caller": caller,
            "access": access,
        })),
    )
        .into_response()
}

async fn auth_create_api_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateApiKeyInput>,
) -> Response {
    match state
        .client
        .create_api_key(&body.user_id, &body.scopes, &body.expires_at, &headers)
        .await
    {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn auth_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match state.client.sign_out(&headers).await {
        Ok(cookies) => {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            for raw in cookies {
                if let Ok(hv) = HeaderValue::from_str(&raw) {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
            }
            resp
        }
        Err(err) => map_err(err),
    }
}

async fn list_users(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match state
        .client
        .request_json(Method::GET, "/scim/v2/Users", None, &headers)
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_err(err),
    }
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateUserInput>,
) -> Response {
    let payload = json!({
        "userName": body.email,
        "password": body.password,
    });
    match state
        .client
        .request_json(Method::POST, "/scim/v2/Users", Some(payload), &headers)
        .await
    {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    match state
        .client
        .request_json(
            Method::DELETE,
            &format!("/scim/v2/Users/{id}"),
            None,
            &headers,
        )
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_err(err),
    }
}

async fn list_groups(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match state
        .client
        .request_json(Method::GET, "/admin/rbac/groups", None, &headers)
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_err(err),
    }
}

async fn create_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match state
        .client
        .request_json(Method::POST, "/admin/rbac/groups", Some(body), &headers)
        .await
    {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn add_group_member(
    State(state): State<Arc<AppState>>,
    Path((group_id, user_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/rbac/groups/{group_id}/members/{user_id}");
    match state
        .client
        .request_json(Method::POST, &path, None, &headers)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_err(err),
    }
}

async fn remove_group_member(
    State(state): State<Arc<AppState>>,
    Path((group_id, user_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/rbac/groups/{group_id}/members/{user_id}");
    match state
        .client
        .request_json(Method::DELETE, &path, None, &headers)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_err(err),
    }
}

async fn assign_role_to_group(
    State(state): State<Arc<AppState>>,
    Path((group_id, role_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/rbac/groups/{group_id}/roles/{role_id}");
    match state
        .client
        .request_json(Method::POST, &path, None, &headers)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_err(err),
    }
}

async fn list_roles(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match state
        .client
        .request_json(Method::GET, "/admin/rbac/roles", None, &headers)
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_err(err),
    }
}

async fn create_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match state
        .client
        .request_json(Method::POST, "/admin/rbac/roles", Some(body), &headers)
        .await
    {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn list_permissions(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match state
        .client
        .request_json(Method::GET, "/admin/rbac/permissions", None, &headers)
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(err) => map_err(err),
    }
}

async fn create_permission(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match state
        .client
        .request_json(
            Method::POST,
            "/admin/rbac/permissions",
            Some(body),
            &headers,
        )
        .await
    {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn grant_permission_to_role(
    State(state): State<Arc<AppState>>,
    Path((role_id, perm_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/rbac/roles/{role_id}/permissions/{perm_id}");
    match state
        .client
        .request_json(Method::POST, &path, None, &headers)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_err(err),
    }
}

async fn assign_role_to_user(
    State(state): State<Arc<AppState>>,
    Path((user_id, role_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/rbac/users/{user_id}/roles/{role_id}");
    match state
        .client
        .request_json(Method::POST, &path, None, &headers)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_err(err),
    }
}

async fn get_user_access(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    Query(query): Query<AccessQuery>,
    headers: HeaderMap,
) -> Response {
    match state
        .client
        .effective_access(&user_id, query.app_id.as_deref(), &headers)
        .await
    {
        Ok(access) => Json(json!(access)).into_response(),
        Err(err) => map_err(err),
    }
}

async fn secret_report(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let caller = match state.client.authenticate_caller(&headers).await {
        Ok(c) => c,
        Err(err) => return map_err(err),
    };
    let access = match state
        .client
        .effective_access(&caller.user_id, state.required_app_id.as_deref(), &headers)
        .await
    {
        Ok(a) => a,
        Err(err) => return map_err(err),
    };
    if !has_role(
        &access,
        &state.required_role,
        state.required_app_id.as_deref(),
    ) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": format!("missing required role '{}'", state.required_role),
                "user_id": caller.user_id,
                "roles": access.roles,
                "groups": access.groups,
            })),
        )
            .into_response();
    }
    Json(json!({
        "report": "Q4 Sovereign Identity Revenue Ledger",
        "authorized_by": caller.method,
        "user_id": caller.user_id,
        "tenant_id": caller.tenant_id,
        "groups": access.groups,
        "roles": access.roles,
        "permissions": access.permissions,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::{AppConfig, build_router, has_role};
    use crate::client::EffectiveAccess;

    #[test]
    fn role_check_handles_global_and_app_scoped_roles() {
        let access = EffectiveAccess {
            groups: vec!["ops".to_owned()],
            roles: vec!["finance:report-reader".to_owned()],
            permissions: vec!["reports:read".to_owned()],
        };
        assert!(has_role(&access, "report-reader", Some("finance")));
        assert!(!has_role(&access, "report-reader", None));
    }

    #[tokio::test]
    async fn api_app_enforces_roles_and_proxies_directory_calls_against_vaelspire_api() {
        let mock = Router::new()
            .route(
                "/api-keys/verify",
                get(|| async {
                    Json(json!({
                        "id": "01900000-0000-7000-8000-000000000010",
                        "tenant_id": "01900000-0000-7000-8000-000000000001",
                        "user_id": "01900000-0000-7000-8000-000000000099",
                        "prefix": "vs_",
                        "scopes": ["admin"],
                        "expires_at": 1_900_000_000_i64
                    }))
                }),
            )
            .route(
                "/admin/rbac/users/01900000-0000-7000-8000-000000000099/effective",
                get(|| async {
                    Json(json!({
                        "groups": ["analysts"],
                        "roles": ["report-reader"],
                        "permissions": ["reports:read"]
                    }))
                }),
            )
            .route(
                "/scim/v2/Users",
                get(|| async {
                    Json(json!({
                        "totalResults": 1,
                        "Resources": [{ "id": "u1", "userName": "analyst@acme.test" }]
                    }))
                }),
            );
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let mock_addr = mock_listener.local_addr().expect("mock addr");
        tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock).await;
        });

        let cfg = AppConfig {
            vaelspire_url: format!("http://{mock_addr}"),
            auth_prefix: String::new(),
            vaelspire_origin: format!("http://{mock_addr}"),
            service_api_key: Some("vs_svc_secret".to_owned()),
            required_role: "report-reader".to_owned(),
            required_app_id: None,
        };
        let app = build_router(&cfg);
        let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
        let app_addr = app_listener.local_addr().expect("app addr");
        tokio::spawn(async move {
            let _ = axum::serve(app_listener, app).await;
        });

        let http = reqwest::Client::new();
        let unauth = http
            .get(format!("http://{app_addr}/api/secret-report"))
            .send()
            .await
            .expect("unauth");
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = http
            .get(format!("http://{app_addr}/api/secret-report"))
            .header("x-api-key", "vs_user_token")
            .send()
            .await
            .expect("authed");
        assert_eq!(authed.status(), StatusCode::OK);
        let body: Value = authed.json().await.expect("report json");
        assert_eq!(body["authorized_by"], "api_key");
        assert_eq!(body["roles"][0], "report-reader");

        let users = http
            .get(format!("http://{app_addr}/api/users"))
            .send()
            .await
            .expect("users");
        assert_eq!(users.status(), StatusCode::OK);
        let users_json: Value = users.json().await.expect("users json");
        assert_eq!(users_json["totalResults"], 1);
    }
}
