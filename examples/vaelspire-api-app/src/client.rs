//! Typed HTTP client for Vaelspire's auth, SCIM directory, and RBAC APIs.

use std::fmt;

use axum::http::{HeaderMap, StatusCode};
use reqwest::header::{COOKIE, HeaderValue, ORIGIN, SET_COOKIE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Failure talking to the upstream Vaelspire API.
#[derive(Debug)]
pub struct ApiClientError {
    /// HTTP status to return to callers (502 when upstream transport fails).
    pub status: StatusCode,
    /// Diagnostic error message returned by Vaelspire or transport layer.
    pub message: String,
}

impl fmt::Display for ApiClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vaelspire api error ({}): {}", self.status, self.message)
    }
}

impl std::error::Error for ApiClientError {}

/// Upstream Vaelspire session returned by `/auth/sign-in` or `/auth/session`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPayload {
    /// Authenticated user UUID.
    pub user_id: String,
    /// Authenticated tenant UUID.
    pub tenant_id: String,
    /// Session expiry Unix timestamp (seconds).
    pub expires_at: i64,
}

/// Verified API key metadata returned by `/auth/api-keys/verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyPayload {
    /// API key identifier.
    pub id: String,
    /// Owning tenant UUID.
    pub tenant_id: String,
    /// Owning user UUID.
    pub user_id: String,
    /// Key prefix.
    pub prefix: String,
    /// Key scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Key expiry Unix timestamp (seconds).
    pub expires_at: i64,
}

/// Authenticated caller resolved via session cookie or API key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedCaller {
    /// Resolved user UUID.
    pub user_id: String,
    /// Resolved tenant UUID.
    pub tenant_id: String,
    /// Authentication method (`"session"` or `"api_key"`).
    pub method: String,
}

/// Response from login containing session info and upstream `Set-Cookie` headers.
#[derive(Debug, Clone)]
pub struct LoginResponse {
    /// Session details returned by Vaelspire.
    pub session: SessionPayload,
    /// Raw `Set-Cookie` headers emitted by Vaelspire (e.g. `neotales.session=...`).
    pub set_cookies: Vec<String>,
    /// Anti-CSRF double-submit cookie value used for login.
    pub csrf_token: String,
}

/// Effective RBAC projection returned by `/admin/rbac/users/{user_id}/effective`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectiveAccess {
    /// Group names the user belongs to.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Direct + group-inherited role names (`app_id:role` when app-scoped).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Permissions granted to the effective roles.
    #[serde(default)]
    pub permissions: Vec<String>,
}

/// Async HTTP client wrapping Vaelspire REST/SCIM endpoints.
#[derive(Clone)]
pub struct VaelspireClient {
    base_url: String,
    auth_prefix: String,
    origin: String,
    service_api_key: Option<String>,
    http: reqwest::Client,
}

impl fmt::Debug for VaelspireClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelspireClient")
            .field("base_url", &self.base_url)
            .field("auth_prefix", &self.auth_prefix)
            .field("origin", &self.origin)
            .field("has_service_api_key", &self.service_api_key.is_some())
            .finish_non_exhaustive()
    }
}

impl VaelspireClient {
    /// Creates a new Vaelspire HTTP client pointing at `base_url`.
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        origin: impl Into<String>,
        service_api_key: Option<String>,
    ) -> Self {
        Self::with_auth_prefix(base_url, "", origin, service_api_key)
    }

    /// Creates a new Vaelspire HTTP client with a relocated auth mount prefix (e.g. `"/auth"` or `""`).
    #[must_use]
    pub fn with_auth_prefix(
        base_url: impl Into<String>,
        auth_prefix: impl Into<String>,
        origin: impl Into<String>,
        service_api_key: Option<String>,
    ) -> Self {
        let pref = auth_prefix.into();
        let trimmed = pref.trim().trim_matches('/');
        let norm_prefix = if trimmed.is_empty() {
            String::new()
        } else {
            format!("/{trimmed}")
        };
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            auth_prefix: norm_prefix,
            origin: origin.into(),
            service_api_key,
            http: reqwest::Client::new(),
        }
    }

    /// Configured Vaelspire base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        let p = path.trim_start_matches('/');
        format!("{}/{p}", self.base_url)
    }

    fn auth_url(&self, path: &str) -> String {
        let p = path.trim_start_matches('/');
        format!("{}{}/{p}", self.base_url, self.auth_prefix)
    }

    /// Obtains an anti-CSRF token from `GET /auth/session` (or reuses an existing `neotales.csrf`
    /// cookie if provided).
    ///
    /// # Errors
    /// Returns [`ApiClientError`] if Vaelspire is unreachable.
    pub async fn fetch_csrf_token(
        &self,
        caller_headers: &HeaderMap,
    ) -> Result<String, ApiClientError> {
        if let Some(tok) = extract_cookie(caller_headers, "neotales.csrf") {
            return Ok(tok.to_owned());
        }
        let resp = self
            .http
            .get(self.auth_url("/session"))
            .send()
            .await
            .map_err(|e| ApiClientError {
                status: StatusCode::BAD_GATEWAY,
                message: format!("failed to contact vaelspire /auth/session: {e}"),
            })?;
        for hv in resp.headers().get_all(SET_COOKIE) {
            if let Ok(raw) = hv.to_str()
                && let Some(val) = parse_set_cookie_value(raw, "neotales.csrf")
            {
                return Ok(val);
            }
        }
        Ok("vaelspire-api-app-csrf".to_owned())
    }

    /// Registers a new user via `POST /auth/sign-up`.
    ///
    /// # Errors
    /// Returns [`ApiClientError`] on validation or upstream error.
    pub async fn sign_up(
        &self,
        email: &str,
        password: &str,
        caller_headers: &HeaderMap,
    ) -> Result<Value, ApiClientError> {
        let csrf = self.fetch_csrf_token(caller_headers).await?;
        let cookie_hdr = build_csrf_cookie_header(caller_headers, &csrf);
        let resp = self
            .http
            .post(self.auth_url("/sign-up"))
            .header(ORIGIN, &self.origin)
            .header("x-csrf-token", &csrf)
            .header(COOKIE, cookie_hdr)
            .json(&json!({ "email": email, "password": password }))
            .send()
            .await
            .map_err(|e| transport_err(&e))?;
        decode_json_response(resp).await
    }

    /// Signs in a user via `POST /auth/sign-in`, returning the session and `Set-Cookie` headers.
    ///
    /// # Errors
    /// Returns [`ApiClientError`] if credentials are invalid or Vaelspire fails.
    pub async fn sign_in(
        &self,
        email: &str,
        password: &str,
        caller_headers: &HeaderMap,
    ) -> Result<LoginResponse, ApiClientError> {
        let csrf = self.fetch_csrf_token(caller_headers).await?;
        let cookie_hdr = build_csrf_cookie_header(caller_headers, &csrf);
        let resp = self
            .http
            .post(self.auth_url("/sign-in"))
            .header(ORIGIN, &self.origin)
            .header("x-csrf-token", &csrf)
            .header(COOKIE, cookie_hdr)
            .json(&json!({ "email": email, "password": password }))
            .send()
            .await
            .map_err(|e| transport_err(&e))?;
        let set_cookies = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect();
        let val = decode_json_response(resp).await?;
        let session: SessionPayload = serde_json::from_value(val).map_err(|e| ApiClientError {
            status: StatusCode::BAD_GATEWAY,
            message: format!("invalid session JSON from vaelspire: {e}"),
        })?;
        Ok(LoginResponse {
            session,
            set_cookies,
            csrf_token: csrf,
        })
    }

    /// Resolves the active caller identity using session cookie (`/auth/session`) or API key
    /// (`/auth/api-keys/verify`).
    ///
    /// # Errors
    /// Returns [`ApiClientError`] (`401 Unauthorized` when missing or rejected).
    pub async fn authenticate_caller(
        &self,
        caller_headers: &HeaderMap,
    ) -> Result<AuthenticatedCaller, ApiClientError> {
        if let Some(cookie) = caller_headers.get("cookie").and_then(|v| v.to_str().ok())
            && extract_cookie(caller_headers, "neotales.session").is_some()
        {
            let resp = self
                .http
                .get(self.auth_url("/session"))
                .header(COOKIE, cookie)
                .send()
                .await
                .map_err(|e| transport_err(&e))?;
            let val = decode_json_response(resp).await?;
            let sess: SessionPayload = serde_json::from_value(val).map_err(|e| ApiClientError {
                status: StatusCode::UNAUTHORIZED,
                message: format!("unauthenticated session: {e}"),
            })?;
            return Ok(AuthenticatedCaller {
                user_id: sess.user_id,
                tenant_id: sess.tenant_id,
                method: "session".to_owned(),
            });
        }

        if let Some(api_key) = extract_api_key(caller_headers) {
            let resp = self
                .http
                .get(self.auth_url("/api-keys/verify"))
                .header("x-api-key", api_key)
                .send()
                .await
                .map_err(|e| transport_err(&e))?;
            let val = decode_json_response(resp).await?;
            let key: ApiKeyPayload = serde_json::from_value(val).map_err(|e| ApiClientError {
                status: StatusCode::UNAUTHORIZED,
                message: format!("invalid api key: {e}"),
            })?;
            return Ok(AuthenticatedCaller {
                user_id: key.user_id,
                tenant_id: key.tenant_id,
                method: "api_key".to_owned(),
            });
        }

        Err(ApiClientError {
            status: StatusCode::UNAUTHORIZED,
            message: "missing session cookie or API key".to_owned(),
        })
    }

    /// Mints a new API key via `POST /auth/api-keys`.
    ///
    /// # Errors
    /// Returns [`ApiClientError`] on upstream failure.
    pub async fn create_api_key(
        &self,
        user_id: &str,
        scopes: &[String],
        expires_at: &str,
        caller_headers: &HeaderMap,
    ) -> Result<Value, ApiClientError> {
        let csrf = self.fetch_csrf_token(caller_headers).await?;
        let cookie_hdr = build_csrf_cookie_header(caller_headers, &csrf);
        let resp = self
            .http
            .post(self.auth_url("/api-keys"))
            .header(ORIGIN, &self.origin)
            .header("x-csrf-token", &csrf)
            .header(COOKIE, cookie_hdr)
            .json(&json!({
                "user_id": user_id,
                "scopes": scopes,
                "expires_at": expires_at,
            }))
            .send()
            .await
            .map_err(|e| transport_err(&e))?;
        decode_json_response(resp).await
    }

    /// Signs out a session via `POST /auth/sign-out`.
    ///
    /// # Errors
    /// Returns [`ApiClientError`] on upstream failure.
    pub async fn sign_out(
        &self,
        caller_headers: &HeaderMap,
    ) -> Result<Vec<String>, ApiClientError> {
        let csrf = self.fetch_csrf_token(caller_headers).await?;
        let cookie_hdr = build_csrf_cookie_header(caller_headers, &csrf);
        let resp = self
            .http
            .post(self.auth_url("/sign-out"))
            .header(ORIGIN, &self.origin)
            .header("x-csrf-token", &csrf)
            .header(COOKIE, cookie_hdr)
            .send()
            .await
            .map_err(|e| transport_err(&e))?;
        let set_cookies = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect();
        if !resp.status().is_success() {
            return Err(decode_err(resp).await);
        }
        Ok(set_cookies)
    }

    /// Forwards an authenticated JSON request to Vaelspire (using caller's session/API key, or
    /// falling back to the configured `VAELSPIRE_SERVICE_API_KEY`).
    ///
    /// # Errors
    /// Returns [`ApiClientError`] on upstream HTTP error or transport failure.
    pub async fn request_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        caller_headers: &HeaderMap,
    ) -> Result<Value, ApiClientError> {
        let mut req = self.http.request(method, self.url(path));
        req = self.apply_auth_headers(req, caller_headers);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.map_err(|e| transport_err(&e))?;
        if resp.status() == StatusCode::NO_CONTENT {
            return Ok(json!({ "ok": true }));
        }
        decode_json_response(resp).await
    }

    /// Resolves effective groups, roles, and permissions for `user_id` (optionally scoped to `app_id`).
    ///
    /// # Errors
    /// Returns [`ApiClientError`] when Vaelspire rejects the query.
    pub async fn effective_access(
        &self,
        user_id: &str,
        app_id: Option<&str>,
        caller_headers: &HeaderMap,
    ) -> Result<EffectiveAccess, ApiClientError> {
        let mut path = format!("/admin/rbac/users/{user_id}/effective");
        if let Some(app) = app_id.filter(|s| !s.trim().is_empty()) {
            path.push_str("?app_id=");
            path.push_str(app.trim());
        }
        let val = self
            .request_json(reqwest::Method::GET, &path, None, caller_headers)
            .await?;
        serde_json::from_value(val).map_err(|e| ApiClientError {
            status: StatusCode::BAD_GATEWAY,
            message: format!("invalid effective access JSON: {e}"),
        })
    }

    fn apply_auth_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        caller_headers: &HeaderMap,
    ) -> reqwest::RequestBuilder {
        let mut forwarded_auth = false;
        if let Some(cookie) = caller_headers.get("cookie").and_then(|v| v.to_str().ok())
            && !cookie.is_empty()
        {
            req = req.header(COOKIE, cookie);
            if extract_cookie(caller_headers, "neotales.session").is_some() {
                forwarded_auth = true;
            }
        }
        if let Some(key) = extract_api_key(caller_headers) {
            req = req.header("x-api-key", key);
            forwarded_auth = true;
        }
        if !forwarded_auth
            && let Some(ref svc_key) = self.service_api_key
            && let Ok(hv) = HeaderValue::from_str(svc_key)
        {
            req = req.header("x-api-key", hv);
        }
        req
    }
}

fn transport_err(err: &reqwest::Error) -> ApiClientError {
    ApiClientError {
        status: StatusCode::BAD_GATEWAY,
        message: format!("vaelspire transport error: {err}"),
    }
}

async fn decode_err(resp: reqwest::Response) -> ApiClientError {
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = resp.text().await.unwrap_or_default();
    let message = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .or_else(|| v.get("detail"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| {
            if body.is_empty() {
                format!("HTTP {status}")
            } else {
                body
            }
        });
    ApiClientError { status, message }
}

async fn decode_json_response(resp: reqwest::Response) -> Result<Value, ApiClientError> {
    if !resp.status().is_success() {
        return Err(decode_err(resp).await);
    }
    resp.json::<Value>().await.map_err(|e| ApiClientError {
        status: StatusCode::BAD_GATEWAY,
        message: format!("invalid JSON from vaelspire: {e}"),
    })
}

fn extract_api_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(raw) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let t = raw.trim();
        if !t.is_empty() {
            return Some(t);
        }
    }
    let auth = headers.get("authorization")?.to_str().ok()?.trim();
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    for raw in headers.get_all("cookie") {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == cookie_name
                && !v.trim().is_empty()
            {
                return Some(v.trim());
            }
        }
    }
    None
}

fn parse_set_cookie_value(raw: &str, name: &str) -> Option<String> {
    let first = raw.split(';').next()?.trim();
    let (k, v) = first.split_once('=')?;
    (k.trim() == name && !v.trim().is_empty()).then(|| v.trim().to_owned())
}

fn build_csrf_cookie_header(caller_headers: &HeaderMap, csrf: &str) -> String {
    let existing = caller_headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    if existing.is_empty() {
        format!("neotales.csrf={csrf}")
    } else if extract_cookie(caller_headers, "neotales.csrf").is_some() {
        existing.to_owned()
    } else {
        format!("{existing}; neotales.csrf={csrf}")
    }
}
