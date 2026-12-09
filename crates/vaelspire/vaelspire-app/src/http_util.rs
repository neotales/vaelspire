//! Shared HTTP request parsing, authentication extraction, and user directory helpers.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use laravel::axum::Json;
use laravel::axum::body::to_bytes;
use laravel::axum::http::{HeaderMap, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use serde::de::DeserializeOwned;
use serde_json::{Value as JsonValue, json};
use vaelx_auth_core::Id;
use vaelx_laravel_auth::{VaelAuth, VaelUser, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::metrics::ForwardAuthMethod;
use crate::rbac::has_effective_role;
use crate::state::VaelspireState;

pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;
pub(crate) const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 15;

pub(crate) fn ok_json(value: JsonValue) -> Response {
    Response::from_http((StatusCode::OK, Json(value)).into_response())
}

pub(crate) fn created_json(value: JsonValue) -> Response {
    Response::from_http((StatusCode::CREATED, Json(value)).into_response())
}

pub(crate) fn no_content() -> Response {
    Response::from_http(StatusCode::NO_CONTENT.into_response())
}

pub(crate) fn fail(status: StatusCode, message: &str) -> Response {
    Response::from_http((status, Json(json!({ "error": message }))).into_response())
}

pub(crate) async fn read_body_bytes(request: Request) -> Result<Vec<u8>, Response> {
    read_body_bytes_with_limit(request, MAX_BODY_BYTES, DEFAULT_BODY_READ_TIMEOUT_SECS).await
}

pub(crate) async fn read_body_bytes_with_limit(
    request: Request,
    max_bytes: usize,
    timeout_secs: u64,
) -> Result<Vec<u8>, Response> {
    let body = request.into_http().into_body();
    let fut = to_bytes(body, max_bytes);
    let res = if timeout_secs > 0 {
        tokio::time::timeout(Duration::from_secs(timeout_secs), fut)
            .await
            .map_err(|_| fail(StatusCode::REQUEST_TIMEOUT, "request body read timed out"))?
    } else {
        fut.await
    };
    res.map(|b| b.to_vec()).map_err(|err| {
        let mut is_len = false;
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
        while let Some(e) = cur {
            if e.to_string().to_ascii_lowercase().contains("length limit") {
                is_len = true;
                break;
            }
            cur = e.source();
        }
        if is_len {
            fail(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
        } else {
            fail(StatusCode::BAD_REQUEST, "invalid request body")
        }
    })
}

fn is_json_content_type(ct: &str) -> bool {
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime == "application/json" || (mime.starts_with("application/") && mime.ends_with("+json"))
}

pub(crate) async fn parse_json_body<T: DeserializeOwned>(request: Request) -> Result<T, Response> {
    if let Some(ct) = request.header(header::CONTENT_TYPE)
        && !is_json_content_type(ct)
    {
        return Err(fail(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    let bytes = read_body_bytes(request).await?;
    serde_json::from_slice(&bytes)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid JSON payload"))
}

pub(crate) async fn parse_form_or_json<T: DeserializeOwned>(
    request: Request,
) -> Result<T, Response> {
    let is_form = request
        .header(header::CONTENT_TYPE)
        .is_some_and(|v| v.contains("application/x-www-form-urlencoded"));
    let bytes = read_body_bytes(request).await?;
    if is_form {
        let pairs: BTreeMap<String, String> =
            url::form_urlencoded::parse(&bytes).into_owned().collect();
        let obj = serde_json::to_value(pairs)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid form payload"))?;
        serde_json::from_value(obj)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid form payload"))
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request payload"))
    }
}

pub(crate) fn query_params(request: &Request) -> BTreeMap<String, String> {
    request.uri().query().map_or_default(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .into_owned()
            .collect()
    })
}

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = rest.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

pub(crate) fn extract_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let trimmed = pair.trim();
            if let Some((name, value)) = trimmed.split_once('=')
                && name.trim() == cookie_name
                && !value.is_empty()
            {
                return Some(value.trim());
            }
        }
    }
    None
}

pub(crate) fn extract_api_key_header(headers: &HeaderMap) -> Option<&str> {
    if let Some(bearer) = extract_bearer_token(headers) {
        return Some(bearer);
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) async fn resolve_headers_auth(
    auth: &VaelAuth,
    headers: &HeaderMap,
) -> Result<VaelAuth, Response> {
    auth.resolve_for_headers(headers).await.map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        )
    })
}

pub(crate) async fn resolve_request_auth(
    auth: &VaelAuth,
    request: &Request,
) -> Result<VaelAuth, Response> {
    resolve_headers_auth(auth, request.headers()).await
}

pub(crate) async fn authenticate_request(
    auth: &VaelAuth,
    request: &Request,
) -> Option<(VaelUser, ForwardAuthMethod)> {
    let scoped = auth.resolve_for_headers(request.headers()).await.ok()?;
    authenticate_scoped_headers(&scoped, request.headers()).await
}

pub(crate) fn looks_like_compact_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
    )
}

pub(crate) async fn authenticate_scoped_headers(
    scoped: &VaelAuth,
    headers: &HeaderMap,
) -> Option<(VaelUser, ForwardAuthMethod)> {
    if let Some(cookie) = extract_cookie(headers, scoped.session_cookie_name())
        && let Ok(Some(user)) = scoped.authenticate_session_cookie(cookie).await
    {
        return Some((user, ForwardAuthMethod::Session));
    }
    if let Some(raw_key) = extract_api_key_header(headers)
        && !looks_like_compact_jwt(raw_key)
        && let Ok(Some(user)) = scoped.authenticate_api_key(raw_key).await
    {
        return Some((user, ForwardAuthMethod::ApiKey));
    }
    None
}

pub(crate) async fn user_is_admin(
    auth: &VaelAuth,
    pool: Option<&dyn Pool>,
    user: &VaelUser,
) -> bool {
    if user.has_scope("admin") || user.has_scope("admin:*") {
        return true;
    }
    if auth.has_role(user.id, "admin").await.unwrap_or(false) {
        return true;
    }
    if let Some(p) = pool
        && has_effective_role(p, auth.tenant_id(), user.id, "admin")
            .await
            .unwrap_or(false)
    {
        return true;
    }
    false
}

pub(crate) async fn require_user(
    auth: &VaelAuth,
    request: &Request,
) -> Result<(VaelAuth, VaelUser), Response> {
    let scoped = resolve_request_auth(auth, request).await?;
    let Some((user, _)) = authenticate_scoped_headers(&scoped, request.headers()).await else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    Ok((scoped, user))
}

pub(crate) async fn require_admin(
    auth: &VaelAuth,
    pool: Option<&dyn Pool>,
    request: &Request,
) -> Result<(VaelAuth, VaelUser), Response> {
    let (scoped, user) = require_user(auth, request).await?;
    if user_is_admin(&scoped, pool, &user).await {
        Ok((scoped, user))
    } else {
        Err(fail(
            StatusCode::FORBIDDEN,
            "forbidden: admin role or scope required",
        ))
    }
}

pub(crate) async fn require_admin_or_scope(
    auth: &VaelAuth,
    pool: Option<&dyn Pool>,
    request: &Request,
    allowed_scopes: &[&str],
) -> Result<(VaelAuth, VaelUser), Response> {
    let (scoped, user) = require_user(auth, request).await?;
    if allowed_scopes.iter().any(|s| user.has_scope(s)) || user_is_admin(&scoped, pool, &user).await
    {
        Ok((scoped, user))
    } else {
        Err(fail(
            StatusCode::FORBIDDEN,
            "forbidden: insufficient role or scope",
        ))
    }
}

pub(crate) fn parse_basic_auth(header_val: Option<&str>) -> Option<(String, String)> {
    let encoded = header_val?.strip_prefix("Basic ")?;
    let bytes = B64.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((id.to_owned(), secret.to_owned()))
}

pub(crate) async fn resolve_user_email(dbapi: &DbapiManager, user_id: Id) -> Option<String> {
    let pool = dbapi.default_pool().ok()?;
    VaelUserModel::find_by_id(&*pool, user_id)
        .await
        .ok()
        .flatten()
        .map(|u| u.email)
}

pub(crate) fn default_rp_id(state: &VaelspireState) -> String {
    if let Some(rp) = &state.config.rp_id {
        return rp.clone();
    }
    state
        .config
        .issuer_url
        .split("://")
        .nth(1)
        .unwrap_or("localhost")
        .split(['/', ':'])
        .next()
        .unwrap_or("localhost")
        .to_owned()
}
