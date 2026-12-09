//! Authentik-style protected sites registry (`vs_proxy_app`), enhanced `/forward-auth`
//! policy engine, safe redirect checker, and embedded reverse-proxy outpost (`/outpost/{slug}`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use laravel::axum::body::Body;
use laravel::axum::extract::ConnectInfo;
use laravel::axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use serde_json::json;
use vaelx_auth_core::privacy::format_email_for_log;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

use crate::agent_oauth::{
    DpopVerifyError, extract_auth_token, protected_resource_metadata_url, proxy_allowed_htus,
    verify_agent_jwt_active, verify_agent_request_dpop,
};
use crate::alerts::notify_anomaly_with_metrics;
use crate::bots::{AccountKind, load_user_account_meta};
use crate::config::{VaelspireBootstrapConfig, join_route_path, normalize_prefix};
use crate::ext_store::{
    decode_id_cell, exec, fetch_all, i64_param, id_param, opt_text_param, text_param,
};
use crate::http_util::{
    authenticate_scoped_headers, created_json, extract_bearer_token, fail, no_content, ok_json,
    parse_json_body, query_params, require_admin, resolve_headers_auth, resolve_user_email,
};
use crate::metrics::ForwardAuthMethod;
use crate::rbac::{EffectiveAccess, resolve_effective_access};
use crate::security::{IpCidr, extract_client_ip, validate_return_url};
use crate::state::VaelspireState;

const MAX_OUTPOST_BODY_BYTES: usize = 16 * 1024 * 1024;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_DNS_CACHE_ENTRIES: usize = 256;

/// Authentik-style protected application / proxy provider definition persisted in `vs_proxy_app`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyApp {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Unique URL slug used for `/outpost/{slug}`.
    pub slug: String,
    /// Human-readable application name (e.g. `"Grafana"`).
    pub name: String,
    /// Downstream host protected by `/forward-auth` (e.g. `"grafana.acme.test"`).
    pub external_host: String,
    /// Protected URL path prefix on `external_host` (defaults to `"/"`).
    pub path_prefix: String,
    /// Optional RBAC `app_id` used when projecting & checking roles/permissions.
    pub app_id: Option<String>,
    /// Roles required to access this application (`OR` semantics; empty = any authenticated user).
    pub required_roles: Vec<String>,
    /// Groups required to access this application (`OR` semantics; empty = any group).
    pub required_groups: Vec<String>,
    /// Path prefixes bypassing authentication (e.g. `["/healthz", "/public/"]`).
    pub skip_paths: Vec<String>,
    /// Upstream backend URL for `/outpost/{slug}` embedded reverse proxy (empty = forward-auth only).
    pub upstream_url: String,
    /// Whether this protected application policy is active.
    pub enabled: bool,
    /// Whether bot/agent principals (`X-Vaelspire-Is-Bot: true`) are allowed access (default `true`).
    #[serde(default = "default_true")]
    pub allow_bots: bool,
}

/// Lists all registered `ProxyApp` entries for `tenant_id`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database failure.
pub async fn list_proxy_apps_for_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
) -> Result<Vec<ProxyApp>, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let rows = fetch_all(
        pool,
        "SELECT id, slug, name, external_host, path_prefix, app_id, \
         required_roles_json, required_groups_json, skip_paths_json, upstream_url, enabled, allow_bots \
         FROM vs_proxy_app WHERE tenant_id = ? ORDER BY name ASC",
        &[tid],
    )
    .await?;
    Ok(rows.iter().filter_map(row_to_proxy_app).collect())
}

fn row_to_proxy_app(row: &neotales_dbapi::Row) -> Option<ProxyApp> {
    let id = decode_id_cell(row, "id").ok()?.to_string();
    Some(ProxyApp {
        id,
        slug: row.read("slug").unwrap_or_default(),
        name: row.read("name").unwrap_or_default(),
        external_host: row.read("external_host").unwrap_or_default(),
        path_prefix: row.read("path_prefix").unwrap_or_else(|_| "/".to_owned()),
        app_id: row.read::<String>("app_id").ok().filter(|s| !s.is_empty()),
        required_roles: serde_json::from_str(
            &row.read::<String>("required_roles_json")
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        required_groups: serde_json::from_str(
            &row.read::<String>("required_groups_json")
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        skip_paths: serde_json::from_str(
            &row.read::<String>("skip_paths_json").unwrap_or_default(),
        )
        .unwrap_or_default(),
        upstream_url: row.read("upstream_url").unwrap_or_default(),
        enabled: row.read::<i64>("enabled").unwrap_or(1) != 0,
        allow_bots: row.read::<i64>("allow_bots").unwrap_or(1) != 0,
    })
}

/// Normalizes a URI path component against dot-segment, encoded-slash, backslash, and NUL smuggling.
pub(crate) fn normalize_request_path(raw: &str) -> Result<String, &'static str> {
    let path_part = raw.split(['?', '#']).next().unwrap_or("/");
    if path_part.contains('\\') || path_part.contains('\0') {
        return Err("invalid path separator or NUL byte");
    }
    let bytes = path_part.as_bytes();
    let mut decoded = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent encoding");
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err("invalid percent hex digits");
            };
            let byte = u8::try_from((hi << 4) | lo).map_err(|_| "invalid percent byte")?;
            if byte == 0 || byte == b'\\' || byte == b'/' {
                return Err("encoded slash, backslash, or NUL in path");
            }
            if byte < 0x20 || byte == 0x7f {
                return Err("control character in path");
            }
            // Decode dots and unreserved ASCII for canonical segment resolution while leaving
            // valid non-dot escapes harmlessly readable via byte decoding below.
            if byte == b'.' {
                decoded.push('.');
            } else if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~') {
                decoded.push(byte as char);
            } else {
                decoded.push('%');
                decoded.push(bytes[i + 1] as char);
                decoded.push(bytes[i + 2] as char);
            }
            i += 3;
        } else {
            let b = bytes[i];
            if b < 0x20 || b == 0x7f {
                return Err("control character in path");
            }
            decoded.push(b as char);
            i += 1;
        }
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err("path traversal outside root");
                }
            }
            s => segments.push(s),
        }
    }
    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p = if path.is_empty() { "/" } else { path };
    let pref = prefix.trim();
    if pref.is_empty() || pref == "/" {
        return true;
    }
    let norm = pref.trim_end_matches('/');
    p == norm || p.starts_with(&format!("{norm}/"))
}

fn match_proxy_app<'a>(
    apps: &'a [ProxyApp],
    forwarded_host: Option<&str>,
    forwarded_uri: &str,
) -> Option<&'a ProxyApp> {
    let host = forwarded_host?
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    apps.iter()
        .filter(|a| {
            a.enabled
                && !a.external_host.trim().is_empty()
                && a.external_host
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case(&host)
                && path_matches_prefix(forwarded_uri, &a.path_prefix)
        })
        .max_by_key(|a| a.path_prefix.len())
}

fn has_required_access(app: &ProxyApp, access: &EffectiveAccess) -> bool {
    let roles_ok = app.required_roles.is_empty()
        || app.required_roles.iter().any(|req| {
            access.roles.iter().any(|held| {
                held == req
                    || app
                        .app_id
                        .as_deref()
                        .is_some_and(|aid| held == &format!("{aid}:{req}"))
            })
        });
    let groups_ok = app.required_groups.is_empty()
        || app
            .required_groups
            .iter()
            .any(|req| access.groups.iter().any(|held| held == req));
    roles_ok && groups_ok
}

fn build_forwarded_next_url(headers: &HeaderMap) -> Option<String> {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| *s == "http" || *s == "https")
        .unwrap_or("https");
    let uri = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| s.starts_with('/'))
        .unwrap_or("/");
    Some(format!("{proto}://{host}{uri}"))
}

fn build_www_authenticate_header(
    state: &VaelspireState,
    invalid_token: bool,
    dpop_nonce: Option<&str>,
) -> HeaderValue {
    let prm_url = protected_resource_metadata_url(state);
    let rendered = if dpop_nonce.is_some() {
        format!("DPoP error=\"use_dpop_nonce\", resource_metadata=\"{prm_url}\"")
    } else if invalid_token {
        format!("Bearer resource_metadata=\"{prm_url}\", error=\"invalid_token\"")
    } else {
        format!("Bearer resource_metadata=\"{prm_url}\"")
    };
    HeaderValue::from_str(&rendered).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "Bearer resource_metadata=\"/.well-known/oauth-protected-resource\"",
        )
    })
}

fn unauthorized_with_challenge(
    state: &VaelspireState,
    invalid_token: bool,
    dpop_nonce: Option<&str>,
) -> Response {
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp_headers.insert(
        header::WWW_AUTHENTICATE,
        build_www_authenticate_header(state, invalid_token, dpop_nonce),
    );
    if let Some(nonce) = dpop_nonce
        && let Ok(nv) = HeaderValue::from_str(nonce)
        && let Ok(hn) = HeaderName::from_bytes(b"dpop-nonce")
    {
        resp_headers.insert(hn, nv);
    }
    let body = if dpop_nonce.is_some() {
        json!({
            "error": "use_dpop_nonce",
            "error_description": "DPoP proof requires a fresh server nonce",
        })
    } else {
        json!({ "error": "unauthorized" })
    };
    Response::from_http(
        (
            StatusCode::UNAUTHORIZED,
            resp_headers,
            laravel::axum::Json(body),
        )
            .into_response(),
    )
}

fn deny_or_redirect(
    state: &VaelspireState,
    headers: &HeaderMap,
    matched_app: Option<&ProxyApp>,
    deny_method: ForwardAuthMethod,
) -> Response {
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));

    let login_base = state.config.forward_auth_login_url.clone().or_else(|| {
        (matched_app.is_some() && wants_html).then(|| {
            let ui_prefix = normalize_prefix(&state.config.routes.ui_prefix);
            let base = if ui_prefix.is_empty() {
                "/ui".to_owned()
            } else {
                ui_prefix
            };
            format!(
                "{}{base}/login",
                state.config.issuer_url.trim_end_matches('/')
            )
        })
    });

    if let Some(base_url) = login_base {
        let mut final_loc = base_url;
        if let Some(next_url) = build_forwarded_next_url(headers) {
            let sep = if final_loc.contains('?') { '&' } else { '?' };
            let enc: String = url::form_urlencoded::byte_serialize(next_url.as_bytes()).collect();
            let _ = write!(final_loc, "{sep}next={enc}");
        }
        if let Ok(hv) = HeaderValue::from_str(&final_loc) {
            return Response::from_http(
                (
                    StatusCode::FOUND,
                    [
                        (header::LOCATION, hv),
                        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    ],
                )
                    .into_response(),
            );
        }
    }

    let invalid_tok = matches!(deny_method, ForwardAuthMethod::ApiKey)
        || extract_auth_token(headers).is_some()
        || extract_bearer_token(headers).is_some();
    unauthorized_with_challenge(state, invalid_tok, None)
}

const IDENTITY_HEADER_NAMES: [&str; 19] = [
    "x-vaelspire-user-id",
    "x-auth-user",
    "x-vaelspire-tenant-id",
    "x-auth-tenant",
    "x-vaelspire-auth-method",
    "x-auth-method",
    "x-vaelspire-email",
    "x-vaelspire-roles",
    "x-vaelspire-groups",
    "x-vaelspire-permissions",
    "x-vaelspire-session-id",
    "x-vaelspire-api-key-id",
    "x-vaelspire-account-kind",
    "x-auth-account-kind",
    "x-vaelspire-is-bot",
    "x-auth-is-bot",
    "x-vaelspire-actor",
    "x-vaelspire-agent-session",
    "x-vaelspire-token-binding",
];

fn init_clean_identity_headers(method: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for name in IDENTITY_HEADER_NAMES {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(""));
    }
    insert_header(&mut headers, "x-vaelspire-auth-method", method);
    insert_header(&mut headers, "x-auth-method", method);
    headers
}

fn build_identity_headers(ident: &VerifiedIdentity) -> HeaderMap {
    let mut headers = init_clean_identity_headers(ident.method);
    insert_header(&mut headers, "x-vaelspire-user-id", &ident.subject);
    insert_header(&mut headers, "x-auth-user", &ident.subject);
    insert_header(
        &mut headers,
        "x-vaelspire-tenant-id",
        &ident.tenant_id.to_string(),
    );
    insert_header(&mut headers, "x-auth-tenant", &ident.tenant_id.to_string());
    if let Some(addr) = ident.email.as_deref() {
        insert_header(&mut headers, "x-vaelspire-email", addr);
    }
    if let Some((hdr_name, val)) = ident.credential_header.as_ref() {
        insert_header(&mut headers, hdr_name, val);
    }
    insert_header(
        &mut headers,
        "x-vaelspire-account-kind",
        &ident.account_kind,
    );
    insert_header(&mut headers, "x-auth-account-kind", &ident.account_kind);
    let is_bot_str = if ident.is_bot { "true" } else { "false" };
    insert_header(&mut headers, "x-vaelspire-is-bot", is_bot_str);
    insert_header(&mut headers, "x-auth-is-bot", is_bot_str);
    if let Some(actor) = ident.actor.as_deref() {
        insert_header(&mut headers, "x-vaelspire-actor", actor);
    }
    if let Some(sess_id) = ident.agent_session_id.as_deref() {
        insert_header(&mut headers, "x-vaelspire-agent-session", sess_id);
    }
    if let Some(binding) = ident.token_binding.as_deref() {
        insert_header(&mut headers, "x-vaelspire-token-binding", binding);
    }
    if let Some(acc) = ident.access.as_ref() {
        if !acc.roles.is_empty() {
            insert_header(&mut headers, "x-vaelspire-roles", &acc.roles.join(","));
        }
        if !acc.groups.is_empty() {
            insert_header(&mut headers, "x-vaelspire-groups", &acc.groups.join(","));
        }
        if !acc.permissions.is_empty() {
            insert_header(
                &mut headers,
                "x-vaelspire-permissions",
                &acc.permissions.join(","),
            );
        }
    }
    headers
}

fn insert_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), val);
    }
}

struct VerifiedIdentity {
    subject: String,
    tenant_id: Id,
    email: Option<String>,
    method: &'static str,
    credential_header: Option<(&'static str, String)>,
    access: Option<EffectiveAccess>,
    account_kind: String,
    is_bot: bool,
    actor: Option<String>,
    agent_session_id: Option<String>,
    token_binding: Option<String>,
}

enum ProxyAuthOutcome {
    Authenticated(Box<VerifiedIdentity>),
    Unauthenticated(ForwardAuthMethod),
    DpopNonceRequired(String),
    BackendError(&'static str),
}

fn check_and_record_session_anomaly(
    state: &VaelspireState,
    user_id: Id,
    email: Option<&str>,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let ip = extract_client_ip(
        peer_ip,
        headers,
        state.config.ip_source,
        &state.config.trusted_proxies,
    )
    .map(|addr| addr.to_string());
    if let Some(kind) = state.anomaly.record_success(user_id, ip.as_deref(), ua) {
        state.metrics.record_anomaly(kind);
        notify_anomaly_with_metrics(
            state.alerts.as_ref(),
            Some(&state.metrics),
            kind,
            Some(user_id),
            email,
            ip.as_deref(),
            state.config.pii_log_mode,
            state.config.audit_ip_mode,
        );
        let masked = email.map_or_else(
            || "[unknown]".to_owned(),
            |e| format_email_for_log(e, state.config.pii_log_mode),
        );
        tracing::warn!(
            user_id = %user_id,
            email = %masked,
            anomaly = kind.as_str(),
            "session anomaly observed on protected boundary"
        );
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn resolve_identity_for_proxy(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: Option<&dyn Pool>,
    dbapi: &DbapiManager,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    req_method: &str,
    req_path: &str,
    app_filter: Option<&str>,
) -> ProxyAuthOutcome {
    if let Some((user, method)) = authenticate_scoped_headers(auth, headers).await {
        let email_opt = resolve_user_email(dbapi, user.id).await;
        if method == ForwardAuthMethod::Session {
            check_and_record_session_anomaly(
                state,
                user.id,
                email_opt.as_deref(),
                peer_ip,
                headers,
            );
        }
        let access = match pool {
            Some(p) => match resolve_effective_access(p, user.tenant_id, user.id, app_filter).await
            {
                Ok(acc) => Some(acc),
                Err(_) => return ProxyAuthOutcome::BackendError("rbac resolution failed"),
            },
            None => None,
        };
        let (method_label, cred) = match user.auth_method {
            vaelx_laravel_auth::AuthMethod::Session { session_id } => (
                "session",
                Some(("x-vaelspire-session-id", session_id.to_string())),
            ),
            vaelx_laravel_auth::AuthMethod::ApiKey { key_id } => (
                "api_key",
                Some(("x-vaelspire-api-key-id", key_id.to_string())),
            ),
            vaelx_laravel_auth::AuthMethod::LaravelSession => ("session", None),
        };
        let account_kind = if let Some(p) = pool {
            load_user_account_meta(p, user.id)
                .await
                .map_or(AccountKind::Human, |m| m.account_kind)
        } else {
            AccountKind::Human
        };
        return ProxyAuthOutcome::Authenticated(Box::new(VerifiedIdentity {
            subject: user.id.to_string(),
            tenant_id: user.tenant_id,
            email: email_opt,
            method: method_label,
            credential_header: cred,
            access,
            account_kind: account_kind.as_str().to_owned(),
            is_bot: account_kind.is_bot_or_service(),
            actor: None,
            agent_session_id: None,
            token_binding: None,
        }));
    }

    if let Some((auth_scheme, bearer)) = extract_auth_token(headers) {
        if auth_scheme == "Bearer"
            && let Ok(ui) = state.oidc.userinfo(bearer, Timestamp::now_utc())
        {
            let tid = ui
                .tenant_id
                .as_deref()
                .and_then(|s| Id::parse_str(s).ok())
                .unwrap_or_else(|| auth.tenant_id());
            let uid_opt = Id::parse_str(&ui.sub).ok();
            let access = match (pool, uid_opt) {
                (Some(p), Some(uid)) => {
                    match resolve_effective_access(p, tid, uid, app_filter).await {
                        Ok(acc) => Some(acc),
                        Err(_) => return ProxyAuthOutcome::BackendError("rbac resolution failed"),
                    }
                }
                _ => None,
            };
            let account_kind = match (pool, uid_opt) {
                (Some(p), Some(uid)) => load_user_account_meta(p, uid)
                    .await
                    .map_or(AccountKind::Human, |m| m.account_kind),
                (_, None) => AccountKind::ServiceAccount,
                (None, Some(_)) => AccountKind::Human,
            };
            return ProxyAuthOutcome::Authenticated(Box::new(VerifiedIdentity {
                subject: ui.sub,
                tenant_id: tid,
                email: ui.email,
                method: "oidc_jwt",
                credential_header: None,
                access,
                account_kind: account_kind.as_str().to_owned(),
                is_bot: account_kind.is_bot_or_service(),
                actor: None,
                agent_session_id: None,
                token_binding: None,
            }));
        }

        if let Ok(claims) = verify_agent_jwt_active(state, pool, bearer).await {
            let allowed_htus = proxy_allowed_htus(state, req_path, headers);
            let dpop_res = verify_agent_request_dpop(
                state,
                headers,
                req_method,
                &allowed_htus,
                auth_scheme,
                bearer,
                &claims,
            );
            let dpop_binding = match dpop_res {
                Ok(jkt_opt) => jkt_opt,
                Err(DpopVerifyError::UseDpopNonce(nonce)) => {
                    return ProxyAuthOutcome::DpopNonceRequired(nonce);
                }
                Err(DpopVerifyError::Invalid(_)) => {
                    if let Some(xfm) = headers
                        .get("x-forwarded-method")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case(req_method))
                    {
                        match verify_agent_request_dpop(
                            state,
                            headers,
                            xfm,
                            &allowed_htus,
                            auth_scheme,
                            bearer,
                            &claims,
                        ) {
                            Ok(jkt_opt) => jkt_opt,
                            Err(DpopVerifyError::UseDpopNonce(nonce)) => {
                                return ProxyAuthOutcome::DpopNonceRequired(nonce);
                            }
                            Err(DpopVerifyError::Invalid(_)) => {
                                return ProxyAuthOutcome::Unauthenticated(
                                    ForwardAuthMethod::ApiKey,
                                );
                            }
                        }
                    } else {
                        return ProxyAuthOutcome::Unauthenticated(ForwardAuthMethod::ApiKey);
                    }
                }
            };
            let tid = claims
                .tenant_id
                .as_deref()
                .and_then(|s| Id::parse_str(s).ok())
                .unwrap_or_else(|| auth.tenant_id());
            let uid_opt = Id::parse_str(&claims.sub).ok();
            let access = match (pool, uid_opt) {
                (Some(p), Some(uid)) => {
                    match resolve_effective_access(p, tid, uid, app_filter).await {
                        Ok(acc) => Some(acc),
                        Err(_) => return ProxyAuthOutcome::BackendError("rbac resolution failed"),
                    }
                }
                _ => None,
            };
            let acct_kind = claims
                .account_kind
                .clone()
                .unwrap_or_else(|| "service_account".to_owned());
            let is_bot =
                claims.is_bot.unwrap_or(true) || claims.act.is_some() || acct_kind != "human";
            return ProxyAuthOutcome::Authenticated(Box::new(VerifiedIdentity {
                subject: claims.sub,
                tenant_id: tid,
                email: claims.email,
                method: "agent_jwt",
                credential_header: None,
                access,
                account_kind: acct_kind,
                is_bot,
                actor: claims.act.map(|a| a.sub),
                agent_session_id: claims.agent_session_id,
                token_binding: dpop_binding.map(|j| format!("dpop:{j}")),
            }));
        }
    }

    let deny_method =
        if crate::http_util::extract_cookie(headers, auth.session_cookie_name()).is_some() {
            ForwardAuthMethod::Session
        } else if headers.get("x-api-key").is_some()
            || extract_bearer_token(headers).is_some()
            || extract_auth_token(headers).is_some()
        {
            ForwardAuthMethod::ApiKey
        } else {
            ForwardAuthMethod::None
        };
    ProxyAuthOutcome::Unauthenticated(deny_method)
}

/// Enhanced Authentik-style `/forward-auth` policy handler supporting Traefik, Caddy, and NGINX.
pub(crate) async fn forward_auth(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let started = Instant::now();
    let resp = forward_auth_inner(&state, &auth, &dbapi, &request).await;
    state
        .metrics
        .record_forward_auth_duration(started.elapsed());
    resp
}

fn check_app_access(
    app: Option<&ProxyApp>,
    access: Option<&EffectiveAccess>,
    is_bot: bool,
) -> Result<(), Response> {
    if let Some(app) = app {
        if !app.allow_bots && is_bot {
            return Err(fail(
                StatusCode::FORBIDDEN,
                "bot and agent principals are not permitted on this application",
            ));
        }
        let requires_access = !app.required_roles.is_empty() || !app.required_groups.is_empty();
        let allowed = match access {
            Some(acc) => has_required_access(app, acc),
            None => !requires_access,
        };
        if !allowed {
            return Err(fail(
                StatusCode::FORBIDDEN,
                "insufficient role or group access",
            ));
        }
    }
    Ok(())
}

async fn load_enabled_proxy_apps(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    tenant_id: Id,
) -> Result<Vec<ProxyApp>, Response> {
    if !state.config.enable_proxy_apps {
        return Ok(Vec::new());
    }
    let Some(p) = pool else {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy policy database unavailable",
        ));
    };
    list_proxy_apps_for_tenant(p, tenant_id).await.map_err(|_| {
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy policy store unavailable",
        )
    })
}

async fn forward_auth_inner(
    state: &VaelspireState,
    auth: &VaelAuth,
    dbapi: &DbapiManager,
    request: &Request,
) -> Response {
    let headers = request.headers().clone();
    let peer_ip = request
        .extension::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let auth = match resolve_headers_auth(auth, &headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let pool = dbapi.default_pool().ok();
    let forwarded_host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok());
    let raw_forwarded_uri = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/");
    let Ok(forwarded_uri) = normalize_request_path(raw_forwarded_uri) else {
        return fail(StatusCode::BAD_REQUEST, "invalid forwarded path");
    };

    let apps = match load_enabled_proxy_apps(state, pool.as_deref(), auth.tenant_id()).await {
        Ok(list) => list,
        Err(resp) => return resp,
    };
    let matched_app = match_proxy_app(&apps, forwarded_host, &forwarded_uri);

    if let Some(app) = matched_app
        && app
            .skip_paths
            .iter()
            .any(|skip| path_matches_prefix(&forwarded_uri, skip))
    {
        state
            .metrics
            .record_forward_auth(true, ForwardAuthMethod::None);
        return Response::from_http(
            (StatusCode::OK, init_clean_identity_headers("public_skip")).into_response(),
        );
    }

    let app_filter = matched_app.and_then(|a| a.app_id.as_deref());
    let req_method = request.method().as_str();
    let req_path = request.uri().path();
    match resolve_identity_for_proxy(
        state,
        &auth,
        pool.as_deref(),
        dbapi,
        peer_ip,
        &headers,
        req_method,
        req_path,
        app_filter,
    )
    .await
    {
        ProxyAuthOutcome::Authenticated(ident) => {
            if let Err(denied) = check_app_access(matched_app, ident.access.as_ref(), ident.is_bot)
            {
                state
                    .metrics
                    .record_forward_auth(false, ForwardAuthMethod::Session);
                return denied;
            }
            let record_m = match ident.method {
                "api_key" | "oidc_jwt" | "agent_jwt" => ForwardAuthMethod::ApiKey,
                _ => ForwardAuthMethod::Session,
            };
            state.metrics.record_forward_auth(true, record_m);
            let out_headers = build_identity_headers(&ident);
            Response::from_http((StatusCode::OK, out_headers).into_response())
        }
        ProxyAuthOutcome::Unauthenticated(deny_m) => {
            state.metrics.record_forward_auth(false, deny_m);
            deny_or_redirect(state, &headers, matched_app, deny_m)
        }
        ProxyAuthOutcome::DpopNonceRequired(nonce) => {
            state
                .metrics
                .record_forward_auth(false, ForwardAuthMethod::ApiKey);
            unauthorized_with_challenge(state, false, Some(&nonce))
        }
        ProxyAuthOutcome::BackendError(msg) => fail(StatusCode::SERVICE_UNAVAILABLE, msg),
    }
}

fn host_or_ip_explicitly_allowed(host: &str, ip: Option<IpAddr>, allowed: &[String]) -> bool {
    let lower_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    for entry in allowed {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case(&lower_host) {
            return true;
        }
        if let Some(addr) = ip
            && let Some(cidr) = IpCidr::parse(trimmed)
            && cidr.contains(addr)
        {
            return true;
        }
    }
    false
}

fn is_disallowed_ssrf_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_link_local_or_meta = oct[0] == 169 && oct[1] == 254;
            let is_unspec =
                oct[0] == 0 || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast();
            let is_reserved_high = oct[0] >= 240;
            if is_link_local_or_meta || is_unspec || is_reserved_high {
                return true;
            }
            if allow_private {
                return false;
            }
            let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
            let is_ietf_protocol = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
            let is_bench = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
            let is_doc = (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113);
            v4.is_loopback()
                || v4.is_private()
                || is_cgnat
                || is_ietf_protocol
                || is_bench
                || is_doc
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ssrf_ip(IpAddr::V4(mapped), allow_private);
            }
            let segs = v6.segments();
            // IPv4-compatible `::0.0.0.0/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() {
                let embedded = Ipv4Addr::from(((u32::from(segs[6])) << 16) | u32::from(segs[7]));
                return is_disallowed_ssrf_ip(IpAddr::V4(embedded), allow_private);
            }
            if (segs[2] == 0x0001 || segs[2..6] == [0, 0, 0, 0])
                && segs[1] == 0xff9b
                && segs[0] == 0x0064
            {
                let embedded = Ipv4Addr::from(((u32::from(segs[6])) << 16) | u32::from(segs[7]));
                return is_disallowed_ssrf_ip(IpAddr::V4(embedded), allow_private);
            }
            // 6to4 `2002::/16` embeds IPv4 in segments[1..3]
            if segs[0] == 0x2002 {
                let embedded = Ipv4Addr::from(((u32::from(segs[1])) << 16) | u32::from(segs[2]));
                if is_disallowed_ssrf_ip(IpAddr::V4(embedded), allow_private) {
                    return true;
                }
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_aws_meta = v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if is_link_local
                || is_site_local
                || is_aws_meta
                || v6.is_unspecified()
                || v6.is_multicast()
            {
                return true;
            }
            if allow_private {
                return false;
            }
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            v6.is_loopback() || is_ula || is_doc || is_teredo
        }
    }
}

type DnsCacheMap = Arc<Mutex<HashMap<String, (Vec<SocketAddr>, Instant)>>>;

#[derive(Debug)]
struct SsrfDnsResolver {
    allow_private: bool,
    allowed_upstreams: Vec<String>,
    cache: DnsCacheMap,
}

impl SsrfDnsResolver {
    fn new(allow_private: bool, allowed_upstreams: Vec<String>) -> Self {
        Self {
            allow_private,
            allowed_upstreams,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Resolve for SsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_matches(['[', ']']).to_ascii_lowercase();
        let allow_private = self.allow_private;
        let allowed = self.allowed_upstreams.clone();
        let cache = Arc::clone(&self.cache);
        if host == "metadata.google.internal" || host == "metadata.goog" {
            return Box::pin(async {
                Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "blocked metadata host",
                ))
                    as Box<dyn std::error::Error + Send + Sync>)
            });
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let permitted = host_or_ip_explicitly_allowed(&host, Some(ip), &allowed)
                || !is_disallowed_ssrf_ip(ip, allow_private);
            return Box::pin(async move {
                if !permitted {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "blocked disallowed literal IP",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                Ok(addrs)
            });
        }

        let now = Instant::now();
        if let Ok(mut guard) = cache.lock() {
            if let Some((cached, expires_at)) = guard.get(&host)
                && *expires_at > now
            {
                let cloned = cached.clone();
                return Box::pin(async move {
                    let addrs: Addrs = Box::new(cloned.into_iter());
                    Ok(addrs)
                });
            }
            guard.retain(|_, (_, exp)| *exp > now);
        }

        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS returned no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                let ip = addr.ip();
                if !host_or_ip_explicitly_allowed(&host, Some(ip), &allowed)
                    && is_disallowed_ssrf_ip(ip, allow_private)
                {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "host resolved to disallowed IP",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            if let Ok(mut guard) = cache.lock() {
                if guard.len() >= MAX_DNS_CACHE_ENTRIES
                    && let Some(oldest) = guard
                        .iter()
                        .min_by_key(|(_, (_, exp))| *exp)
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
                guard.insert(host, (resolved.clone(), Instant::now() + DNS_CACHE_TTL));
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

pub(crate) fn build_outpost_http_client(
    cfg: &VaelspireBootstrapConfig,
) -> Result<reqwest::Client, String> {
    let resolver = Arc::new(SsrfDnsResolver::new(
        cfg.outpost_allow_private,
        cfg.outpost_allowed_upstreams.clone(),
    ));
    reqwest::Client::builder()
        .dns_resolver(resolver)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(cfg.request_timeout_secs.max(5)))
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("failed to build outpost HTTP client: {e}"))
}

/// Validates an outbound URL (`Outpost` upstream, OIDC endpoint, or `DoH` server) against SSRF rules.
pub(crate) async fn validate_outbound_url(
    raw: &str,
    cfg: &VaelspireBootstrapConfig,
    allow_private: bool,
) -> Result<url::Url, &'static str> {
    let parsed = validate_upstream_url_with_mode(raw, cfg, allow_private)?;
    let host = parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']))
        .ok_or("url missing host")?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    if host_or_ip_explicitly_allowed(
        host,
        host.parse::<IpAddr>().ok(),
        &cfg.outpost_allowed_upstreams,
    ) {
        return Ok(parsed);
    }
    match tokio::net::lookup_host((host, port)).await {
        Ok(resolved) => {
            let mut saw_any = false;
            for addr in resolved {
                saw_any = true;
                let ip = addr.ip();
                if !host_or_ip_explicitly_allowed(host, Some(ip), &cfg.outpost_allowed_upstreams)
                    && is_disallowed_ssrf_ip(ip, allow_private)
                {
                    return Err("target host resolved to disallowed private or metadata IP");
                }
            }
            if !saw_any && !allow_private {
                return Err("target host resolved to no addresses");
            }
        }
        Err(_) => {
            if !allow_private {
                return Err("target host DNS resolution failed");
            }
        }
    }
    Ok(parsed)
}

fn validate_upstream_url_with_mode(
    raw: &str,
    cfg: &VaelspireBootstrapConfig,
    allow_private: bool,
) -> Result<url::Url, &'static str> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| "invalid upstream_url")?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("upstream_url scheme must be http or https");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("upstream_url must not contain credentials");
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']))
        .filter(|h| !h.is_empty())
        .ok_or("upstream_url missing host")?;
    let literal_ip = host.parse::<IpAddr>().ok();
    if host_or_ip_explicitly_allowed(host, literal_ip, &cfg.outpost_allowed_upstreams) {
        return Ok(parsed);
    }
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "metadata.google.internal" || lower_host == "metadata.goog" {
        return Err("upstream_url targets disallowed metadata host");
    }
    if let Some(ip) = literal_ip
        && is_disallowed_ssrf_ip(ip, allow_private)
    {
        return Err("upstream_url targets disallowed private or metadata IP");
    }
    if !allow_private && (lower_host == "localhost" || lower_host.ends_with(".localhost")) {
        return Err("upstream_url targets disallowed loopback host");
    }
    if literal_ip == Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)) {
        return Err("upstream_url targets unspecified address");
    }
    Ok(parsed)
}

/// Validates an Outpost `upstream_url` against scheme and SSRF rules.
fn validate_upstream_url(
    raw: &str,
    cfg: &VaelspireBootstrapConfig,
) -> Result<url::Url, &'static str> {
    validate_upstream_url_with_mode(raw, cfg, cfg.outpost_allow_private)
}

async fn validate_upstream_runtime(
    raw: &str,
    cfg: &VaelspireBootstrapConfig,
) -> Result<(), &'static str> {
    let _ = validate_outbound_url(raw, cfg, cfg.outpost_allow_private).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn resolve_outpost_injected_headers(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: &dyn Pool,
    dbapi: &DbapiManager,
    peer_ip: Option<IpAddr>,
    req_headers: &HeaderMap,
    req_method: &str,
    req_path: &str,
    slug: &str,
    downstream_path: &str,
    app: &ProxyApp,
) -> Result<HeaderMap, Response> {
    if app
        .skip_paths
        .iter()
        .any(|skip| path_matches_prefix(downstream_path, skip))
    {
        return Ok(init_clean_identity_headers("public_skip"));
    }
    match resolve_identity_for_proxy(
        state,
        auth,
        Some(pool),
        dbapi,
        peer_ip,
        req_headers,
        req_method,
        req_path,
        app.app_id.as_deref(),
    )
    .await
    {
        ProxyAuthOutcome::Authenticated(ident) => {
            check_app_access(Some(app), ident.access.as_ref(), ident.is_bot)?;
            Ok(build_identity_headers(&ident))
        }
        ProxyAuthOutcome::Unauthenticated(deny_m) => Err(outpost_unauthorized_response(
            state,
            req_headers,
            slug,
            downstream_path,
            matches!(deny_m, ForwardAuthMethod::ApiKey),
        )),
        ProxyAuthOutcome::DpopNonceRequired(nonce) => {
            Err(unauthorized_with_challenge(state, false, Some(&nonce)))
        }
        ProxyAuthOutcome::BackendError(msg) => Err(fail(StatusCode::SERVICE_UNAVAILABLE, msg)),
    }
}

/// Embedded Authentik-style reverse-proxy outpost forwarding requests under `/outpost/{slug}/*`
/// to `ProxyApp::upstream_url` after enforcing auth/RBAC and injecting verified `X-Vaelspire-*` headers.
pub(crate) async fn outpost_proxy(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let peer_ip = request
        .extension::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let req_headers = request.headers().clone();
    let auth = match resolve_headers_auth(&auth, &req_headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(slug) = request.route("slug").map(str::to_owned) else {
        return fail(StatusCode::BAD_REQUEST, "missing outpost slug");
    };
    let raw_rest = request
        .route("rest")
        .unwrap_or("")
        .trim_start_matches('/')
        .to_owned();
    let Ok(downstream_path) = normalize_request_path(&format!("/{raw_rest}")) else {
        return fail(StatusCode::BAD_REQUEST, "invalid outpost path");
    };
    let norm_rest = downstream_path.trim_start_matches('/').to_owned();

    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    };
    let app = match load_proxy_app_by_slug(&*pool, auth.tenant_id(), &slug).await {
        Ok(app) => app,
        Err(err_resp) => return err_resp,
    };

    let req_method_str = request.method().as_str().to_owned();
    let req_path_str = request.uri().path().to_owned();
    let injected_headers = match resolve_outpost_injected_headers(
        &state,
        &auth,
        &*pool,
        &dbapi,
        peer_ip,
        &req_headers,
        &req_method_str,
        &req_path_str,
        &slug,
        &downstream_path,
        &app,
    )
    .await
    {
        Ok(h) => h,
        Err(resp) => return resp,
    };

    if let Some(cl) = req_headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && cl > MAX_OUTPOST_BODY_BYTES
    {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }

    let method_str = request.method().as_str().to_owned();
    let query_opt = request.uri().query().map(str::to_owned);
    let req_body = request.into_http().into_body();
    forward_to_upstream(
        &state,
        &app.upstream_url,
        &norm_rest,
        query_opt.as_deref(),
        &method_str,
        &req_headers,
        &injected_headers,
        req_body,
    )
    .await
}

async fn load_proxy_app_by_slug(
    pool: &dyn Pool,
    tenant_id: Id,
    slug: &str,
) -> Result<ProxyApp, Response> {
    let sp =
        text_param(slug).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"))?;
    let tid = id_param(tenant_id)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"))?;
    let rows = fetch_all(
        pool,
        "SELECT id, slug, name, external_host, path_prefix, app_id, \
         required_roles_json, required_groups_json, skip_paths_json, upstream_url, enabled, allow_bots \
         FROM vs_proxy_app WHERE tenant_id = ? AND slug = ? LIMIT 1",
        &[tid, sp],
    )
    .await
    .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"))?;
    let Some(row) = rows.first() else {
        return Err(fail(
            StatusCode::NOT_FOUND,
            "protected application not found",
        ));
    };
    let app = row_to_proxy_app(row).ok_or_else(|| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid proxy app record",
        )
    })?;
    if !app.enabled || app.upstream_url.trim().is_empty() {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy outpost disabled or missing upstream_url",
        ));
    }
    Ok(app)
}

fn outpost_unauthorized_response(
    state: &VaelspireState,
    req_headers: &HeaderMap,
    slug: &str,
    downstream_path: &str,
    invalid_token: bool,
) -> Response {
    let wants_html = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if wants_html {
        let ui_prefix = normalize_prefix(&state.config.routes.ui_prefix);
        let base = if ui_prefix.is_empty() {
            "/ui".to_owned()
        } else {
            ui_prefix
        };
        let outpost_path = join_route_path(
            &state.config.routes.api_prefix,
            &format!("/outpost/{slug}{downstream_path}"),
        );
        let enc: String = url::form_urlencoded::byte_serialize(outpost_path.as_bytes()).collect();
        let loc = format!("{base}/login?next={enc}");
        if let Ok(hv) = HeaderValue::from_str(&loc) {
            return Response::from_http(
                (StatusCode::FOUND, [(header::LOCATION, hv)]).into_response(),
            );
        }
    }
    let has_token = invalid_token
        || extract_auth_token(req_headers).is_some()
        || extract_bearer_token(req_headers).is_some();
    unauthorized_with_challenge(state, has_token, None)
}

fn is_stripped_request_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "cookie"
            | "authorization"
            | "x-api-key"
            | "forwarded"
    ) || lower.starts_with("x-forwarded-")
        || lower.starts_with("x-vaelspire-")
        || lower.starts_with("x-auth-")
}

fn build_limited_reqwest_body(req_body: Body) -> reqwest::Body {
    let limited_stream = futures_util::stream::try_unfold(
        (req_body.into_data_stream(), 0_usize),
        |(mut inner, mut total)| async move {
            match inner.next().await {
                None => Ok(None),
                Some(Ok(chunk)) => {
                    total = total.saturating_add(chunk.len());
                    if total > MAX_OUTPOST_BODY_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "request body too large",
                        ));
                    }
                    Ok(Some((chunk, (inner, total))))
                }
                Some(Err(err)) => Err(std::io::Error::other(err)),
            }
        },
    );
    reqwest::Body::wrap_stream(limited_stream)
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_upstream(
    state: &VaelspireState,
    upstream_url: &str,
    rest: &str,
    query_opt: Option<&str>,
    method_str: &str,
    req_headers: &HeaderMap,
    injected_headers: &HeaderMap,
    req_body: Body,
) -> Response {
    if let Err(msg) = validate_upstream_runtime(upstream_url, &state.config).await {
        return fail(StatusCode::FORBIDDEN, msg);
    }
    let mut target_url = upstream_url.trim_end_matches('/').to_owned();
    if !rest.is_empty() {
        target_url.push('/');
        target_url.push_str(rest);
    }
    if let Some(q) = query_opt
        && !q.is_empty()
    {
        target_url.push('?');
        target_url.push_str(q);
    }

    let Ok(req_method) = reqwest::Method::from_bytes(method_str.as_bytes()) else {
        return fail(StatusCode::BAD_REQUEST, "unsupported HTTP method");
    };
    let mut builder = state.outpost_client.request(req_method, &target_url);

    for (name, val) in req_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if !is_stripped_request_header(&lower)
            && let Ok(v) = val.to_str()
        {
            builder = builder.header(name.as_str(), v);
        }
    }
    for (name, val) in injected_headers {
        if let Ok(v) = val.to_str() {
            builder = builder.header(name.as_str(), v);
        }
    }
    builder = builder.body(build_limited_reqwest_body(req_body));

    let Ok(upstream_req) = builder.build() else {
        return fail(
            StatusCode::BAD_GATEWAY,
            "failed to construct upstream request",
        );
    };
    let Ok(upstream_resp) = state.outpost_client.execute(upstream_req).await else {
        return fail(StatusCode::BAD_GATEWAY, "upstream outpost request failed");
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_headers = HeaderMap::new();
    for (k, v) in upstream_resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "set-cookie"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "upgrade"
        ) || lower.starts_with("x-vaelspire-")
            || lower.starts_with("x-auth-")
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            resp_headers.append(hn, hv);
        }
    }
    Response::from_http(
        (
            status,
            resp_headers,
            Body::from_stream(upstream_resp.bytes_stream()),
        )
            .into_response(),
    )
}

#[derive(Deserialize)]
struct CreateProxyAppBody {
    slug: String,
    name: String,
    #[serde(default)]
    external_host: String,
    #[serde(default = "default_root_path")]
    path_prefix: String,
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    required_roles: Vec<String>,
    #[serde(default)]
    required_groups: Vec<String>,
    #[serde(default)]
    skip_paths: Vec<String>,
    #[serde(default)]
    upstream_url: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    allow_bots: bool,
}

fn default_root_path() -> String {
    "/".to_owned()
}
const fn default_true() -> bool {
    true
}

pub(crate) async fn list_proxy_apps(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let apps = list_proxy_apps_for_tenant(&*pool, auth.tenant_id())
        .await
        .unwrap_or_default();
    ok_json(json!({ "apps": apps }))
}

pub(crate) async fn create_proxy_app(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateProxyAppBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let trimmed_upstream = body.upstream_url.trim();
    if !trimmed_upstream.is_empty()
        && let Err(msg) = validate_upstream_url(trimmed_upstream, &state.config)
    {
        return fail(StatusCode::BAD_REQUEST, msg);
    }
    let slug = body.slug.trim().to_ascii_lowercase();
    if slug.is_empty()
        || !slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return fail(StatusCode::BAD_REQUEST, "invalid proxy app slug");
    }
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let roles_json = serde_json::to_string(&body.required_roles).unwrap_or_else(|_| "[]".into());
    let groups_json = serde_json::to_string(&body.required_groups).unwrap_or_else(|_| "[]".into());
    let skip_json = serde_json::to_string(&body.skip_paths).unwrap_or_else(|_| "[]".into());
    let app_id = body
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let path_prefix = if body.path_prefix.trim().is_empty() {
        "/".to_owned()
    } else {
        body.path_prefix.trim().to_owned()
    };

    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(&slug)?,
            text_param(body.name.trim())?,
            text_param(body.external_host.trim())?,
            text_param(&path_prefix)?,
            opt_text_param(app_id.as_deref())?,
            text_param(&roles_json)?,
            text_param(&groups_json)?,
            text_param(&skip_json)?,
            text_param(body.upstream_url.trim())?,
            i64_param(i64::from(body.enabled))?,
            i64_param(i64::from(body.allow_bots))?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };

    if exec(
        &*pool,
        "INSERT INTO vs_proxy_app \
         (id, tenant_id, slug, name, external_host, path_prefix, app_id, \
          required_roles_json, required_groups_json, skip_paths_json, upstream_url, enabled, allow_bots, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "proxy app slug already exists");
    }

    created_json(json!(ProxyApp {
        id: id.to_string(),
        slug,
        name: body.name.trim().to_owned(),
        external_host: body.external_host.trim().to_owned(),
        path_prefix,
        app_id,
        required_roles: body.required_roles,
        required_groups: body.required_groups,
        skip_paths: body.skip_paths,
        upstream_url: body.upstream_url.trim().to_owned(),
        enabled: body.enabled,
        allow_bots: body.allow_bots,
    }))
}

pub(crate) async fn delete_proxy_app(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "missing proxy app id");
    };
    let Ok(pid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid proxy app id");
    };
    let (Ok(tid), Ok(pp)) = (id_param(auth.tenant_id()), id_param(pid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    match exec(
        &*pool,
        "DELETE FROM vs_proxy_app WHERE tenant_id = ? AND id = ?",
        &[tid, pp],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "proxy app not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

pub(crate) async fn redirect_check(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let params = query_params(&request);
    let Some(next) = params.get("next") else {
        return ok_json(json!({ "allowed": false }));
    };
    let proxy_hosts: Vec<String> = if state.config.enable_proxy_apps
        && let Ok(pool) = dbapi.default_pool()
    {
        list_proxy_apps_for_tenant(&*pool, auth.tenant_id())
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.enabled && !a.external_host.trim().is_empty())
            .map(|a| a.external_host)
            .collect()
    } else {
        Vec::new()
    };

    if let Some(target) = validate_return_url(
        next,
        &state.config.issuer_url,
        &state.config.allowed_origins,
        &proxy_hosts,
    ) {
        ok_json(json!({ "allowed": true, "target": target }))
    } else {
        ok_json(json!({ "allowed": false }))
    }
}
