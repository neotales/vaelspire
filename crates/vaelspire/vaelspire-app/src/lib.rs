#![forbid(unsafe_code)]
//! Vaelspire identity & auth application assembly over `laravel-rust`, `vaelx-*`, and `neotales-*`.
//!
//! All frameworkless domain primitives live in `vaelx-*` (`vaelx-auth*`)
//! and `neotales-*` (`neotales-dbapi`, `neotales-config`, `neotales-notification-sinks`, `neotales-retry`). This crate
//! wires them together with `vaelx-laravel-*` bridges and exposes relocatable routes
//! (`VaelspireRoutes`) plus the optional embedded Obsidian Forge `SvelteKit` console.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use laravel::Application;
use laravel::axum::Json;
use laravel::axum::extract::ConnectInfo;
use laravel::axum::http::{HeaderValue, Method, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::{Middleware, Next, Request, Response};
use neotales_dbapi::Pool;
use serde_json::json;
use subtle::ConstantTimeEq as _;
use tokio::sync::Semaphore;
use url::Url;
use vaelx_auth_core::Id;
use vaelx_auth_core::privacy::{AuditIpMode, PiiLogMode};
use vaelx_laravel_auth::{VaelAuth, VaelAuthExt as _, VaelUserModel};
use vaelx_laravel_config::NeotalesConfigExt as _;
use vaelx_laravel_dbapi::{DbapiExt as _, DbapiManager};
use vaelx_laravel_resilience::{
    InMemoryRateLimitStore, RateLimitStore, ResilienceServiceProvider, VaelThrottle,
};

pub mod agent_oauth;
pub mod alerts;
pub mod bots;
pub mod config;
pub mod ext_store;
pub mod gdpr;
pub(crate) mod http_util;
pub mod metrics;
pub mod migrations;
pub mod oidc_http;
pub mod org;
pub mod proxy;
pub mod rbac;
pub mod routes;
pub mod saml;
pub mod scim;
pub mod security;
pub mod state;

pub use agent_oauth::{ActorClaim, AgentJwtClaims};
pub use bots::{
    AccountKind, BotPolicy, BotSignal, CleanupReport, EmailRule, EmailRuleKind, OidcClientMeta,
    UserAccountMeta, cleanup_expired_bot_artifacts,
};
pub use config::{
    BootstrapConfigError, RouteEntry, UiMode, VaelspireBootstrapConfig, VaelspireRouteConfig,
    join_route_path, normalize_prefix,
};
pub use metrics::{ForwardAuthMethod, Metrics};
pub use org::{EmailPolicy, OrgDomain, OrgIdp, OrgPolicy};
pub use proxy::ProxyApp;
pub use rbac::{AppPermission, AppRole, EffectiveAccess, RbacGroup};
pub use routes::VaelspireRoutes;
pub use saml::{
    SamlServiceProvider, SamlSigningAlg, SamlSigningKey, SamlVerifyingKey, SignedSamlResponse,
    build_signed_saml_response, build_signed_saml_response_with_key, derive_saml_key_for_alg,
    derive_saml_p384_signing_key, derive_saml_signing_key, render_saml_metadata,
    render_saml_metadata_for_key, verify_signed_saml_response,
    verify_signed_saml_response_with_key, verify_signed_saml_response_with_key_and_replay,
    verify_signed_saml_response_with_replay,
};
pub use security::{AnomalyKind, IpCidr, IpSource};
pub use state::{PendingSsoState, VaelspireState, install_default_tls_provider};

/// Error returned while assembling the Vaelspire Laravel [`Application`].
#[derive(Debug)]
pub enum VaelspireAppError {
    /// Invalid configuration or key material.
    Config(BootstrapConfigError),
    /// Failed to register layered `neotales-config` bridge.
    Bridge(neotales_config::Error),
    /// Failed to initialize runtime services (OIDC, alerting, or resilient HTTP client).
    Init(String),
}

impl fmt::Display for VaelspireAppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "{err}"),
            Self::Bridge(err) => write!(f, "config bridge failed: {err}"),
            Self::Init(msg) => write!(f, "initialization failed: {msg}"),
        }
    }
}

impl std::error::Error for VaelspireAppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(err) => Some(err),
            Self::Bridge(err) => Some(err),
            Self::Init(_) => None,
        }
    }
}

impl From<BootstrapConfigError> for VaelspireAppError {
    fn from(err: BootstrapConfigError) -> Self {
        Self::Config(err)
    }
}

impl From<neotales_config::Error> for VaelspireAppError {
    fn from(err: neotales_config::Error) -> Self {
        Self::Bridge(err)
    }
}

struct MetricsMiddleware {
    metrics: Arc<Metrics>,
    anomaly: Arc<security::AnomalyDetector>,
    alerts: Option<neotales_notification_sinks::AlertHandle>,
    ip_source: IpSource,
    trusted_proxies: Vec<IpCidr>,
    pii_log_mode: PiiLogMode,
    audit_ip_mode: AuditIpMode,
}

impl Middleware for MetricsMiddleware {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let is_sign_in_post =
            request.method() == Method::POST && request.uri().path().ends_with("/sign-in");
        let client_ip = if is_sign_in_post {
            let peer_ip = request
                .extension::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip());
            security::extract_client_ip(
                peer_ip,
                request.headers(),
                self.ip_source,
                &self.trusted_proxies,
            )
            .map(|ip| ip.to_string())
        } else {
            None
        };
        let response = next.run(request).await;
        let code = response.status().as_u16();
        self.metrics.record_http_status(code);
        if is_sign_in_post {
            match code {
                200 => self.metrics.record_sign_in("ok"),
                202 => self.metrics.record_sign_in("mfa_required"),
                400..=499 => {
                    self.metrics.record_sign_in("failed");
                    if let Some(kind) = self.anomaly.record_failure(client_ip.as_deref(), "sign-in")
                    {
                        alerts::notify_anomaly_with_metrics(
                            self.alerts.as_ref(),
                            Some(&self.metrics),
                            kind,
                            None,
                            None,
                            client_ip.as_deref(),
                            self.pii_log_mode,
                            self.audit_ip_mode,
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(response)
    }
}

struct RequestGuardMiddleware {
    semaphore: Arc<Semaphore>,
    request_timeout: Option<Duration>,
}

impl Middleware for RequestGuardMiddleware {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Ok(_permit) = self.semaphore.clone().try_acquire_owned() else {
            return Ok(Response::from_http(
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, HeaderValue::from_static("1"))],
                    Json(json!({ "error": "server overloaded" })),
                )
                    .into_response(),
            ));
        };
        if let Some(timeout) = self.request_timeout {
            match tokio::time::timeout(timeout, next.run(request)).await {
                Ok(resp) => Ok(resp),
                Err(_) => Ok(Response::from_http(
                    (
                        StatusCode::REQUEST_TIMEOUT,
                        Json(json!({ "error": "request timed out" })),
                    )
                        .into_response(),
                )),
            }
        } else {
            Ok(next.run(request).await)
        }
    }
}

fn canonical_origin(raw: &str) -> Option<String> {
    let url = Url::parse(raw.trim()).ok()?;
    let scheme = url.scheme();
    let host = url.host_str()?;
    let port = url.port();
    let default_port = match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => return None,
    };
    if port.is_some() && port != default_port {
        Some(format!("{scheme}://{host}:{}", port?))
    } else {
        Some(format!("{scheme}://{host}"))
    }
}

struct VaelspireCsrfMiddleware {
    allowed_origins: Vec<String>,
    oidc_token_path: String,
    oidc_introspect_path: String,
    oidc_revoke_path: String,
    oidc_device_auth_path: String,
    oidc_register_path: String,
    discover_path: String,
    outpost_prefix: String,
    sso_prefix: String,
}

impl VaelspireCsrfMiddleware {
    fn origin_allowed(&self, headers: &laravel::axum::http::HeaderMap) -> bool {
        let raw_orig = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .or_else(|| headers.get(header::REFERER).and_then(|v| v.to_str().ok()));
        let Some(cand) = raw_orig.and_then(canonical_origin) else {
            return false;
        };
        self.allowed_origins.iter().any(|o| o == &cand)
    }

    fn is_exempt_protocol_path(&self, path: &str) -> bool {
        path == self.oidc_token_path
            || path == self.oidc_introspect_path
            || path == self.oidc_revoke_path
            || path == self.oidc_device_auth_path
            || path == self.oidc_register_path
            || path == self.discover_path
            || (path.starts_with(&self.sso_prefix) && path.ends_with("/callback"))
    }
}

impl Middleware for VaelspireCsrfMiddleware {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let method = request.method();
        if !matches!(
            *method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            return Ok(next.run(request).await);
        }

        let path = request.uri().path();
        if self.is_exempt_protocol_path(path) {
            return Ok(next.run(request).await);
        }

        let headers = request.headers();
        if headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
        {
            return Ok(http_util::fail(
                StatusCode::FORBIDDEN,
                "cross-site request blocked",
            ));
        }

        if (headers.contains_key(header::ORIGIN) || headers.contains_key(header::REFERER))
            && !self.origin_allowed(headers)
        {
            return Ok(http_util::fail(
                StatusCode::FORBIDDEN,
                "cross-origin request blocked",
            ));
        }

        if path.starts_with(&self.outpost_prefix) {
            return Ok(next.run(request).await);
        }

        let has_session_cookie = http_util::extract_cookie(headers, "neotales.session").is_some();
        if !has_session_cookie {
            return Ok(next.run(request).await);
        }

        let Some(cookie_tok) = http_util::extract_cookie(headers, "neotales.csrf") else {
            return Ok(http_util::fail(
                StatusCode::FORBIDDEN,
                "missing CSRF cookie",
            ));
        };
        let Some(header_tok) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) else {
            return Ok(http_util::fail(
                StatusCode::FORBIDDEN,
                "missing x-csrf-token header",
            ));
        };
        if cookie_tok.len() != header_tok.len()
            || !bool::from(cookie_tok.as_bytes().ct_eq(header_tok.as_bytes()))
        {
            return Ok(http_util::fail(
                StatusCode::FORBIDDEN,
                "CSRF token mismatch",
            ));
        }

        Ok(next.run(request).await)
    }
}

struct AuthMutationThrottle {
    throttle: VaelThrottle,
    sign_in_path: String,
    sign_up_path: String,
    password_change_path: String,
}

impl Middleware for AuthMutationThrottle {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.method() == Method::POST {
            let path = request.uri().path();
            if path == self.sign_in_path
                || path == self.sign_up_path
                || path == self.password_change_path
            {
                return self.throttle.handle(request, next).await;
            }
        }
        Ok(next.run(request).await)
    }
}

struct BotPolicyMiddleware {
    state: VaelspireState,
    sign_up_path: String,
    email_change_path: String,
    sign_in_path: String,
    api_prefix: String,
}

impl BotPolicyMiddleware {
    fn is_sensitive_control_plane_path(&self, path: &str) -> bool {
        let prefixes = [
            "/org/portal/",
            "/admin/email-rules",
            "/admin/bot-policy",
            "/admin/oidc/clients",
            "/admin/rbac",
            "/admin/gdpr",
        ];
        prefixes
            .iter()
            .any(|p| path.starts_with(&join_route_path(&self.api_prefix, p)))
    }

    async fn resolve_bot_principal(
        &self,
        pool: &dyn Pool,
        auth: &VaelAuth,
        headers: &laravel::axum::http::HeaderMap,
    ) -> Option<(Id, String, bots::BotPolicy)> {
        if let Ok(scoped) = auth.resolve_for_headers(headers).await
            && let Some((user, _)) = http_util::authenticate_scoped_headers(&scoped, headers).await
            && let Some(meta) = bots::load_user_account_meta(pool, user.id).await
            && meta.account_kind.is_bot_or_service()
        {
            let policy = bots::load_bot_policy(pool, user.tenant_id).await;
            return Some((user.tenant_id, user.id.to_string(), policy));
        }

        if let Some(bearer) = http_util::extract_bearer_token(headers)
            && let Ok(claims) =
                agent_oauth::verify_agent_jwt_active(&self.state, Some(pool), bearer).await
        {
            let tid = claims
                .tenant_id
                .as_deref()
                .and_then(|s| Id::parse_str(s).ok())
                .unwrap_or_else(|| auth.tenant_id());
            let policy = bots::load_bot_policy(pool, tid).await;
            let key = claims.client_id.unwrap_or(claims.sub);
            return Some((tid, key, policy));
        }
        None
    }

    async fn handle_email_guarded_auth(
        &self,
        pool: &dyn Pool,
        auth: &VaelAuth,
        request: Request,
        next: Next,
        is_sign_in: bool,
        is_sign_up_or_email_change: bool,
    ) -> laravel::Result<Response> {
        let headers = request.headers().clone();
        let mut http_req = request.into_http();
        let orig_body = std::mem::replace(http_req.body_mut(), laravel::axum::body::Body::empty());
        let Ok(bytes) = laravel::axum::body::to_bytes(orig_body, 64 * 1024).await else {
            return Ok(http_util::fail(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        };

        let email_opt = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| {
                v.get("email")
                    .or_else(|| v.get("new_email"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            });

        let mut scoped_tid = None;
        if let Some(ref email) = email_opt
            && let Ok(scoped) = auth.resolve_for_headers(&headers).await
        {
            scoped_tid = Some(scoped.tenant_id());
            if is_sign_up_or_email_change {
                let org_policy = org::load_org_policy(pool, scoped.tenant_id()).await;
                if org_policy.email_policy != org::EmailPolicy::AllowPublic {
                    let verified = org::load_verified_domains(pool, scoped.tenant_id()).await;
                    if let Err(reason) = org::validate_email_against_policy(
                        email,
                        org_policy.email_policy,
                        &verified,
                    ) {
                        self.state.metrics.record_email_policy_blocked();
                        return Ok(http_util::fail(StatusCode::FORBIDDEN, reason));
                    }
                }
            }

            let decision =
                bots::evaluate_email_access(pool, scoped.tenant_id(), email, is_sign_in).await;
            if !decision.allowed {
                self.state.metrics.record_email_policy_blocked();
                alerts::notify_anomaly_with_metrics(
                    self.state.alerts.as_ref(),
                    Some(&self.state.metrics),
                    security::AnomalyKind::BlockedEmailAttempt,
                    None,
                    Some(email),
                    None,
                    self.state.config.pii_log_mode,
                    self.state.config.audit_ip_mode,
                );
                return Ok(http_util::fail(
                    StatusCode::FORBIDDEN,
                    decision
                        .block_reason
                        .as_deref()
                        .unwrap_or("email or domain blocked by policy"),
                ));
            }
        }

        *http_req.body_mut() = laravel::axum::body::Body::from(bytes);
        let response = next.run(Request::from_http(http_req)).await;
        if is_sign_up_or_email_change
            && response.status().is_success()
            && let (Some(email), Some(tid)) = (email_opt, scoped_tid)
            && let Ok(Some(user)) = VaelUserModel::find_by_email(pool, tid, &email).await
            && let Ok(Some(_)) = bots::auto_tag_user_if_bot(pool, tid, user.id, &user.email).await
        {
            self.state.metrics.record_bot_registration();
            alerts::notify_anomaly_with_metrics(
                self.state.alerts.as_ref(),
                Some(&self.state.metrics),
                security::AnomalyKind::BotAccountRegistered,
                Some(user.id),
                Some(&user.email),
                None,
                self.state.config.pii_log_mode,
                self.state.config.audit_ip_mode,
            );
        }
        Ok(response)
    }
}

impl Middleware for BotPolicyMiddleware {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if !self.state.config.enable_bots {
            return Ok(next.run(request).await);
        }
        let (Some(dbapi), Some(auth)) = (self.state.dbapi.get(), self.state.auth.get()) else {
            return Ok(next.run(request).await);
        };
        let Ok(pool) = dbapi.default_pool() else {
            return Ok(next.run(request).await);
        };

        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        if method == Method::POST {
            if path == self.sign_up_path || path == self.email_change_path {
                return self
                    .handle_email_guarded_auth(&*pool, auth, request, next, false, true)
                    .await;
            }
            if path == self.sign_in_path {
                return self
                    .handle_email_guarded_auth(&*pool, auth, request, next, true, false)
                    .await;
            }
        }

        if let Some((_, principal_key, policy)) = self
            .resolve_bot_principal(&*pool, auth, request.headers())
            .await
        {
            if policy.restrict_bot_sensitive_actions
                && matches!(
                    method,
                    Method::POST | Method::PUT | Method::PATCH | Method::DELETE
                )
                && self.is_sensitive_control_plane_path(&path)
            {
                return Ok(http_util::fail(
                    StatusCode::FORBIDDEN,
                    "bot accounts are restricted from sensitive control-plane actions",
                ));
            }
            let effective_rpm = if policy.bot_rate_limit_per_min > 0 {
                policy.bot_rate_limit_per_min
            } else {
                self.state.config.rate_limit_bot_per_min
            };
            if self.state.config.rate_limit_enabled && effective_rpm > 0 {
                let m = Arc::clone(&self.state.metrics);
                let throttle = VaelThrottle::per_minute(effective_rpm)
                    .bucket("bot_tier")
                    .by(principal_key)
                    .with_store(Arc::clone(&self.state.rate_limit_store) as Arc<dyn RateLimitStore>)
                    .on_denied(move || m.record_rate_limit_denied());
                return throttle.handle(request, next).await;
            }
        }

        Ok(next.run(request).await)
    }
}

#[derive(Clone)]
struct VaelspireStateProvider {
    state: VaelspireState,
}

impl ServiceProvider for VaelspireStateProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(self.state.clone());
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let dbapi = app.resolve::<DbapiManager>().await?;
        let pool = dbapi
            .default_pool()
            .map_err(|e| laravel::Error::msg(format!("default database pool unavailable: {e}")))?;
        migrations::apply_vaelspire_migrations(&dbapi, &self.state.config)
            .await
            .map_err(|e| {
                laravel::Error::msg(format!("failed to run versioned Vaelspire migrations: {e}"))
            })?;
        let vael_auth = app.resolve::<VaelAuth>().await?;
        let _ = self.state.dbapi.set(dbapi);
        let _ = self.state.auth.set(vael_auth);
        if self.state.config.enable_oidc {
            oidc_http::load_persisted_clients(&*pool, &self.state.oidc)
                .await
                .map_err(|e| {
                    laravel::Error::msg(format!("failed to reload persisted OIDC clients: {e}"))
                })?;
        }
        Ok(())
    }
}

/// Assembles a configured `laravel::Application` running Vaelspire over `neotales-dbapi`,
/// `vaelx-laravel-auth`, `vaelx-auth-oidc`, `neotales-notification-sinks`, `vaelx-laravel-config`, and
/// `vaelx-laravel-resilience`.
///
/// Never invokes `laravel::dotenv::export`; all environment hydration flows through
/// [`vaelx_laravel_config::LaravelConfigBridge`].
///
/// # Errors
/// Returns [`VaelspireAppError`] if cryptographic key validation, database configuration,
/// layered config hydration, or runtime engine initialization fails.
fn build_csrf_middleware(config: &VaelspireBootstrapConfig) -> VaelspireCsrfMiddleware {
    let mut allowed_origins = Vec::new();
    if let Some(iss_orig) = canonical_origin(&config.issuer_url) {
        allowed_origins.push(iss_orig);
    }
    for orig in &config.allowed_origins {
        if let Some(c) = canonical_origin(orig)
            && !allowed_origins.contains(&c)
        {
            allowed_origins.push(c);
        }
    }
    VaelspireCsrfMiddleware {
        allowed_origins,
        oidc_token_path: join_route_path(&config.routes.oidc_prefix, "/oauth2/token"),
        oidc_introspect_path: join_route_path(&config.routes.oidc_prefix, "/oauth2/introspect"),
        oidc_revoke_path: join_route_path(&config.routes.oidc_prefix, "/oauth2/revoke"),
        oidc_device_auth_path: join_route_path(
            &config.routes.oidc_prefix,
            "/oauth2/device_authorization",
        ),
        oidc_register_path: join_route_path(&config.routes.oidc_prefix, "/oauth2/register"),
        discover_path: join_route_path(&config.routes.api_prefix, "/auth/discover"),
        outpost_prefix: join_route_path(&config.routes.api_prefix, "/outpost/"),
        sso_prefix: join_route_path(&config.routes.api_prefix, "/auth/sso/"),
    }
}

/// Assembles the Vaelspire [`Application`] from validated [`VaelspireBootstrapConfig`].
///
/// Never invokes `laravel::dotenv::export`; all environment hydration flows through
/// [`vaelx_laravel_config::LaravelConfigBridge`].
///
/// # Errors
/// Returns [`VaelspireAppError`] if cryptographic key validation, database configuration,
/// layered config hydration, or runtime engine initialization fails.
pub fn build_application(
    config: VaelspireBootstrapConfig,
) -> Result<Application, VaelspireAppError> {
    config.validate_runtime_security()?;
    let bridge = config.build_config_bridge();
    let db_cfg = config.dbapi_config()?;
    let auth_cfg = config.vael_auth_config();
    let route_snapshot = config.clone();
    let trusted_cidrs: Vec<String> = config
        .trusted_proxies
        .iter()
        .map(IpCidr::to_cidr_string)
        .collect();
    let retry_cfg = config.http_retry.clone();
    let rate_limit_enabled = config.rate_limit_enabled;
    let rate_limit_auth_per_min = config.rate_limit_auth_per_min;
    let sign_in_path = join_route_path(&config.routes.auth_prefix, "/sign-in");
    let sign_up_path = join_route_path(&config.routes.auth_prefix, "/sign-up");
    let email_change_path = join_route_path(&config.routes.auth_prefix, "/email/change");
    let password_change_path = join_route_path(&config.routes.auth_prefix, "/password/change");
    let api_prefix = config.routes.api_prefix.clone();

    let csrf_mw = build_csrf_middleware(&config);
    let guard_mw = RequestGuardMiddleware {
        semaphore: Arc::new(Semaphore::new(config.max_concurrent_requests.max(1))),
        request_timeout: (config.request_timeout_secs > 0)
            .then(|| Duration::from_secs(config.request_timeout_secs)),
    };
    let ip_source = config.ip_source;
    let trusted_proxies_state = config.trusted_proxies.clone();
    let pii_log_mode = config.pii_log_mode;
    let audit_ip_mode = config.audit_ip_mode;

    let state = VaelspireState::initialize(config).map_err(VaelspireAppError::Init)?;
    let bot_mw = BotPolicyMiddleware {
        state: state.clone(),
        sign_up_path: sign_up_path.clone(),
        email_change_path,
        sign_in_path: sign_in_path.clone(),
        api_prefix,
    };
    let metrics = Arc::clone(&state.metrics);
    let anomaly = Arc::clone(&state.anomaly);
    let alerts = state.alerts.clone();
    let rate_store = Arc::clone(&state.rate_limit_store);
    let route_rate_store: Arc<InMemoryRateLimitStore> = Arc::clone(&rate_store);
    let route_metrics = Arc::clone(&metrics);
    let mw_metrics = Arc::clone(&metrics);

    let app = Application::configure()
        .with_neotales_config(bridge)?
        .with_providers(move |providers| {
            providers.add(ResilienceServiceProvider::new(retry_cfg));
            providers.add(VaelspireStateProvider { state });
        })
        .with_dbapi(db_cfg)
        .with_vael_auth(auth_cfg)
        .with_middleware(move |mw, _| {
            if !trusted_cidrs.is_empty() {
                mw.trust_proxies(trusted_cidrs);
            }
            mw.remove::<laravel::http::middleware::PreventRequestForgery>();
            let throttle_mw = if rate_limit_enabled && rate_limit_auth_per_min > 0 {
                let deny_metrics = Arc::clone(&mw_metrics);
                Some(AuthMutationThrottle {
                    throttle: VaelThrottle::per_minute(rate_limit_auth_per_min)
                        .bucket("auth_mutations")
                        .with_store(rate_store)
                        .on_denied(move || deny_metrics.record_rate_limit_denied()),
                    sign_in_path,
                    sign_up_path,
                    password_change_path,
                })
            } else {
                None
            };
            mw.web(move |web| {
                web.append(guard_mw);
                web.append(MetricsMiddleware {
                    metrics: mw_metrics,
                    anomaly,
                    alerts,
                    ip_source,
                    trusted_proxies: trusted_proxies_state,
                    pii_log_mode,
                    audit_ip_mode,
                });
                web.append(csrf_mw);
                web.append(bot_mw);
                if let Some(t) = throttle_mw {
                    web.append(t);
                }
            });
        })
        .with_routing(move |routing, _| {
            let cfg = route_snapshot;
            let store = route_rate_store;
            let metrics = route_metrics;
            routing.web(move |route| {
                VaelspireRoutes::mount_all_with(route, &cfg, store, metrics);
            });
        })
        .create();

    Ok(app)
}
