//! Relocatable Laravel `Router` registrars for Vaelspire.
//!
//! Every sub-registrar (`mount_auth`, `mount_oidc`, `mount_platform`, `mount_ui`) registers
//! **relative** paths onto the supplied `&mut laravel::routing::Router`, so applications
//! can mount any group at `/` or behind arbitrary `.prefix(...)` and `.middleware(...)` groups.

#[cfg(feature = "embed-ui")]
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "embed-ui")]
use laravel::axum::body::Bytes;
use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
#[cfg(feature = "embed-ui")]
use laravel::axum::response::Redirect;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Router;
use neotales_notification_sinks::{AlertEvent, Severity};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use vaelx_laravel_auth::{VaelAuth, VaelAuthConfig};
use vaelx_laravel_dbapi::DbapiManager;
use vaelx_laravel_resilience::{InMemoryRateLimitStore, RateLimitStore, VaelThrottle};

use crate::agent_oauth;
use crate::bots;
use crate::config::{
    UiMode, VaelspireBootstrapConfig, VaelspireRouteConfig, join_route_path, normalize_prefix,
};
use crate::gdpr;
use crate::http_util::{
    default_rp_id, fail, ok_json, parse_json_body, require_admin, resolve_request_auth,
};
use crate::metrics::Metrics;
use crate::oidc_http;
use crate::org;
use crate::proxy;
use crate::rbac;
use crate::saml;
use crate::scim;
use crate::state::VaelspireState;

#[cfg(feature = "embed-ui")]
#[derive(rust_embed::RustEmbed)]
#[folder = "../../../ui/build"]
struct EmbeddedUiAssets;

/// Relocatable route registrars for composing Vaelspire inside `Laravel Rust`.
#[derive(Debug, Clone, Copy)]
pub struct VaelspireRoutes;

impl VaelspireRoutes {
    /// Mounts all enabled Vaelspire groups on `route` using the prefixes defined in `cfg.routes`.
    ///
    /// Note that `/ui-config.json` is always mounted at root so the SPA (`ui/src/lib/api.ts`)
    /// can discover relocated prefixes cleanly even when `api_prefix` is non-empty.
    pub fn mount_all(route: &mut Router, cfg: &VaelspireBootstrapConfig) {
        let store = Arc::new(InMemoryRateLimitStore::new());
        let metrics = Arc::new(Metrics::new());
        Self::mount_all_with(route, cfg, store, metrics);
    }

    /// Same as [`Self::mount_all`] sharing an application's rate-limit store and metrics.
    pub fn mount_all_with(
        route: &mut Router,
        cfg: &VaelspireBootstrapConfig,
        rate_store: Arc<InMemoryRateLimitStore>,
        metrics: Arc<Metrics>,
    ) {
        let auth_cfg = cfg.vael_auth_config();
        Self::mount_under(route, &cfg.routes.auth_prefix, move |r| {
            Self::mount_auth(r, &auth_cfg);
        });

        if cfg.enable_oidc {
            if !normalize_prefix(&cfg.routes.oidc_prefix).is_empty() {
                route.get(
                    "/.well-known/oauth-protected-resource",
                    agent_oauth::oauth_protected_resource_metadata,
                );
            }
            let oidc_cfg = cfg.clone();
            let oidc_store = Arc::clone(&rate_store);
            let oidc_metrics = Arc::clone(&metrics);
            Self::mount_under(route, &cfg.routes.oidc_prefix, move |r| {
                Self::mount_oidc_with(r, &oidc_cfg, &oidc_store, &oidc_metrics);
            });
        }

        let platform_cfg = cfg.clone();
        Self::mount_under(route, &cfg.routes.api_prefix, move |r| {
            Self::mount_platform_with(r, &platform_cfg, &rate_store, &metrics);
        });

        route.get("/ui-config.json", ui_config);

        if cfg.routes.ui_mode == UiMode::Embedded {
            let ui_prefix = if normalize_prefix(&cfg.routes.ui_prefix).is_empty() {
                "/ui".to_owned()
            } else {
                normalize_prefix(&cfg.routes.ui_prefix)
            };
            #[cfg(feature = "embed-ui")]
            {
                let route_cfg = cfg.routes.clone();
                route.prefix(&ui_prefix).group(move |r| {
                    Self::mount_ui(r, &route_cfg);
                });
                let root_target = format!("{ui_prefix}/");
                route.get("/", move || {
                    let target = root_target.clone();
                    async move { Redirect::temporary(&target) }
                });
            }
            #[cfg(not(feature = "embed-ui"))]
            let _ = ui_prefix;
        }
    }

    /// Mounts `vaelx-laravel-auth` routes with relative paths on `route`.
    pub fn mount_auth(route: &mut Router, auth_cfg: &VaelAuthConfig) {
        vaelx_laravel_auth::register_routes(route, auth_cfg);
    }

    /// Mounts OIDC 1.0 & OAuth 2.0 routes with relative paths on `route`.
    pub fn mount_oidc(route: &mut Router) {
        Self::mount_oidc_with(
            route,
            &VaelspireBootstrapConfig::for_testing(),
            &Arc::new(InMemoryRateLimitStore::new()),
            &Arc::new(Metrics::new()),
        );
    }

    fn mount_oidc_with(
        route: &mut Router,
        cfg: &VaelspireBootstrapConfig,
        rate_store: &Arc<InMemoryRateLimitStore>,
        metrics: &Arc<Metrics>,
    ) {
        route.get(
            "/.well-known/openid-configuration",
            oidc_http::oidc_discovery,
        );
        route.get(
            "/.well-known/oauth-authorization-server",
            oidc_http::oidc_discovery,
        );
        route.get(
            "/.well-known/oauth-protected-resource",
            agent_oauth::oauth_protected_resource_metadata,
        );
        route.get("/.well-known/jwks.json", oidc_http::oidc_jwks);
        let throttle_on = cfg.rate_limit_enabled && cfg.rate_limit_token_per_min > 0;
        let make_throttle = |bucket: &'static str| {
            let m = Arc::clone(metrics);
            VaelThrottle::per_minute(cfg.rate_limit_token_per_min)
                .bucket(bucket)
                .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                .on_denied(move || m.record_rate_limit_denied())
        };
        let auth_get = route.get("/oauth2/authorize", oidc_http::oidc_authorize_get);
        if throttle_on {
            auth_get.middleware(make_throttle("oidc_authorize_get"));
        }
        let auth_post = route.post("/oauth2/authorize", oidc_http::oidc_authorize_post);
        if throttle_on {
            auth_post.middleware(make_throttle("oidc_authorize_post"));
        }
        let dev_auth = route.post(
            "/oauth2/device_authorization",
            agent_oauth::device_authorization,
        );
        if throttle_on {
            dev_auth.middleware(make_throttle("oidc_device_authorization"));
        }
        route.get("/oauth2/device", agent_oauth::device_inspect);
        route.post("/oauth2/device/approve", agent_oauth::device_approve);
        let token_route = route.post("/oauth2/token", oidc_http::oidc_token);
        if throttle_on {
            token_route.middleware(make_throttle("oidc_token"));
        }
        route.get("/oauth2/userinfo", oidc_http::oidc_userinfo);
        let introspect_route = route.post("/oauth2/introspect", oidc_http::oidc_introspect);
        if throttle_on {
            introspect_route.middleware(make_throttle("oidc_introspect"));
        }
        let revoke_route = route.post("/oauth2/revoke", oidc_http::oidc_revoke);
        if throttle_on {
            revoke_route.middleware(make_throttle("oidc_revoke"));
        }
        let reg_route = route.post("/oauth2/register", agent_oauth::oidc_register_client);
        if cfg.rate_limit_enabled && cfg.rate_limit_dcr_per_min > 0 {
            let m = Arc::clone(metrics);
            let reg_throttle = VaelThrottle::per_minute(cfg.rate_limit_dcr_per_min)
                .bucket("oidc_register")
                .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                .on_denied(move || m.record_rate_limit_denied());
            reg_route.middleware(reg_throttle);
        }
    }

    /// Mounts Vaelspire platform endpoints with relative paths on `route`.
    pub fn mount_platform(route: &mut Router, cfg: &VaelspireBootstrapConfig) {
        Self::mount_platform_with(
            route,
            cfg,
            &Arc::new(InMemoryRateLimitStore::new()),
            &Arc::new(Metrics::new()),
        );
    }

    #[allow(clippy::too_many_lines)]
    fn mount_platform_with(
        route: &mut Router,
        cfg: &VaelspireBootstrapConfig,
        rate_store: &Arc<InMemoryRateLimitStore>,
        metrics: &Arc<Metrics>,
    ) {
        route.get("/healthz", healthz);
        route.get("/health", health);
        route.get("/ready", ready);
        route.get("/readyz", ready);
        route.get("/metrics", prometheus_metrics);
        route.get("/.well-known/vaelspire", vaelspire_discovery);
        let fwd_route = route.any("/forward-auth", proxy::forward_auth);
        if cfg.rate_limit_enabled && cfg.rate_limit_forward_auth_per_min > 0 {
            let deny_metrics = Arc::clone(metrics);
            let throttle = VaelThrottle::per_minute(cfg.rate_limit_forward_auth_per_min)
                .bucket("forward_auth")
                .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                .on_denied(move || deny_metrics.record_rate_limit_denied());
            fwd_route.middleware(throttle);
        }
        route.post("/admin/alerts/test", admin_alerts_test);

        if cfg.enable_oidc {
            route.get("/admin/oidc/clients", oidc_http::admin_list_oidc_clients);
            route.post("/admin/oidc/clients", oidc_http::admin_create_oidc_client);
            route.patch(
                "/admin/oidc/clients/{client_id}/lifecycle",
                oidc_http::admin_update_oidc_client_lifecycle,
            );
            route.delete(
                "/admin/oidc/clients/{client_id}",
                oidc_http::admin_delete_oidc_client,
            );
        }

        if cfg.enable_bots {
            route.get("/admin/email-rules", bots::admin_list_email_rules);
            route.post("/admin/email-rules", bots::admin_create_email_rule);
            route.delete("/admin/email-rules/{id}", bots::admin_delete_email_rule);
            route.get("/admin/bot-policy", bots::admin_get_bot_policy);
            route.put("/admin/bot-policy", bots::admin_update_bot_policy);
            route.get("/admin/users/bots", bots::admin_list_bot_users);
            route.put(
                "/admin/users/{user_id}/account-kind",
                bots::admin_set_user_account_kind,
            );
            route.post(
                "/admin/users/{user_id}/suspend-bots",
                bots::admin_suspend_user_bots,
            );
            route.get("/agent-sessions", agent_oauth::list_agent_sessions);
            route.post("/agent-sessions", agent_oauth::create_agent_session);
            route.delete("/agent-sessions/{id}", agent_oauth::revoke_agent_session);
        }

        if cfg.enable_saml {
            route.get("/saml/metadata", oidc_http::saml_metadata);
            let saml_sso_route = route.get("/saml/sso", saml::saml_sso);
            if cfg.rate_limit_enabled && cfg.rate_limit_auth_per_min > 0 {
                let m = Arc::clone(metrics);
                saml_sso_route.middleware(
                    VaelThrottle::per_minute(cfg.rate_limit_auth_per_min)
                        .bucket("saml_sso")
                        .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                        .on_denied(move || m.record_rate_limit_denied()),
                );
            }
            route.get("/admin/saml/sps", saml::admin_list_saml_sps);
            route.post("/admin/saml/sps", saml::admin_create_saml_sp);
            route.delete("/admin/saml/sps/{id}", saml::admin_delete_saml_sp);
        }

        if cfg.enable_roles {
            Self::mount_rbac_routes(route);
        }

        if cfg.enable_org_portal {
            Self::mount_org_portal_routes(route, cfg, rate_store, metrics);
        }

        if cfg.enable_scim {
            Self::mount_scim_routes(route);
        }

        if cfg.enable_gdpr {
            route.get("/account/export", gdpr::export_own_account);
            route.delete("/account/erase", gdpr::erase_own_account);
            route.post("/admin/gdpr/erase/{user_id}", gdpr::admin_erase_user);
        }

        if cfg.enable_proxy_apps {
            route.get("/admin/proxy/apps", proxy::list_proxy_apps);
            route.post("/admin/proxy/apps", proxy::create_proxy_app);
            route.delete("/admin/proxy/apps/{id}", proxy::delete_proxy_app);
            route.get("/auth/redirect-check", proxy::redirect_check);
            let outpost_throttle_on =
                cfg.rate_limit_enabled && cfg.rate_limit_forward_auth_per_min > 0;
            let out_root = route.any("/outpost/{slug}", outpost_root);
            if outpost_throttle_on {
                let m1 = Arc::clone(metrics);
                out_root.middleware(
                    VaelThrottle::per_minute(cfg.rate_limit_forward_auth_per_min)
                        .bucket("outpost")
                        .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                        .on_denied(move || m1.record_rate_limit_denied()),
                );
            }
            let out_rest = route.any("/outpost/{slug}/{*rest}", proxy::outpost_proxy);
            if outpost_throttle_on {
                let m2 = Arc::clone(metrics);
                out_rest.middleware(
                    VaelThrottle::per_minute(cfg.rate_limit_forward_auth_per_min)
                        .bucket("outpost")
                        .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                        .on_denied(move || m2.record_rate_limit_denied()),
                );
            }
        }
    }

    fn mount_rbac_routes(route: &mut Router) {
        route.get("/admin/rbac/roles", rbac::list_roles);
        route.post("/admin/rbac/roles", rbac::create_role);
        route.get("/admin/rbac/permissions", rbac::list_permissions);
        route.post("/admin/rbac/permissions", rbac::create_permission);
        route.post(
            "/admin/rbac/roles/{role_id}/permissions/{perm_id}",
            rbac::grant_permission_to_role,
        );
        route.delete(
            "/admin/rbac/roles/{role_id}/permissions/{perm_id}",
            rbac::revoke_permission_from_role,
        );
        route.post(
            "/admin/rbac/users/{user_id}/roles/{role_id}",
            rbac::assign_role_to_user,
        );
        route.get("/admin/rbac/groups", rbac::list_groups);
        route.post("/admin/rbac/groups", rbac::create_group);
        route.post(
            "/admin/rbac/groups/{group_id}/members/{user_id}",
            rbac::add_group_member,
        );
        route.delete(
            "/admin/rbac/groups/{group_id}/members/{user_id}",
            rbac::remove_group_member,
        );
        route.post(
            "/admin/rbac/groups/{group_id}/roles/{role_id}",
            rbac::assign_role_to_group,
        );
        route.get(
            "/admin/rbac/users/{user_id}/effective",
            rbac::get_effective_access,
        );
    }

    fn mount_org_portal_routes(
        route: &mut Router,
        cfg: &VaelspireBootstrapConfig,
        rate_store: &Arc<InMemoryRateLimitStore>,
        metrics: &Arc<Metrics>,
    ) {
        let throttle_on = cfg.rate_limit_enabled && cfg.rate_limit_auth_per_min > 0;
        let make_throttle = |bucket: &'static str| {
            let m = Arc::clone(metrics);
            VaelThrottle::per_minute(cfg.rate_limit_auth_per_min)
                .bucket(bucket)
                .with_store(Arc::clone(rate_store) as Arc<dyn RateLimitStore>)
                .on_denied(move || m.record_rate_limit_denied())
        };
        let discover = route.post("/auth/discover", org::discover_home_realm);
        if throttle_on {
            discover.middleware(make_throttle("auth_discover"));
        }
        route.get("/org/portal/policy", org::get_org_policy);
        route.put("/org/portal/policy", org::update_org_policy);
        route.get("/org/portal/domains", org::list_org_domains);
        route.post("/org/portal/domains", org::add_org_domain);
        route.post("/org/portal/domains/{id}/verify", org::verify_org_domain);
        route.get("/org/portal/idps", org::list_org_idps);
        route.post("/org/portal/idps", org::create_org_idp);
        route.post("/org/portal/idps/{id}/test", org::test_org_idp);
        route.delete("/org/portal/idps/{id}", org::delete_org_idp);
        route.post("/org/portal/scim-tokens", org::create_scim_token);
        let sso_start = route.get("/auth/sso/{idp_id}/start", org::sso_start);
        if throttle_on {
            sso_start.middleware(make_throttle("sso_start"));
        }
        let sso_cb_get = route.get("/auth/sso/{idp_id}/callback", org::sso_callback);
        if throttle_on {
            sso_cb_get.middleware(make_throttle("sso_callback"));
        }
        let sso_cb_post = route.post("/auth/sso/{idp_id}/callback", org::sso_callback);
        if throttle_on {
            sso_cb_post.middleware(make_throttle("sso_callback"));
        }
    }

    fn mount_scim_routes(route: &mut Router) {
        route.get(
            "/scim/v2/ServiceProviderConfig",
            scim::service_provider_config,
        );
        route.get("/scim/v2/Users", scim::list_users);
        route.post("/scim/v2/Users", scim::create_user);
        route.get("/scim/v2/Users/{id}", scim::get_user);
        route.patch("/scim/v2/Users/{id}", scim::patch_user);
        route.delete("/scim/v2/Users/{id}", scim::delete_user);
        route.get("/scim/v2/Groups", scim::list_groups);
        route.post("/scim/v2/Groups", scim::create_group);
        route.get("/scim/v2/Groups/{id}", scim::get_group);
        route.patch("/scim/v2/Groups/{id}", scim::patch_group);
        route.delete("/scim/v2/Groups/{id}", scim::delete_group);
    }

    /// Mounts the embedded Obsidian Forge `SvelteKit` console at relative `/` and `/{*path}`.
    pub fn mount_ui(route: &mut Router, route_cfg: &VaelspireRouteConfig) {
        if route_cfg.ui_mode != UiMode::Embedded {
            return;
        }
        #[cfg(feature = "embed-ui")]
        {
            route.get("/", ui_index);
            route.get("/{*path}", ui_asset);
        }
        #[cfg(not(feature = "embed-ui"))]
        {
            let _ = route;
        }
    }

    fn mount_under(route: &mut Router, prefix: &str, register: impl FnOnce(&mut Router) + 'static) {
        let norm = normalize_prefix(prefix);
        if norm.is_empty() {
            register(route);
        } else {
            route.prefix(&norm).group(register);
        }
    }
}

async fn outpost_root(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    proxy::outpost_proxy(state, auth, dbapi, request).await
}

async fn ui_config(state: Inject<VaelspireState>) -> Response {
    let r = &state.config.routes;
    ok_json(json!({
        "authPrefix": normalize_prefix(&r.auth_prefix),
        "apiPrefix": normalize_prefix(&r.api_prefix),
        "oidcPrefix": normalize_prefix(&r.oidc_prefix),
    }))
}

async fn healthz() -> Response {
    ok_json(json!({
        "status": "ok",
        "service": "vaelspire",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn health() -> Response {
    ok_json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "edition": "core",
    }))
}

async fn ready(auth: Inject<VaelAuth>, dbapi: Inject<DbapiManager>) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "database pool unavailable");
    };
    if pool
        .fetch_one_async("SELECT 1 AS ok", neotales_dbapi::QueryOptions::new())
        .await
        .is_err()
    {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "database readiness probe failed",
        );
    }
    ok_json(json!({
        "status": "ready",
        "database": "ok",
        "store": "neotales-dbapi",
        "tenant_id": auth.tenant_id().to_string(),
    }))
}

fn build_discovery_endpoints(cfg: &VaelspireBootstrapConfig) -> BTreeMap<&'static str, String> {
    let r = &cfg.routes;
    let auth_prefix = normalize_prefix(&r.auth_prefix);
    let oidc_prefix = normalize_prefix(&r.oidc_prefix);
    let api_prefix = normalize_prefix(&r.api_prefix);

    let mut endpoints = BTreeMap::new();
    endpoints.insert("health", join_route_path(&api_prefix, "/health"));
    endpoints.insert("ready", join_route_path(&api_prefix, "/ready"));
    endpoints.insert("metrics", join_route_path(&api_prefix, "/metrics"));
    endpoints.insert(
        "forward_auth",
        join_route_path(&api_prefix, "/forward-auth"),
    );
    endpoints.insert("discover", join_route_path(&api_prefix, "/auth/discover"));
    endpoints.insert(
        "redirect_check",
        join_route_path(&api_prefix, "/auth/redirect-check"),
    );
    endpoints.insert(
        "proxy_apps",
        join_route_path(&api_prefix, "/admin/proxy/apps"),
    );
    endpoints.insert("outpost", join_route_path(&api_prefix, "/outpost/{slug}"));
    endpoints.insert(
        "openid_configuration",
        join_route_path(&oidc_prefix, "/.well-known/openid-configuration"),
    );
    endpoints.insert(
        "jwks",
        join_route_path(&oidc_prefix, "/.well-known/jwks.json"),
    );
    endpoints.insert(
        "saml_metadata",
        join_route_path(&api_prefix, "/saml/metadata"),
    );
    endpoints.insert("saml_sso", join_route_path(&api_prefix, "/saml/sso"));
    endpoints.insert(
        "sso_start",
        join_route_path(&api_prefix, "/auth/sso/{idp_id}/start"),
    );
    endpoints.insert(
        "sso_callback",
        join_route_path(&api_prefix, "/auth/sso/{idp_id}/callback"),
    );
    endpoints.insert(
        "admin_alerts_test",
        join_route_path(&api_prefix, "/admin/alerts/test"),
    );
    endpoints.insert("scim_users", join_route_path(&api_prefix, "/scim/v2/Users"));
    endpoints.insert(
        "scim_groups",
        join_route_path(&api_prefix, "/scim/v2/Groups"),
    );
    endpoints.insert(
        "rbac_roles",
        join_route_path(&api_prefix, "/admin/rbac/roles"),
    );
    endpoints.insert(
        "rbac_permissions",
        join_route_path(&api_prefix, "/admin/rbac/permissions"),
    );
    endpoints.insert(
        "rbac_groups",
        join_route_path(&api_prefix, "/admin/rbac/groups"),
    );
    endpoints.insert(
        "org_portal_policy",
        join_route_path(&api_prefix, "/org/portal/policy"),
    );
    endpoints.insert(
        "org_portal_domains",
        join_route_path(&api_prefix, "/org/portal/domains"),
    );
    endpoints.insert(
        "org_portal_idps",
        join_route_path(&api_prefix, "/org/portal/idps"),
    );
    endpoints.insert(
        "org_portal_scim_tokens",
        join_route_path(&api_prefix, "/org/portal/scim-tokens"),
    );
    endpoints.insert(
        "gdpr_export",
        join_route_path(&api_prefix, "/account/export"),
    );
    endpoints.insert("gdpr_erase", join_route_path(&api_prefix, "/account/erase"));
    endpoints.insert("sign_up", join_route_path(&auth_prefix, "/sign-up"));
    endpoints.insert("sign_in", join_route_path(&auth_prefix, "/sign-in"));
    endpoints.insert("sign_out", join_route_path(&auth_prefix, "/sign-out"));
    endpoints.insert("session", join_route_path(&auth_prefix, "/session"));
    endpoints.insert("sessions", join_route_path(&auth_prefix, "/sessions"));
    endpoints.insert("api_keys", join_route_path(&auth_prefix, "/api-keys"));
    endpoints.insert(
        "admin_oidc_clients",
        join_route_path(&api_prefix, "/admin/oidc/clients"),
    );
    endpoints
}

async fn vaelspire_discovery(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    let auth = match resolve_request_auth(&auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let cfg = &state.config;
    let r = &cfg.routes;
    let endpoints = build_discovery_endpoints(cfg);
    let default_rp = default_rp_id(&state);
    ok_json(json!({
        "service": "vaelspire",
        "edition": "core",
        "version": env!("CARGO_PKG_VERSION"),
        "issuer": cfg.issuer_url,
        "tenant_id": auth.tenant_id().to_string(),
        "ui_mode": r.ui_mode.as_str(),
        "privacy": {
            "pii_log_mode": cfg.pii_log_mode.as_str(),
            "audit_ip_mode": cfg.audit_ip_mode.as_str(),
            "ip_source": cfg.ip_source.as_str(),
        },
        "session_policy": {
            "sliding": cfg.session_sliding,
            "idle_secs": cfg.session_idle_secs,
            "max_lifetime_secs": cfg.session_max_lifetime_secs,
        },
        "passkey": {
            "enabled": cfg!(feature = "passkey"),
            "rp_id": cfg.rp_id.as_deref().unwrap_or(&default_rp),
        "rp_origin": cfg.rp_origin.as_deref().unwrap_or(&cfg.issuer_url),
        },
        "alerts": {
            "enabled": state.alerts.is_some(),
            "sinks": state.alerts.as_ref().map_or_else(Vec::new, |h| {
                h.sink_names().into_iter().map(str::to_owned).collect()
            }),
        },
        "cookies": {
            "session": auth.session_cookie_name(),
            "csrf": auth.csrf_cookie_name(),
            "domain": cfg.cookie_domain,
        },
        "prefixes": {
            "auth": normalize_prefix(&r.auth_prefix),
            "api": normalize_prefix(&r.api_prefix),
            "oidc": normalize_prefix(&r.oidc_prefix),
            "ui": r.ui_prefix,
        },
        "endpoints": endpoints,
    }))
}

async fn prometheus_metrics(state: Inject<VaelspireState>) -> Response {
    let body = state.metrics.render_prometheus();
    Response::from_http(
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            )],
            body,
        )
            .into_response(),
    )
}

#[derive(Deserialize)]
struct AlertTestBody {
    severity: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

async fn admin_alerts_test(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    if let Err(resp) = require_admin(&auth, pool.as_deref(), &request).await {
        return resp;
    }
    let body: AlertTestBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(severity) = body.severity.parse::<Severity>() else {
        return fail(StatusCode::BAD_REQUEST, "invalid alert severity");
    };
    let Some(alerts) = &state.alerts else {
        return ok_json(json!({
            "enabled": false,
            "message": "no alert sinks configured",
        }));
    };

    let event = AlertEvent::new(
        severity,
        "admin.test",
        body.title
            .unwrap_or_else(|| "Vaelspire synthetic alert".to_owned()),
        body.summary
            .unwrap_or_else(|| "Synthetic test alert triggered via admin API".to_owned()),
    );
    let report = alerts.dispatch_now(&event).await;
    let outcomes: Vec<JsonValue> = report
        .outcomes
        .iter()
        .map(|o| {
            json!({
                "sink": o.sink,
                "ok": o.result.is_ok(),
                "attempts": o.attempts,
                "error": o.result.as_ref().err(),
            })
        })
        .collect();
    let succeeded = report.outcomes.iter().filter(|o| o.result.is_ok()).count();
    let failed = report.outcomes.len().saturating_sub(succeeded);
    ok_json(json!({
        "enabled": true,
        "succeeded": succeeded,
        "failed": failed,
        "outcomes": outcomes,
    }))
}

#[cfg(feature = "embed-ui")]
async fn ui_index() -> Response {
    serve_embedded_file("index.html")
}

#[cfg(feature = "embed-ui")]
async fn ui_asset(request: Request) -> Response {
    let raw = request.route("path").unwrap_or("");
    let clean = raw.trim_start_matches('/');
    if clean.is_empty() {
        return serve_embedded_file("index.html");
    }
    if let Some(file) = EmbeddedUiAssets::get(clean) {
        return build_embedded_response(clean, file);
    }
    if clean.starts_with("_app/")
        || clean
            .rsplit('/')
            .next()
            .is_some_and(|seg| seg.contains('.'))
    {
        return fail(StatusCode::NOT_FOUND, "UI asset not found");
    }
    serve_embedded_file("index.html")
}

#[cfg(feature = "embed-ui")]
fn serve_embedded_file(path: &str) -> Response {
    match EmbeddedUiAssets::get(path) {
        Some(file) => build_embedded_response(path, file),
        None => fail(StatusCode::NOT_FOUND, "UI asset not found"),
    }
}

#[cfg(feature = "embed-ui")]
fn build_embedded_response(path: &str, file: rust_embed::EmbeddedFile) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache_ctrl = if path.starts_with("_app/immutable/") {
        HeaderValue::from_static("public, max-age=31536000, immutable")
    } else if path == "index.html" {
        HeaderValue::from_static("no-cache")
    } else {
        HeaderValue::from_static("public, max-age=3600")
    };
    let bytes = match file.data {
        Cow::Borrowed(slice) => Bytes::from_static(slice),
        Cow::Owned(vec) => Bytes::from(vec),
    };
    let mut resp = Response::from_http(
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, mime.as_ref().to_owned()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
                (header::X_FRAME_OPTIONS, "DENY".to_owned()),
                (
                    header::REFERRER_POLICY,
                    "strict-origin-when-cross-origin".to_owned(),
                ),
            ],
            bytes,
        )
            .into_response(),
    );
    resp.headers_mut().insert(header::CACHE_CONTROL, cache_ctrl);
    if path == "index.html" {
        resp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
            ),
        );
    }
    resp
}
