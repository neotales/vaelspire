//! Bootstrap configuration and relocatable route mapping for Vaelspire.
//!
//! Configuration is loaded through [`neotales_config`] and bridged into `Laravel Rust`
//! via [`vaelx_laravel_config::LaravelConfigBridge`] so Laravel's unsafe `.env` global
//! mutator is never called.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use neotales_config::{Builder, Value};
use neotales_notification_sinks::AlertsConfig;
use serde::{Deserialize, Serialize};
use vaelx_auth_core::privacy::{AuditIpMode, PiiLogMode};
use vaelx_auth_oidc::SigningAlgorithm;
use vaelx_laravel_auth::{Policy, TenantResolutionConfig, VaelAuthConfig};
use vaelx_laravel_config::{LaravelConfigBridge, NeotalesConfig};
use vaelx_laravel_dbapi::DbapiConfig;
use vaelx_laravel_resilience::HttpRetryConfig;
use zeroize::Zeroizing;

use crate::saml::SamlSigningAlg;
use crate::security::{IpCidr, IpSource};

/// Errors returned while constructing or validating Vaelspire bootstrap config.
#[derive(Debug)]
pub enum BootstrapConfigError {
    /// Failed to build layered [`neotales_config::Config`].
    Config(neotales_config::Error),
    /// Missing or malformed cryptographic key material.
    InvalidKey(String),
    /// Invalid route prefix or URL configuration.
    InvalidValue(String),
}

impl fmt::Display for BootstrapConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "configuration error: {err}"),
            Self::InvalidKey(msg) => write!(f, "invalid key configuration: {msg}"),
            Self::InvalidValue(msg) => write!(f, "invalid bootstrap value: {msg}"),
        }
    }
}

impl std::error::Error for BootstrapConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(err) => Some(err),
            Self::InvalidKey(_) | Self::InvalidValue(_) => None,
        }
    }
}

impl From<neotales_config::Error> for BootstrapConfigError {
    fn from(err: neotales_config::Error) -> Self {
        Self::Config(err)
    }
}

/// Web UI hosting mode for `vaelspire-app`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UiMode {
    /// Serve compiled `SvelteKit` assets compiled with `--features embed-ui`.
    #[default]
    Embedded,
    /// Disable local static UI serving (UI hosted externally on a CDN / custom domain).
    External,
    /// Pure headless API mode without UI redirects or static routes.
    ApiOnly,
}

impl UiMode {
    /// Canonical lowercase identifier exposed via `/.well-known/vaelspire`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::External => "external",
            Self::ApiOnly => "api-only",
        }
    }
}

/// Normalizes an HTTP mount prefix into either `""` (root) or `"/segment..."` (no trailing slash).
#[must_use]
pub fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// Joins an optional group `prefix` onto a relative route `path`.
#[must_use]
pub fn join_route_path(prefix: &str, path: &str) -> String {
    let norm_prefix = normalize_prefix(prefix);
    let trimmed_path = path.trim_start_matches('/');
    if norm_prefix.is_empty() {
        format!("/{trimmed_path}")
    } else if trimmed_path.is_empty() {
        norm_prefix
    } else {
        format!("{norm_prefix}/{trimmed_path}")
    }
}

/// Structured route table entry used by discovery docs and CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Functional group (`auth`, `oidc`, `platform`, `ui`).
    pub group: &'static str,
    /// HTTP verb (`GET`, `POST`, `DELETE`, `ANY`).
    pub method: &'static str,
    /// Effective HTTP path after prefix normalization.
    pub path: String,
    /// Short purpose summary.
    pub description: &'static str,
}

/// Relocatable mount prefixes for all Vaelspire route groups.
///
/// Every group registers relative paths so applications can mount them at root (`/`)
/// or behind any arbitrary `.prefix(...)` / middleware group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaelspireRouteConfig {
    /// Prefix for `vaelx-laravel-auth` routes (`/sign-up`, `/sign-in`, `/session`, ...).
    pub auth_prefix: String,
    /// Prefix for OIDC 1.0 discovery, JWKS, and `/oauth2/*` routes.
    pub oidc_prefix: String,
    /// Prefix for Vaelspire platform endpoints (`/healthz`, `/forward-auth`, `/metrics`, `/saml/*`, `/scim/*`, `/account/*`).
    pub api_prefix: String,
    /// Mount prefix for embedded `SvelteKit` console assets (`"/ui"` by default).
    pub ui_prefix: String,
    /// Console UI hosting mode.
    pub ui_mode: UiMode,
}

impl Default for VaelspireRouteConfig {
    fn default() -> Self {
        Self {
            auth_prefix: String::new(),
            oidc_prefix: String::new(),
            api_prefix: String::new(),
            ui_prefix: "/ui".to_owned(),
            ui_mode: UiMode::Embedded,
        }
    }
}

impl VaelspireRouteConfig {
    /// Relocates authentication endpoints behind `prefix` (`""` or `"/"` mounts at root).
    #[must_use]
    pub fn with_auth_prefix(mut self, prefix: impl AsRef<str>) -> Self {
        self.auth_prefix = normalize_prefix(prefix.as_ref());
        self
    }

    /// Relocates OIDC endpoints behind `prefix` (`""` or `"/"` mounts at root).
    #[must_use]
    pub fn with_oidc_prefix(mut self, prefix: impl AsRef<str>) -> Self {
        self.oidc_prefix = normalize_prefix(prefix.as_ref());
        self
    }

    /// Relocates platform/admin endpoints behind `prefix` (`""` or `"/"` mounts at root).
    #[must_use]
    pub fn with_api_prefix(mut self, prefix: impl AsRef<str>) -> Self {
        self.api_prefix = normalize_prefix(prefix.as_ref());
        self
    }

    /// Relocates embedded UI static routes behind `prefix`.
    #[must_use]
    pub fn with_ui_prefix(mut self, prefix: impl AsRef<str>) -> Self {
        let norm = normalize_prefix(prefix.as_ref());
        self.ui_prefix = if norm.is_empty() {
            "/ui".to_owned()
        } else {
            norm
        };
        self
    }

    /// Selects UI hosting mode.
    #[must_use]
    pub const fn with_ui_mode(mut self, mode: UiMode) -> Self {
        self.ui_mode = mode;
        self
    }

    /// Computes effective normalized route descriptions for active groups.
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::fn_params_excessive_bools)]
    pub fn describe_routes(
        &self,
        enable_api_keys: bool,
        enable_roles: bool,
        enable_oidc: bool,
        enable_saml: bool,
        enable_scim: bool,
        enable_gdpr: bool,
    ) -> Vec<RouteEntry> {
        let mut out = Vec::new();
        let auth = normalize_prefix(&self.auth_prefix);
        let oidc = normalize_prefix(&self.oidc_prefix);
        let api = normalize_prefix(&self.api_prefix);
        let ui = if normalize_prefix(&self.ui_prefix).is_empty() {
            "/ui".to_owned()
        } else {
            normalize_prefix(&self.ui_prefix)
        };

        for (method, path, desc) in [
            ("POST", "/sign-up", "Create password identity & membership"),
            ("POST", "/sign-in", "Authenticate & issue session cookie"),
            ("POST", "/sign-out", "Revoke current session"),
            (
                "GET",
                "/session",
                "Inspect active session & mint CSRF cookie",
            ),
            ("GET", "/sessions", "List user sessions"),
            (
                "DELETE",
                "/sessions/{session_id}",
                "Revoke specific session",
            ),
            ("POST", "/password/change", "Rotate password"),
            ("DELETE", "/user", "Delete authenticated account"),
        ] {
            out.push(RouteEntry {
                group: "auth",
                method,
                path: join_route_path(&auth, path),
                description: desc,
            });
        }

        if enable_api_keys {
            for (method, path, desc) in [
                ("GET", "/api-keys", "List API key metadata"),
                ("POST", "/api-keys", "Issue API key"),
                ("GET", "/api-keys/verify", "Verify API key"),
                ("POST", "/api-keys/{id}/rotate", "Rotate API key"),
                ("DELETE", "/api-keys/{id}", "Revoke API key"),
            ] {
                out.push(RouteEntry {
                    group: "auth",
                    method,
                    path: join_route_path(&auth, path),
                    description: desc,
                });
            }
        }

        if enable_roles {
            for (method, path, desc) in [
                ("GET", "/roles", "List tenant roles"),
                ("POST", "/roles", "Create tenant role"),
                ("GET", "/permissions", "List permissions"),
                ("POST", "/permissions", "Create permission"),
                (
                    "GET",
                    "/access",
                    "Resolve effective groups/roles/permissions",
                ),
            ] {
                out.push(RouteEntry {
                    group: "auth",
                    method,
                    path: join_route_path(&auth, path),
                    description: desc,
                });
            }
        }

        if enable_oidc {
            for (method, path, desc) in [
                (
                    "GET",
                    "/.well-known/openid-configuration",
                    "OpenID Connect Discovery 1.0 metadata",
                ),
                (
                    "GET",
                    "/.well-known/oauth-authorization-server",
                    "RFC 8414 OAuth 2.0 Authorization Server Metadata",
                ),
                (
                    "GET",
                    "/.well-known/oauth-protected-resource",
                    "RFC 9728 OAuth 2.0 Protected Resource Metadata",
                ),
                (
                    "POST",
                    "/oauth2/register",
                    "RFC 7591 gated Dynamic Client Registration",
                ),
                (
                    "GET",
                    "/.well-known/jwks.json",
                    "ES384 (P-384) / EdDSA public JWKS",
                ),
                (
                    "GET",
                    "/oauth2/authorize",
                    "Interactive OIDC consent or PKCE code issuance",
                ),
                (
                    "POST",
                    "/oauth2/authorize",
                    "Approve OIDC consent & issue PKCE S256 authorization code",
                ),
                (
                    "POST",
                    "/oauth2/device_authorization",
                    "RFC 8628 Device Authorization initiation for CLI & local agents",
                ),
                (
                    "GET",
                    "/oauth2/device",
                    "Inspect pending RFC 8628 device authorization request",
                ),
                (
                    "POST",
                    "/oauth2/device/approve",
                    "Approve or deny RFC 8628 device authorization",
                ),
                (
                    "POST",
                    "/oauth2/token",
                    "Exchange authorization_code / refresh_token / client_credentials / device_code / token-exchange",
                ),
                ("GET", "/oauth2/userinfo", "OIDC UserInfo endpoint"),
                ("POST", "/oauth2/introspect", "RFC 7662 token introspection"),
                ("POST", "/oauth2/revoke", "RFC 7009 token revocation"),
            ] {
                out.push(RouteEntry {
                    group: "oidc",
                    method,
                    path: join_route_path(&oidc, path),
                    description: desc,
                });
            }
        }

        for (method, path, desc) in [
            ("GET", "/healthz", "Liveness probe"),
            ("GET", "/health", "Console health summary"),
            ("GET", "/ready", "Readiness check"),
            (
                "GET",
                "/.well-known/vaelspire",
                "Vaelspire runtime discovery",
            ),
            (
                "GET",
                "/forward-auth",
                "Reverse-proxy identity check (Traefik/Caddy/NGINX)",
            ),
            (
                "GET",
                "/metrics",
                "Low-cardinality Prometheus text exposition",
            ),
            (
                "POST",
                "/admin/alerts/test",
                "Dispatch synthetic alert across configured sinks",
            ),
            (
                "GET",
                "/admin/oidc/clients",
                "List registered OAuth2/OIDC clients",
            ),
            ("POST", "/admin/oidc/clients", "Register OAuth2/OIDC client"),
            (
                "DELETE",
                "/admin/oidc/clients/{client_id}",
                "Delete OAuth2/OIDC client",
            ),
        ] {
            out.push(RouteEntry {
                group: "platform",
                method,
                path: join_route_path(&api, path),
                description: desc,
            });
        }

        if enable_roles {
            for (method, path, desc) in [
                ("GET", "/admin/rbac/roles", "List RBAC roles"),
                ("POST", "/admin/rbac/roles", "Create RBAC role"),
                ("GET", "/admin/rbac/permissions", "List RBAC permissions"),
                ("POST", "/admin/rbac/permissions", "Create RBAC permission"),
                ("GET", "/admin/rbac/groups", "List RBAC groups"),
                ("POST", "/admin/rbac/groups", "Create RBAC group"),
                (
                    "GET",
                    "/admin/rbac/users/{user_id}/effective",
                    "Inspect user RBAC access",
                ),
            ] {
                out.push(RouteEntry {
                    group: "platform",
                    method,
                    path: join_route_path(&api, path),
                    description: desc,
                });
            }
        }

        for (method, path, desc) in [
            (
                "POST",
                "/auth/discover",
                "Home Realm Discovery by email domain",
            ),
            (
                "GET",
                "/org/portal/policy",
                "Read organization email & session policy",
            ),
            ("PUT", "/org/portal/policy", "Update organization policy"),
            ("GET", "/org/portal/domains", "List organization domains"),
            (
                "POST",
                "/org/portal/domains",
                "Register domain for DoH DNS TXT verification",
            ),
            (
                "GET",
                "/org/portal/idps",
                "List upstream OIDC identity providers",
            ),
            (
                "POST",
                "/org/portal/idps",
                "Create upstream OIDC identity provider",
            ),
            (
                "POST",
                "/org/portal/scim-tokens",
                "Issue tenant-scoped SCIM bearer token",
            ),
            (
                "GET",
                "/auth/sso/{idp_id}/start",
                "Start upstream OIDC PKCE SSO",
            ),
            (
                "GET",
                "/auth/sso/{idp_id}/callback",
                "Complete upstream OIDC SSO & JIT provision",
            ),
        ] {
            out.push(RouteEntry {
                group: "platform",
                method,
                path: join_route_path(&api, path),
                description: desc,
            });
        }

        if enable_saml {
            out.push(RouteEntry {
                group: "platform",
                method: "GET",
                path: join_route_path(&api, "/saml/metadata"),
                description: "SAML 2.0 IdP ECDSA P-384 / Ed25519 metadata XML",
            });
            out.push(RouteEntry {
                group: "platform",
                method: "GET",
                path: join_route_path(&api, "/saml/sso"),
                description: "SAML 2.0 HTTP-POST signed assertion SSO",
            });
        }

        if enable_scim {
            for (method, path, desc) in [
                (
                    "GET",
                    "/scim/v2/ServiceProviderConfig",
                    "SCIM 2.0 ServiceProviderConfig",
                ),
                ("GET", "/scim/v2/Users", "SCIM 2.0 user directory listing"),
                ("POST", "/scim/v2/Users", "SCIM 2.0 user provisioning"),
                ("GET", "/scim/v2/Users/{id}", "SCIM 2.0 user fetch"),
                ("PATCH", "/scim/v2/Users/{id}", "SCIM 2.0 user update"),
                ("DELETE", "/scim/v2/Users/{id}", "SCIM 2.0 user deletion"),
                ("GET", "/scim/v2/Groups", "SCIM 2.0 group directory listing"),
                ("POST", "/scim/v2/Groups", "SCIM 2.0 group provisioning"),
                ("GET", "/scim/v2/Groups/{id}", "SCIM 2.0 group fetch"),
                ("PATCH", "/scim/v2/Groups/{id}", "SCIM 2.0 group update"),
                ("DELETE", "/scim/v2/Groups/{id}", "SCIM 2.0 group deletion"),
            ] {
                out.push(RouteEntry {
                    group: "platform",
                    method,
                    path: join_route_path(&api, path),
                    description: desc,
                });
            }
        }

        if enable_gdpr {
            out.push(RouteEntry {
                group: "platform",
                method: "GET",
                path: join_route_path(&api, "/account/export"),
                description: "GDPR Article 20 portable user export",
            });
            out.push(RouteEntry {
                group: "platform",
                method: "DELETE",
                path: join_route_path(&api, "/account/erase"),
                description: "GDPR Article 17 account erasure",
            });
            out.push(RouteEntry {
                group: "platform",
                method: "POST",
                path: join_route_path(&api, "/admin/gdpr/erase/{user_id}"),
                description: "Admin GDPR account erasure",
            });
        }

        for (method, path, desc) in [
            (
                "GET",
                "/admin/email-rules",
                "List email/domain blocklist & bot domain rules",
            ),
            (
                "POST",
                "/admin/email-rules",
                "Create email/domain blocklist or bot domain rule",
            ),
            (
                "DELETE",
                "/admin/email-rules/{id}",
                "Delete email/domain rule",
            ),
            ("GET", "/admin/bot-policy", "Read tenant bot & email policy"),
            (
                "PUT",
                "/admin/bot-policy",
                "Update tenant bot & email policy",
            ),
            (
                "GET",
                "/admin/users/bots",
                "List users with bot/human classification",
            ),
            (
                "PUT",
                "/admin/users/{user_id}/account-kind",
                "Set user account classification",
            ),
            (
                "POST",
                "/admin/users/{user_id}/suspend-bots",
                "Suspend all bots owned by user",
            ),
            (
                "PATCH",
                "/admin/oidc/clients/{client_id}/lifecycle",
                "Update bot/agent client ownership, resources, grants, or suspension",
            ),
            (
                "GET",
                "/agent-sessions",
                "List active ephemeral agent session grants",
            ),
            (
                "POST",
                "/agent-sessions",
                "Create short-lived session-scoped agent grant",
            ),
            (
                "DELETE",
                "/agent-sessions/{id}",
                "Revoke an ephemeral agent session grant",
            ),
        ] {
            out.push(RouteEntry {
                group: "platform",
                method,
                path: join_route_path(&api, path),
                description: desc,
            });
        }

        out.push(RouteEntry {
            group: "platform",
            method: "ANY",
            path: join_route_path(&api, "/outpost/{slug}"),
            description: "Embedded Authentik-style reverse-proxy outpost root",
        });
        out.push(RouteEntry {
            group: "platform",
            method: "ANY",
            path: join_route_path(&api, "/outpost/{slug}/{*rest}"),
            description: "Embedded Authentik-style reverse-proxy outpost subpath",
        });
        out.push(RouteEntry {
            group: "platform",
            method: "GET",
            path: join_route_path(&api, "/admin/proxy/apps"),
            description: "List registered protected sites & outposts",
        });
        out.push(RouteEntry {
            group: "platform",
            method: "GET",
            path: join_route_path(&api, "/auth/redirect-check"),
            description: "Validate safe post-login redirect URL",
        });

        out.push(RouteEntry {
            group: "ui",
            method: "GET",
            path: "/ui-config.json".to_owned(),
            description: "Runtime route prefix manifest for SvelteKit SPA",
        });

        if self.ui_mode == UiMode::Embedded {
            out.push(RouteEntry {
                group: "ui",
                method: "GET",
                path: format!("{ui}/"),
                description: "Embedded Obsidian Forge SvelteKit console",
            });
        }

        out
    }
}

/// Complete bootstrap configuration for Vaelspire hydrated via `neotales-config`.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaelspireBootstrapConfig {
    /// Service display name bridged into `APP_NAME`.
    pub app_name: String,
    /// Deployment environment bridged into `APP_ENV` (`local`, `testing`, `production`).
    pub app_env: String,
    /// Socket address to bind in `vaelspire serve`.
    pub bind_addr: SocketAddr,
    /// External public base URL bridged into `APP_URL` and used as OIDC/SAML issuer.
    pub issuer_url: String,
    /// Database connection target (`sqlite://:memory:`, file path, `postgres://...`).
    pub database_url: String,
    /// Default tenant slug provisioned/resolved on startup.
    pub tenant_slug: String,
    /// Laravel `APP_KEY` (`base64:...` 32-byte key for encrypted cookies/sessions).
    pub app_key: Zeroizing<String>,
    /// 256-bit keyed BLAKE3 digest key (`vaelx-auth` sessions, tokens, OIDC, SAML).
    pub digest_key: Zeroizing<[u8; 32]>,
    /// Whether cookies set `Secure` (disable for plain `http://127.0.0.1` local tests).
    pub cookie_secure: bool,
    /// Optional shared `Domain` attribute for cross-subdomain SSO cookies (e.g. `.example.com`).
    pub cookie_domain: Option<String>,
    /// Allowed browser origins for CSRF/Origin verification.
    pub allowed_origins: Vec<String>,
    /// Public API key prefix (e.g. `"vsp"`).
    pub api_key_prefix: String,
    /// Optional login URL returned as a `302 Found` redirect when `/forward-auth` denies unauthenticated requests.
    pub forward_auth_login_url: Option<String>,
    /// Email PII log redaction mode.
    pub pii_log_mode: PiiLogMode,
    /// IP storage mode in append-only audit logs.
    pub audit_ip_mode: AuditIpMode,
    /// Reverse proxy header source for extracting client IP.
    pub ip_source: IpSource,
    /// Trusted proxy CIDR blocks allowed to supply forwarded IP headers.
    pub trusted_proxies: Vec<IpCidr>,
    /// Whether active sessions slide their expiry deadline on use.
    pub session_sliding: bool,
    /// Idle (or fixed) session lifetime in seconds (minimum 60s).
    pub session_idle_secs: u64,
    /// Optional hard absolute ceiling on session lifetime in seconds.
    pub session_max_lifetime_secs: Option<u64>,
    /// Optional `WebAuthn` Relying Party ID (defaults to issuer host).
    pub rp_id: Option<String>,
    /// Optional `WebAuthn` Relying Party origin (defaults to `issuer_url`).
    pub rp_origin: Option<String>,
    /// Relocatable route prefixes and UI hosting mode.
    pub routes: VaelspireRouteConfig,
    /// Enable RBAC roles/permissions/groups tables & endpoints.
    pub enable_roles: bool,
    /// Enable API key tables & endpoints.
    pub enable_api_keys: bool,
    /// Enable append-only audit ledger.
    pub enable_auditing: bool,
    /// Enable OIDC 1.0 Identity Provider routes.
    pub enable_oidc: bool,
    /// Enable SAML 2.0 Identity Provider routes.
    pub enable_saml: bool,
    /// Enable SCIM 2.0 directory routes.
    pub enable_scim: bool,
    /// Enable GDPR export/erase routes.
    pub enable_gdpr: bool,
    /// Enable Self-Service Org Portal (policy, domains, upstream `IdPs`, SCIM tokens, HRD, SSO).
    pub enable_org_portal: bool,
    /// Enable Authentik-style Protected Sites (`vs_proxy_app`) & `/outpost/{slug}` reverse proxy.
    pub enable_proxy_apps: bool,
    /// Enable Bot Identity, Email/Domain Blocklist, MCP OAuth, Device Flow, and Agent Sessions (`vaelspire_bots`).
    pub enable_bots: bool,
    /// Enable Client ID Metadata Documents (`https://...` URL `client_id`) in OAuth/OIDC flows.
    pub enable_cimd: bool,
    /// Allow plain `http://` loopback CIMD URLs (`127.0.0.1`/`localhost`) for local dev/testing (default `false`).
    pub allow_insecure_local_cimd: bool,
    /// Enable gated RFC 7591 Dynamic Client Registration at `POST /oauth2/register` (default `false`).
    pub enable_dcr: bool,
    /// Optional Initial Access Token required on `POST /oauth2/register` (`Authorization: Bearer ...`).
    pub dcr_initial_access_token: Option<String>,
    /// Lifetime in seconds for dynamically registered clients before expiry (`0` disables auto-expiry).
    pub dcr_client_ttl_secs: u64,
    /// Maximum `POST /oauth2/register` requests per IP per minute (`0` disables DCR route limit).
    pub rate_limit_dcr_per_min: u32,
    /// Dedicated rate limit (requests/min) applied to bot-tagged users and agent JWT principals (`0` disables).
    pub rate_limit_bot_per_min: u32,
    /// Require fresh server-issued `DPoP-Nonce` headers on `POST /oauth2/token` & protected requests (RFC 9449 §8–9).
    pub require_dpop_nonce: bool,
    /// Background interval in seconds for pruning expired bot/agent DB artifacts (`0` disables reaper loop).
    pub cleanup_interval_secs: u64,
    /// Multi-sink alerting configuration.
    pub alerts: AlertsConfig,
    /// Outbound HTTP retry & circuit-breaker settings.
    pub http_retry: HttpRetryConfig,
    /// Enable GCRA HTTP rate limiting (`VaelThrottle`) on auth/token/forward-auth routes.
    pub rate_limit_enabled: bool,
    /// Maximum auth mutations (`/sign-in`, `/sign-up`) per IP per minute (0 disables route limit).
    pub rate_limit_auth_per_min: u32,
    /// Maximum OAuth2/OIDC `/oauth2/token` requests per IP per minute (0 disables route limit).
    pub rate_limit_token_per_min: u32,
    /// Maximum `/forward-auth` checks per IP per minute (0 disables route limit).
    pub rate_limit_forward_auth_per_min: u32,
    /// Allow Outpost reverse-proxy upstreams targeting private/loopback CIDRs (default `false`).
    pub outpost_allow_private: bool,
    /// Explicit Outpost upstream hostnames or CIDRs permitted even if private/metadata.
    pub outpost_allowed_upstreams: Vec<String>,
    /// Optional request header carrying an explicit tenant slug (`VAELSPIRE_TENANT_HEADER`).
    pub tenant_header: Option<String>,
    /// Optional mapping from HTTP `Host` to tenant slug (`VAELSPIRE_TENANT_HOST_MAP`).
    pub tenant_host_map: BTreeMap<String, String>,
    /// Automatically create tenants on first dynamically resolved request (`VAELSPIRE_TENANT_AUTO_CREATE`).
    pub tenant_auto_create: bool,
    /// Allow plain `http://` or loopback endpoints for upstream OIDC / `DoH` / SAML SP (test/local only; default `false`).
    pub allow_insecure_upstream: bool,
    /// Whether an explicit `APP_KEY` was supplied (`false` in `production_defaults()` until configured).
    pub app_key_configured: bool,
    /// Whether an explicit `VAELSPIRE_DIGEST_KEY` was supplied (`false` in `production_defaults()` until configured).
    pub digest_key_configured: bool,
    /// Maximum HTTP handler execution timeout in seconds (`0` disables handler timeout).
    pub request_timeout_secs: u64,
    /// Maximum HTTP request body read timeout in seconds (`0` disables body read timeout).
    pub body_read_timeout_secs: u64,
    /// Maximum concurrent in-flight HTTP requests permitted by the concurrency limiter.
    pub max_concurrent_requests: usize,
    /// SQLite `PRAGMA busy_timeout` in milliseconds for file-backed SQLite databases.
    pub sqlite_busy_timeout_ms: u64,
    /// Active signing algorithm for Vaelspire's OIDC 1.0 `IdP` (`ES384` default, or `EdDSA`).
    pub oidc_signing_alg: SigningAlgorithm,
    /// Active signing algorithm for Vaelspire's SAML 2.0 assertions (`ecdsa-p384` default, or `ed25519`).
    pub saml_signing_alg: SamlSigningAlg,
}

impl fmt::Debug for VaelspireBootstrapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelspireBootstrapConfig")
            .field("app_name", &self.app_name)
            .field("app_env", &self.app_env)
            .field("bind_addr", &self.bind_addr)
            .field("issuer_url", &self.issuer_url)
            .field("database_url", &redact_database_url(&self.database_url))
            .field("tenant_slug", &self.tenant_slug)
            .field("app_key", &"[REDACTED]")
            .field("digest_key", &"[REDACTED]")
            .field("cookie_secure", &self.cookie_secure)
            .field("cookie_domain", &self.cookie_domain)
            .field("allowed_origins", &self.allowed_origins)
            .field("api_key_prefix", &self.api_key_prefix)
            .field("ip_source", &self.ip_source)
            .field("session_sliding", &self.session_sliding)
            .field("session_idle_secs", &self.session_idle_secs)
            .field("routes", &self.routes)
            .field("enable_roles", &self.enable_roles)
            .field("enable_api_keys", &self.enable_api_keys)
            .field("enable_auditing", &self.enable_auditing)
            .field("enable_oidc", &self.enable_oidc)
            .field("enable_saml", &self.enable_saml)
            .field("enable_scim", &self.enable_scim)
            .field("enable_gdpr", &self.enable_gdpr)
            .field("enable_org_portal", &self.enable_org_portal)
            .field("enable_proxy_apps", &self.enable_proxy_apps)
            .field("enable_bots", &self.enable_bots)
            .field("enable_cimd", &self.enable_cimd)
            .field("enable_dcr", &self.enable_dcr)
            .field(
                "dcr_initial_access_token",
                &self.dcr_initial_access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("dcr_client_ttl_secs", &self.dcr_client_ttl_secs)
            .field("rate_limit_dcr_per_min", &self.rate_limit_dcr_per_min)
            .field("rate_limit_bot_per_min", &self.rate_limit_bot_per_min)
            .field("http_retry", &self.http_retry)
            .finish_non_exhaustive()
    }
}

impl VaelspireBootstrapConfig {
    /// Fail-closed production defaults used by [`Self::from_neotales_config`].
    #[must_use]
    pub fn production_defaults() -> Self {
        Self {
            app_name: "Vaelspire".to_owned(),
            app_env: "production".to_owned(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            issuer_url: "http://127.0.0.1:8080".to_owned(),
            database_url: "sqlite://:memory:".to_owned(),
            tenant_slug: "default".to_owned(),
            app_key: Zeroizing::new(String::new()),
            digest_key: Zeroizing::new([0_u8; 32]),
            cookie_secure: true,
            cookie_domain: None,
            allowed_origins: Vec::new(),
            api_key_prefix: "vsp".to_owned(),
            forward_auth_login_url: None,
            pii_log_mode: PiiLogMode::Masked,
            audit_ip_mode: AuditIpMode::Full,
            ip_source: IpSource::Direct,
            trusted_proxies: crate::security::default_loopback_cidrs(),
            session_sliding: true,
            session_idle_secs: 86_400,
            session_max_lifetime_secs: Some(604_800),
            rp_id: None,
            rp_origin: None,
            routes: VaelspireRouteConfig::default(),
            enable_roles: true,
            enable_api_keys: true,
            enable_auditing: true,
            enable_oidc: true,
            enable_saml: true,
            enable_scim: true,
            enable_gdpr: true,
            enable_org_portal: true,
            enable_proxy_apps: true,
            enable_bots: true,
            enable_cimd: true,
            allow_insecure_local_cimd: false,
            enable_dcr: false,
            dcr_initial_access_token: None,
            dcr_client_ttl_secs: 604_800,
            rate_limit_dcr_per_min: 10,
            alerts: AlertsConfig::default(),
            http_retry: HttpRetryConfig::default(),
            rate_limit_enabled: true,
            rate_limit_auth_per_min: 120,
            rate_limit_token_per_min: 240,
            rate_limit_forward_auth_per_min: 6_000,
            rate_limit_bot_per_min: 60,
            require_dpop_nonce: false,
            cleanup_interval_secs: 300,
            outpost_allow_private: false,
            outpost_allowed_upstreams: Vec::new(),
            tenant_header: None,
            tenant_host_map: BTreeMap::new(),
            tenant_auto_create: false,
            allow_insecure_upstream: false,
            app_key_configured: false,
            digest_key_configured: false,
            request_timeout_secs: 30,
            body_read_timeout_secs: 15,
            max_concurrent_requests: 1024,
            sqlite_busy_timeout_ms: 5000,
            oidc_signing_alg: SigningAlgorithm::Es384,
            saml_signing_alg: SamlSigningAlg::EcdsaP384,
        }
    }

    /// Deterministic local/in-memory defaults suitable for integration tests and rapid prototyping.
    #[must_use]
    pub fn for_testing() -> Self {
        let app_key = format!("base64:{}", B64.encode([0x33_u8; 32]));
        Self {
            app_env: "testing".to_owned(),
            app_key: Zeroizing::new(app_key),
            digest_key: Zeroizing::new([0x42_u8; 32]),
            cookie_secure: false,
            allowed_origins: vec![
                "http://127.0.0.1:8080".to_owned(),
                "http://localhost:8080".to_owned(),
                "http://localhost:3000".to_owned(),
            ],
            tenant_auto_create: true,
            allow_insecure_upstream: true,
            allow_insecure_local_cimd: true,
            app_key_configured: true,
            digest_key_configured: true,
            ..Self::production_defaults()
        }
    }

    /// Validates that required cryptographic key material is configured and well-formed before
    /// starting an HTTP server runtime (`build_application`).
    ///
    /// # Errors
    /// Returns [`BootstrapConfigError::InvalidKey`] if keys are missing, all-zero, or invalid base64.
    pub fn validate_runtime_security(&self) -> Result<(), BootstrapConfigError> {
        let is_test = self.app_env == "testing";
        if !is_test && (!self.app_key_configured || !self.digest_key_configured) {
            return Err(BootstrapConfigError::InvalidKey(
                "APP_KEY and VAELSPIRE_DIGEST_KEY must be set in non-testing environments (run `vaelspire keygen`)"
                    .to_owned(),
            ));
        }

        if self.app_key_configured {
            let raw_b64 = self.app_key.trim().strip_prefix("base64:").ok_or_else(|| {
                BootstrapConfigError::InvalidKey(
                    "APP_KEY must start with `base64:` followed by 32 base64-encoded bytes"
                        .to_owned(),
                )
            })?;
            let decoded = B64.decode(raw_b64).map_err(|e| {
                BootstrapConfigError::InvalidKey(format!("APP_KEY base64 decode failed: {e}"))
            })?;
            if decoded.len() != 32 {
                return Err(BootstrapConfigError::InvalidKey(format!(
                    "APP_KEY must decode to exactly 32 bytes (got {})",
                    decoded.len()
                )));
            }
            if !is_test && decoded.iter().all(|&b| b == 0) {
                return Err(BootstrapConfigError::InvalidKey(
                    "APP_KEY cannot be all zeros in non-testing environments".to_owned(),
                ));
            }
        }

        if self.digest_key_configured && !is_test && self.digest_key.iter().all(|&b| b == 0) {
            return Err(BootstrapConfigError::InvalidKey(
                "VAELSPIRE_DIGEST_KEY cannot be all zeros in non-testing environments".to_owned(),
            ));
        }

        Ok(())
    }

    /// Generates fresh random `APP_KEY` and `digest_key` backed by OS randomness (`getrandom`).
    ///
    /// # Errors
    /// Returns [`BootstrapConfigError::InvalidKey`] if the OS RNG fails.
    pub fn random_keys() -> Result<(String, [u8; 32]), BootstrapConfigError> {
        let mut app_bytes = [0_u8; 32];
        let mut digest_bytes = [0_u8; 32];
        getrandom::fill(&mut app_bytes)
            .map_err(|e| BootstrapConfigError::InvalidKey(format!("RNG failure: {e}")))?;
        getrandom::fill(&mut digest_bytes)
            .map_err(|e| BootstrapConfigError::InvalidKey(format!("RNG failure: {e}")))?;
        let app_key = format!("base64:{}", B64.encode(app_bytes));
        Ok((app_key, digest_bytes))
    }

    /// Parses a 64-character hex string into a 32-byte digest key.
    ///
    /// # Errors
    /// Returns [`BootstrapConfigError::InvalidKey`] if `hex_str` is not 64 hex chars.
    pub fn parse_digest_key_hex(hex_str: &str) -> Result<[u8; 32], BootstrapConfigError> {
        let decoded = hex::decode(hex_str.trim())
            .map_err(|e| BootstrapConfigError::InvalidKey(format!("invalid hex key: {e}")))?;
        let arr: [u8; 32] = decoded.try_into().map_err(|_| {
            BootstrapConfigError::InvalidKey(
                "digest_key must be exactly 32 bytes (64 hex chars)".to_owned(),
            )
        })?;
        Ok(arr)
    }

    /// Builds a [`VaelspireBootstrapConfig`] from a layered [`NeotalesConfig`] snapshot.
    ///
    /// Reads values under both hierarchical (`vaelspire.*`, `server.*`, `database.*`, `routes.*`,
    /// `features.*`) and uppercase env keys (`VAELSPIRE_*`, `APP_KEY`, `DATABASE_URL`) with
    /// sensible local defaults.
    ///
    /// # Errors
    /// Returns [`BootstrapConfigError`] on malformed socket addresses, URLs, or hex keys.
    #[allow(clippy::too_many_lines)]
    pub fn from_neotales_config(cfg: &NeotalesConfig) -> Result<Self, BootstrapConfigError> {
        let mut out = Self::production_defaults();

        if let Some(name) = opt_str(cfg, &["app.name", "VAELSPIRE_APP_NAME", "APP_NAME"])? {
            out.app_name = name;
        }
        if let Some(env) = opt_str(cfg, &["app.env", "VAELSPIRE_ENV", "APP_ENV"])? {
            out.app_env = env;
        }
        if let Some(bind_raw) = opt_str(cfg, &["server.bind", "vaelspire.bind", "VAELSPIRE_BIND"])?
        {
            out.bind_addr = bind_raw.parse::<SocketAddr>().map_err(|e| {
                BootstrapConfigError::InvalidValue(format!("invalid server bind '{bind_raw}': {e}"))
            })?;
        }
        if let Some(issuer) = opt_str(
            cfg,
            &[
                "app.url",
                "vaelspire.issuer_url",
                "VAELSPIRE_ISSUER_URL",
                "APP_URL",
            ],
        )? {
            issuer.trim_end_matches('/').clone_into(&mut out.issuer_url);
        }
        if let Some(db) = opt_str(
            cfg,
            &[
                "database.url",
                "db.url",
                "vaelspire.database_url",
                "VAELSPIRE_DATABASE_URL",
                "DATABASE_URL",
            ],
        )? {
            out.database_url = db;
        }
        if let Some(slug) = opt_str(
            cfg,
            &[
                "vaelspire.tenant_slug",
                "VAELSPIRE_TENANT_SLUG",
                "VAEL_AUTH_TENANT_SLUG",
            ],
        )? {
            out.tenant_slug = slug;
        }
        if let Some(key) = opt_str(cfg, &["app.key", "vaelspire.app_key", "APP_KEY"])? {
            out.app_key = Zeroizing::new(key);
            out.app_key_configured = !out.app_key.trim().is_empty();
        }
        if let Some(hex_key) = opt_str(
            cfg,
            &[
                "vaelspire.digest_key",
                "VAELSPIRE_DIGEST_KEY",
                "VAEL_AUTH_KEY",
            ],
        )? {
            out.digest_key = Zeroizing::new(Self::parse_digest_key_hex(&hex_key)?);
            out.digest_key_configured = true;
        }
        if let Some(secure) =
            opt_bool(cfg, &["vaelspire.cookie_secure", "VAELSPIRE_COOKIE_SECURE"])?
        {
            out.cookie_secure = secure;
        }
        if let Some(origins) = opt_str_list(
            cfg,
            &["vaelspire.allowed_origins", "VAELSPIRE_ALLOWED_ORIGINS"],
        )? {
            out.allowed_origins = origins;
        }
        if let Some(prefix) = opt_str(
            cfg,
            &["vaelspire.api_key_prefix", "VAELSPIRE_API_KEY_PREFIX"],
        )? {
            out.api_key_prefix = prefix;
        }

        if let Some(auth_prefix) = opt_str(cfg, &["routes.auth_prefix", "VAELSPIRE_AUTH_PREFIX"])? {
            out.routes = out.routes.with_auth_prefix(auth_prefix);
        }
        if let Some(oidc_prefix) = opt_str(cfg, &["routes.oidc_prefix", "VAELSPIRE_OIDC_PREFIX"])? {
            out.routes = out.routes.with_oidc_prefix(oidc_prefix);
        }
        if let Some(api_prefix) = opt_str(cfg, &["routes.api_prefix", "VAELSPIRE_API_PREFIX"])? {
            out.routes = out.routes.with_api_prefix(api_prefix);
        }
        if let Some(ui_prefix) = opt_str(cfg, &["routes.ui_prefix", "VAELSPIRE_UI_PREFIX"])? {
            out.routes = out.routes.with_ui_prefix(ui_prefix);
        }
        if let Some(mode_raw) = opt_str(cfg, &["routes.ui_mode", "VAELSPIRE_UI_MODE"])? {
            out.routes.ui_mode = match mode_raw.trim().to_ascii_lowercase().as_str() {
                "embedded" => UiMode::Embedded,
                "external" => UiMode::External,
                "api-only" | "apionly" | "api_only" => UiMode::ApiOnly,
                other => {
                    return Err(BootstrapConfigError::InvalidValue(format!(
                        "unknown ui_mode '{other}'"
                    )));
                }
            };
        }

        if let Some(v) = opt_bool(cfg, &["features.roles", "VAELSPIRE_ENABLE_ROLES"])? {
            out.enable_roles = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.api_keys", "VAELSPIRE_ENABLE_API_KEYS"])? {
            out.enable_api_keys = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.auditing", "VAELSPIRE_ENABLE_AUDITING"])? {
            out.enable_auditing = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.oidc", "VAELSPIRE_ENABLE_OIDC"])? {
            out.enable_oidc = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.saml", "VAELSPIRE_ENABLE_SAML"])? {
            out.enable_saml = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.scim", "VAELSPIRE_ENABLE_SCIM"])? {
            out.enable_scim = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.gdpr", "VAELSPIRE_ENABLE_GDPR"])? {
            out.enable_gdpr = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.org_portal", "VAELSPIRE_ENABLE_ORG_PORTAL"])? {
            out.enable_org_portal = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.proxy_apps", "VAELSPIRE_ENABLE_PROXY_APPS"])? {
            out.enable_proxy_apps = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.bots", "VAELSPIRE_ENABLE_BOTS"])? {
            out.enable_bots = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.cimd", "VAELSPIRE_ENABLE_CIMD"])? {
            out.enable_cimd = v;
        }
        if let Some(v) = opt_bool(
            cfg,
            &[
                "vaelspire.allow_insecure_local_cimd",
                "VAELSPIRE_ALLOW_INSECURE_LOCAL_CIMD",
            ],
        )? {
            out.allow_insecure_local_cimd = v;
        }
        if let Some(v) = opt_bool(cfg, &["features.dcr", "VAELSPIRE_ENABLE_DCR"])? {
            out.enable_dcr = v;
        }
        if let Some(tok) = opt_str(
            cfg,
            &[
                "vaelspire.dcr_initial_access_token",
                "VAELSPIRE_DCR_INITIAL_ACCESS_TOKEN",
            ],
        )? {
            let trimmed = tok.trim().to_owned();
            out.dcr_initial_access_token = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "vaelspire.dcr_client_ttl_secs",
                "VAELSPIRE_DCR_CLIENT_TTL_SECS",
            ],
        )? {
            out.dcr_client_ttl_secs = v;
        }
        if let Some(v) = opt_u64(
            cfg,
            &["rate_limit.dcr_per_min", "VAELSPIRE_RATE_LIMIT_DCR_PER_MIN"],
        )? {
            out.rate_limit_dcr_per_min = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(domain) = opt_str(cfg, &["vaelspire.cookie_domain", "VAELSPIRE_COOKIE_DOMAIN"])?
        {
            let trimmed = domain.trim().to_owned();
            out.cookie_domain = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(login_url) = opt_str(
            cfg,
            &[
                "vaelspire.forward_auth_login_url",
                "VAELSPIRE_FORWARD_AUTH_LOGIN_URL",
            ],
        )? {
            let trimmed = login_url.trim().to_owned();
            out.forward_auth_login_url = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(mode) = opt_str(cfg, &["vaelspire.pii_log_mode", "VAELSPIRE_PII_LOG_MODE"])? {
            out.pii_log_mode = PiiLogMode::parse(&mode).ok_or_else(|| {
                BootstrapConfigError::InvalidValue(format!("unknown pii_log_mode '{mode}'"))
            })?;
        }
        if let Some(mode) = opt_str(cfg, &["vaelspire.audit_ip_mode", "VAELSPIRE_AUDIT_IP_MODE"])? {
            out.audit_ip_mode = AuditIpMode::parse(&mode).ok_or_else(|| {
                BootstrapConfigError::InvalidValue(format!("unknown audit_ip_mode '{mode}'"))
            })?;
        }
        if let Some(src) = opt_str(cfg, &["vaelspire.ip_source", "VAELSPIRE_IP_SOURCE"])? {
            out.ip_source = IpSource::parse(&src).ok_or_else(|| {
                BootstrapConfigError::InvalidValue(format!("unknown ip_source '{src}'"))
            })?;
        }
        if let Some(cidrs) = opt_str_list(
            cfg,
            &["vaelspire.trusted_proxies", "VAELSPIRE_TRUSTED_PROXIES"],
        )? {
            let mut parsed = Vec::with_capacity(cidrs.len());
            for c in cidrs {
                parsed.push(IpCidr::parse(&c).ok_or_else(|| {
                    BootstrapConfigError::InvalidValue(format!("invalid CIDR '{c}'"))
                })?);
            }
            out.trusted_proxies = parsed;
        }
        if let Some(v) = opt_bool(cfg, &["session.sliding", "VAELSPIRE_SESSION_SLIDING"])? {
            out.session_sliding = v;
        }
        if let Some(v) = opt_u64(cfg, &["session.idle_secs", "VAELSPIRE_SESSION_IDLE_SECS"])? {
            out.session_idle_secs = v;
        }
        if let Some(v) = opt_u64(cfg, &["session.max_secs", "VAELSPIRE_SESSION_MAX_SECS"])? {
            out.session_max_lifetime_secs = (v > 0).then_some(v);
        }
        if let Some(rp) = opt_str(cfg, &["vaelspire.rp_id", "VAELSPIRE_RP_ID"])? {
            let trimmed = rp.trim().to_owned();
            out.rp_id = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(rp_orig) = opt_str(cfg, &["vaelspire.rp_origin", "VAELSPIRE_RP_ORIGIN"])? {
            let trimmed = rp_orig.trim().to_owned();
            out.rp_origin = (!trimmed.is_empty()).then_some(trimmed);
        }
        if let Some(v) = opt_bool(cfg, &["rate_limit.enabled", "VAELSPIRE_RATE_LIMIT_ENABLED"])? {
            out.rate_limit_enabled = v;
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "rate_limit.auth_per_min",
                "VAELSPIRE_RATE_LIMIT_AUTH_PER_MIN",
            ],
        )? {
            out.rate_limit_auth_per_min = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "rate_limit.token_per_min",
                "VAELSPIRE_RATE_LIMIT_TOKEN_PER_MIN",
            ],
        )? {
            out.rate_limit_token_per_min = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "rate_limit.forward_auth_per_min",
                "VAELSPIRE_RATE_LIMIT_FORWARD_AUTH_PER_MIN",
            ],
        )? {
            out.rate_limit_forward_auth_per_min = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(v) = opt_u64(
            cfg,
            &["rate_limit.bot_per_min", "VAELSPIRE_RATE_LIMIT_BOT_PER_MIN"],
        )? {
            out.rate_limit_bot_per_min = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(v) = opt_bool(
            cfg,
            &[
                "vaelspire.require_dpop_nonce",
                "VAELSPIRE_REQUIRE_DPOP_NONCE",
            ],
        )? {
            out.require_dpop_nonce = v;
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "vaelspire.cleanup_interval_secs",
                "VAELSPIRE_CLEANUP_INTERVAL_SECS",
            ],
        )? {
            out.cleanup_interval_secs = v;
        }
        if let Some(v) = opt_bool(
            cfg,
            &[
                "outpost.allow_private",
                "vaelspire.outpost_allow_private",
                "VAELSPIRE_OUTPOST_ALLOW_PRIVATE",
            ],
        )? {
            out.outpost_allow_private = v;
        }
        if let Some(list) = opt_str_list(
            cfg,
            &[
                "outpost.allowed_upstreams",
                "vaelspire.outpost_allowed_upstreams",
                "VAELSPIRE_OUTPOST_ALLOWED_UPSTREAMS",
            ],
        )? {
            out.outpost_allowed_upstreams = list;
        }
        if let Some(v) = opt_str(
            cfg,
            &[
                "tenant.header",
                "vaelspire.tenant_header",
                "VAELSPIRE_TENANT_HEADER",
                "VAEL_AUTH_TENANT_HEADER",
            ],
        )? {
            let normalized = v.trim().to_ascii_lowercase();
            out.tenant_header = (!normalized.is_empty()).then_some(normalized);
        }
        if let Some(pairs) = opt_str_list(
            cfg,
            &[
                "tenant.host_map",
                "vaelspire.tenant_host_map",
                "VAELSPIRE_TENANT_HOST_MAP",
                "VAEL_AUTH_TENANT_HOSTS",
            ],
        )? {
            for pair in pairs {
                if let Some((host, slug)) = pair.split_once('=') {
                    let host = host.trim().to_ascii_lowercase();
                    let slug = slug.trim().to_ascii_lowercase();
                    if !host.is_empty() && !slug.is_empty() {
                        out.tenant_host_map.insert(host, slug);
                    }
                }
            }
        }
        if let Some(v) = opt_bool(
            cfg,
            &[
                "tenant.auto_create",
                "vaelspire.tenant_auto_create",
                "VAELSPIRE_TENANT_AUTO_CREATE",
                "VAEL_AUTH_TENANT_AUTO_CREATE",
            ],
        )? {
            out.tenant_auto_create = v;
        }
        if let Some(v) = opt_bool(
            cfg,
            &[
                "vaelspire.allow_insecure_upstream",
                "VAELSPIRE_ALLOW_INSECURE_UPSTREAM",
            ],
        )? {
            out.allow_insecure_upstream = v;
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "server.request_timeout_secs",
                "VAELSPIRE_REQUEST_TIMEOUT_SECS",
            ],
        )? {
            out.request_timeout_secs = v;
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "server.body_read_timeout_secs",
                "VAELSPIRE_BODY_READ_TIMEOUT_SECS",
            ],
        )? {
            out.body_read_timeout_secs = v;
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "server.max_concurrent_requests",
                "VAELSPIRE_MAX_CONCURRENT_REQUESTS",
            ],
        )? {
            out.max_concurrent_requests = usize::try_from(v.max(1)).unwrap_or(1024);
        }
        if let Some(v) = opt_u64(
            cfg,
            &[
                "database.sqlite_busy_timeout_ms",
                "VAELSPIRE_SQLITE_BUSY_TIMEOUT_MS",
            ],
        )? {
            out.sqlite_busy_timeout_ms = v;
        }
        if let Some(alg_raw) = opt_str(
            cfg,
            &["vaelspire.oidc_signing_alg", "VAELSPIRE_OIDC_SIGNING_ALG"],
        )? {
            out.oidc_signing_alg = match alg_raw.trim().to_ascii_lowercase().as_str() {
                "es384" | "p384" | "ecdsa-p384" => SigningAlgorithm::Es384,
                "eddsa" | "ed25519" => SigningAlgorithm::EdDsa,
                other => {
                    return Err(BootstrapConfigError::InvalidValue(format!(
                        "unknown oidc_signing_alg '{other}'"
                    )));
                }
            };
        }
        if let Some(alg_raw) = opt_str(
            cfg,
            &["vaelspire.saml_signing_alg", "VAELSPIRE_SAML_SIGNING_ALG"],
        )? {
            out.saml_signing_alg = match alg_raw.trim().to_ascii_lowercase().as_str() {
                "ecdsa-p384" | "p384" | "es384" => SamlSigningAlg::EcdsaP384,
                "ed25519" | "eddsa" => SamlSigningAlg::Ed25519,
                other => {
                    return Err(BootstrapConfigError::InvalidValue(format!(
                        "unknown saml_signing_alg '{other}'"
                    )));
                }
            };
        }

        Ok(out)
    }

    /// Converts `self.database_url` into a [`DbapiConfig`].
    ///
    /// # Errors
    /// Returns [`BootstrapConfigError::InvalidValue`] if an unsupported URL scheme or invalid URL is
    /// provided, or if the required database backend feature (`postgres`, `mysql`, `mssql`, `libsql`,
    /// `d1`) is disabled.
    pub fn dbapi_config(&self) -> Result<DbapiConfig, BootstrapConfigError> {
        let url = self.database_url.trim();
        if url == ":memory:" || url == "sqlite://:memory:" || url == "sqlite::memory:" {
            return Ok(DbapiConfig::sqlite_memory());
        }
        if let Some(path) = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
        {
            return Ok(DbapiConfig::sqlite(path));
        }
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            #[cfg(feature = "postgres")]
            {
                return DbapiConfig::postgres_url(url).map_err(|e| {
                    BootstrapConfigError::InvalidValue(format!(
                        "invalid PostgreSQL database_url: {e}"
                    ))
                });
            }
            #[cfg(not(feature = "postgres"))]
            {
                return Err(BootstrapConfigError::InvalidValue(
                    "PostgreSQL URL configured but `postgres` feature is not enabled on vaelspire-app"
                        .to_owned(),
                ));
            }
        }
        if url.starts_with("mysql://") {
            #[cfg(feature = "mysql")]
            {
                return DbapiConfig::mysql_url(url).map_err(|e| {
                    BootstrapConfigError::InvalidValue(format!("invalid MySQL database_url: {e}"))
                });
            }
            #[cfg(not(feature = "mysql"))]
            {
                return Err(BootstrapConfigError::InvalidValue(
                    "MySQL URL configured but `mysql` feature is not enabled on vaelspire-app"
                        .to_owned(),
                ));
            }
        }
        if url.starts_with("mssql://") || url.starts_with("sqlserver://") {
            #[cfg(feature = "mssql")]
            {
                return DbapiConfig::mssql_url(url).map_err(|e| {
                    BootstrapConfigError::InvalidValue(format!("invalid MSSQL database_url: {e}"))
                });
            }
            #[cfg(not(feature = "mssql"))]
            {
                return Err(BootstrapConfigError::InvalidValue(
                    "MSSQL URL configured but `mssql` feature is not enabled on vaelspire-app"
                        .to_owned(),
                ));
            }
        }
        if url.starts_with("libsql://") {
            #[cfg(feature = "libsql")]
            {
                return DbapiConfig::libsql_url(url).map_err(|e| {
                    BootstrapConfigError::InvalidValue(format!("invalid libSQL database_url: {e}"))
                });
            }
            #[cfg(not(feature = "libsql"))]
            {
                return Err(BootstrapConfigError::InvalidValue(
                    "libSQL URL configured but `libsql` feature is not enabled on vaelspire-app"
                        .to_owned(),
                ));
            }
        }
        if url.starts_with("d1://") {
            #[cfg(feature = "d1")]
            {
                return DbapiConfig::d1_url(url).map_err(|e| {
                    BootstrapConfigError::InvalidValue(format!("invalid D1 database_url: {e}"))
                });
            }
            #[cfg(not(feature = "d1"))]
            {
                return Err(BootstrapConfigError::InvalidValue(
                    "Cloudflare D1 URL configured but `d1` feature is not enabled on vaelspire-app"
                        .to_owned(),
                ));
            }
        }
        Ok(DbapiConfig::sqlite(url))
    }

    /// Builds a [`Policy`] matching the configured sliding/fixed/max session timeouts.
    #[must_use]
    pub fn build_session_policy(&self) -> Policy {
        let idle = i64::try_from(self.session_idle_secs).unwrap_or(86_400);
        let max_lifetime = self
            .session_max_lifetime_secs
            .and_then(|s| i64::try_from(s).ok())
            .map(time::Duration::seconds);
        Policy {
            session_ttl: time::Duration::seconds(idle.max(60)),
            session_sliding: self.session_sliding,
            session_max_lifetime: max_lifetime,
            ..Policy::default()
        }
    }

    /// Projects auth settings into [`VaelAuthConfig`] backed by the shared `DbapiManager`.
    #[must_use]
    pub fn vael_auth_config(&self) -> VaelAuthConfig {
        let mut cfg = VaelAuthConfig::from_dbapi(self.tenant_slug.clone(), *self.digest_key)
            .prefix(&self.routes.auth_prefix)
            .mount_routes(false)
            .policy(self.build_session_policy())
            .cookie_secure(self.cookie_secure)
            .roles(self.enable_roles)
            .auditing(self.enable_auditing)
            .trust_proxy(self.ip_source != IpSource::Direct)
            .allowed_origins(self.allowed_origins.iter().cloned());

        if let Some(domain) = &self.cookie_domain {
            cfg = cfg.cookie_domain(domain);
        }
        if self.enable_api_keys {
            cfg = cfg.api_keys(&self.api_key_prefix);
        }
        cfg.tenant_resolution(TenantResolutionConfig {
            header_name: self.tenant_header.clone(),
            host_map: self.tenant_host_map.clone(),
            auto_create: self.tenant_auto_create,
        })
    }

    /// Builds a [`LaravelConfigBridge`] carrying all bootstrap settings into Laravel's `Env`
    /// without invoking Laravel's unsafe `.env` exporter.
    #[must_use]
    pub fn build_config_bridge(&self) -> LaravelConfigBridge {
        let memory = Value::map([
            (
                "app",
                Value::map([
                    ("name", Value::from(self.app_name.as_str())),
                    ("env", Value::from(self.app_env.as_str())),
                    ("debug", Value::from(self.app_env != "production")),
                    ("url", Value::from(self.issuer_url.as_str())),
                    ("key", Value::from(self.app_key.as_str())),
                ]),
            ),
            (
                "server",
                Value::map([
                    ("host", Value::from(self.bind_addr.ip().to_string())),
                    ("port", Value::from(i64::from(self.bind_addr.port()))),
                ]),
            ),
            (
                "vaelspire",
                Value::map([
                    ("tenant_slug", Value::from(self.tenant_slug.as_str())),
                    ("auth_prefix", Value::from(self.routes.auth_prefix.as_str())),
                    ("oidc_prefix", Value::from(self.routes.oidc_prefix.as_str())),
                    ("api_prefix", Value::from(self.routes.api_prefix.as_str())),
                    ("ui_prefix", Value::from(self.routes.ui_prefix.as_str())),
                    ("ui_mode", Value::from(self.routes.ui_mode.as_str())),
                ]),
            ),
        ]);

        LaravelConfigBridge::from_builder(Builder::new())
            .replace_env(true)
            .memory("vaelspire-bootstrap", memory)
    }

    /// Produces a JSON representation of bootstrap settings with all secrets masked.
    #[must_use]
    pub fn redacted_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "app_name": self.app_name,
            "app_env": self.app_env,
            "bind_addr": self.bind_addr.to_string(),
            "issuer_url": self.issuer_url,
            "database_url": redact_database_url(&self.database_url),
            "tenant_slug": self.tenant_slug,
            "app_key": "[REDACTED]",
            "digest_key": "[REDACTED]",
            "cookie_secure": self.cookie_secure,
            "cookie_domain": self.cookie_domain,
            "allowed_origins": self.allowed_origins,
            "api_key_prefix": self.api_key_prefix,
            "routes": self.routes,
            "session": {
                "sliding": self.session_sliding,
                "idle_secs": self.session_idle_secs,
                "max_lifetime_secs": self.session_max_lifetime_secs,
            },
            "features": {
                "roles": self.enable_roles,
                "api_keys": self.enable_api_keys,
                "auditing": self.enable_auditing,
                "oidc": self.enable_oidc,
                "saml": self.enable_saml,
                "scim": self.enable_scim,
                "gdpr": self.enable_gdpr,
                "org_portal": self.enable_org_portal,
                "proxy_apps": self.enable_proxy_apps,
                "bots": self.enable_bots,
                "cimd": self.enable_cimd,
                "dcr": self.enable_dcr,
                "require_dpop_nonce": self.require_dpop_nonce,
                "cleanup_interval_secs": self.cleanup_interval_secs,
            }
        })
    }
}

fn redact_database_url(raw: &str) -> String {
    const PW_MARKER: &str = "VAELSPIRE_REDACTED_PASSWORD";
    let Ok(mut parsed) = url::Url::parse(raw) else {
        return raw.to_owned();
    };
    let had_password = parsed.password().is_some();
    if had_password {
        let _ = parsed.set_password(Some(PW_MARKER));
    }
    let has_secret_query = parsed.query_pairs().any(|(k, _)| {
        let lower = k.to_ascii_lowercase();
        lower == "auth_token" || lower == "token"
    });
    let mut rendered = if has_secret_query {
        let fragment = parsed.fragment().map(ToOwned::to_owned);
        let pairs: Vec<String> = parsed
            .query_pairs()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                if lower == "auth_token" || lower == "token" {
                    format!("{k}=[REDACTED]")
                } else {
                    url::form_urlencoded::Serializer::new(String::new())
                        .append_pair(&k, &v)
                        .finish()
                }
            })
            .collect();
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut out = parsed.to_string();
        out.push('?');
        out.push_str(&pairs.join("&"));
        if let Some(frag) = fragment {
            out.push('#');
            out.push_str(&frag);
        }
        out
    } else {
        parsed.to_string()
    };
    if had_password {
        rendered = rendered.replacen(&format!(":{PW_MARKER}@"), ":[REDACTED]@", 1);
    }
    rendered
}

fn opt_str(cfg: &NeotalesConfig, paths: &[&str]) -> Result<Option<String>, BootstrapConfigError> {
    for path in paths {
        if cfg.has(path)? {
            return Ok(Some(cfg.get::<String>(path)?));
        }
    }
    Ok(None)
}

fn opt_bool(cfg: &NeotalesConfig, paths: &[&str]) -> Result<Option<bool>, BootstrapConfigError> {
    for path in paths {
        if cfg.has(path)? {
            if let Ok(b) = cfg.get::<bool>(path) {
                return Ok(Some(b));
            }
            if let Ok(s) = cfg.get::<String>(path) {
                match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => return Ok(Some(true)),
                    "false" | "0" | "no" => return Ok(Some(false)),
                    _ => {}
                }
            }
            return Ok(Some(cfg.get::<bool>(path)?));
        }
    }
    Ok(None)
}

fn opt_u64(cfg: &NeotalesConfig, paths: &[&str]) -> Result<Option<u64>, BootstrapConfigError> {
    for path in paths {
        if cfg.has(path)? {
            if let Ok(n) = cfg.get::<u64>(path) {
                return Ok(Some(n));
            }
            if let Ok(s) = cfg.get::<String>(path)
                && let Ok(parsed) = s.trim().parse::<u64>()
            {
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

fn opt_str_list(
    cfg: &NeotalesConfig,
    paths: &[&str],
) -> Result<Option<Vec<String>>, BootstrapConfigError> {
    for path in paths {
        if cfg.has(path)? {
            if let Ok(list) = cfg.get::<Vec<String>>(path) {
                return Ok(Some(list));
            }
            let csv = cfg.get::<String>(path)?;
            let parsed = csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod db_url_tests {
    use super::VaelspireBootstrapConfig;

    #[test]
    fn bootstrap_config_routes_database_url_schemes() {
        let mut cfg = VaelspireBootstrapConfig::for_testing();
        assert!(cfg.dbapi_config().is_ok());

        cfg.database_url = "sqlite:///tmp/vaelspire-test.db".to_owned();
        assert!(cfg.dbapi_config().is_ok());

        cfg.database_url = "postgres://app:secret@db.internal:5432/vaelspire".to_owned();
        assert_eq!(cfg.dbapi_config().is_ok(), cfg!(feature = "postgres"));

        cfg.database_url = "mysql://app:secret@db.internal:3306/vaelspire".to_owned();
        assert_eq!(cfg.dbapi_config().is_ok(), cfg!(feature = "mysql"));

        cfg.database_url = "mssql://sa:Strong!Pass@db.internal:1433/vaelspire".to_owned();
        assert_eq!(cfg.dbapi_config().is_ok(), cfg!(feature = "mssql"));

        cfg.database_url =
            "sqlserver://sa:Strong!Pass@127.0.0.1:1433/vaelspire?tls=plaintext_loopback".to_owned();
        assert_eq!(cfg.dbapi_config().is_ok(), cfg!(feature = "mssql"));

        cfg.database_url = "libsql://vaelspire.turso.io?auth_token=secret".to_owned();
        assert_eq!(cfg.dbapi_config().is_ok(), cfg!(feature = "libsql"));

        cfg.database_url = "d1://VAELSPIRE_DB".to_owned();
        assert_eq!(cfg.dbapi_config().is_ok(), cfg!(feature = "d1"));
    }

    #[test]
    fn redact_database_url_redacts_passwords_and_tokens() {
        let redacted = super::redact_database_url(
            "libsql://db.turso.io?auth_token=SecretJwt123&max_connections=8",
        );
        assert!(!redacted.contains("SecretJwt123"));
        assert!(redacted.contains("auth_token=[REDACTED]"));
        assert!(redacted.contains("max_connections=8"));

        let redacted_token = super::redact_database_url("https://db.turso.io?token=TopSecret");
        assert!(!redacted_token.contains("TopSecret"));
        assert!(redacted_token.contains("token=[REDACTED]"));

        let redacted_pw = super::redact_database_url("postgres://user:MyPass@localhost/db");
        assert!(!redacted_pw.contains("MyPass"));
        assert!(redacted_pw.contains("[REDACTED]"));
    }

    #[test]
    fn opt_bool_parses_string_booleans_from_env_layer() {
        use neotales_config::{Builder, Value};
        use vaelx_laravel_config::NeotalesConfig;

        let raw = Builder::new()
            .memory(
                "env",
                Value::map([
                    ("VAELSPIRE_COOKIE_SECURE", Value::from("false")),
                    ("VAELSPIRE_ENABLE_ROLES", Value::from("0")),
                    ("VAELSPIRE_SESSION_SLIDING", Value::from("yes")),
                ]),
            )
            .build()
            .expect("build test config");
        let ncfg = NeotalesConfig::new(raw);
        let parsed =
            VaelspireBootstrapConfig::from_neotales_config(&ncfg).expect("parse string booleans");
        assert!(!parsed.cookie_secure);
        assert!(!parsed.enable_roles);
        assert!(parsed.session_sliding);
    }
}
