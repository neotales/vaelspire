#![forbid(unsafe_code)]
//! Vaelspire CLI parsing, layered `neotales-config` loading, and administrative commands.

pub mod mgmt;
pub mod status;

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use neotales_config::{Builder, DotenvFile, Environment, TomlFile, Value};
use serde_json::json;
use vaelspire_app::{
    IpCidr, IpSource, RouteEntry, UiMode, VaelspireBootstrapConfig, build_application,
};
use vaelx_auth_core::privacy::{AuditIpMode, PiiLogMode};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_config::NeotalesConfig;
use vaelx_laravel_dbapi::DbapiManager;

use mgmt::{
    AlertAction, AlertSinkArgs, AuditAction, OrgAction, ProxyAction, RbacAction, UserAction,
    bootstrap_admin_user, run_alert_action, run_audit_action, run_org_action, run_proxy_action,
    run_rbac_action, run_user_action,
};
use status::{StatusArgs, WatchArgs, run_status, run_watch};

/// Structured log output format (`pretty` or `json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum LogFormat {
    /// Human-readable formatted logs (default).
    #[default]
    Pretty,
    /// Structured NDJSON logs for production aggregators.
    Json,
}

/// Top-level `vaelspire` CLI.
#[derive(Debug, Parser)]
#[command(
    name = "vaelspire",
    version,
    about = "Vaelspire Open-Core identity & auth platform over Laravel Rust + neotales-dbapi"
)]
pub struct Cli {
    /// Log output format (`pretty` or `json`).
    #[arg(long, global = true, env = "VAELSPIRE_LOG_FORMAT", value_enum, default_value_t = LogFormat::Pretty)]
    pub log_format: LogFormat,

    /// Global bootstrap and route override options layered via `neotales-config`.
    #[command(flatten)]
    pub bootstrap: BootstrapArgs,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// CLI representation of UI hosting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliUiMode {
    /// Serve embedded `SvelteKit` assets (requires `--features embed-ui`).
    Embedded,
    /// UI hosted on an external CDN / domain.
    External,
    /// Disable UI routes completely.
    ApiOnly,
}

impl From<CliUiMode> for UiMode {
    fn from(value: CliUiMode) -> Self {
        match value {
            CliUiMode::Embedded => Self::Embedded,
            CliUiMode::External => Self::External,
            CliUiMode::ApiOnly => Self::ApiOnly,
        }
    }
}

/// Layered bootstrap overrides passed via CLI flags.
#[derive(Debug, Clone, Default, Args)]
pub struct BootstrapArgs {
    /// Optional TOML configuration file path (defaults to optional `vaelspire.toml`).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Optional dotenv file path (defaults to optional `.env`, read safely via `neotales-config`).
    #[arg(long, global = true)]
    pub env_file: Option<PathBuf>,

    /// Socket address to bind when running `serve`.
    #[arg(long, global = true)]
    pub bind: Option<String>,

    /// External base URL / OIDC & SAML issuer URL.
    #[arg(long, global = true)]
    pub issuer_url: Option<String>,

    /// Database URL or file path (`sqlite://:memory:`, `./vaelspire.db`, `postgres://...`).
    #[arg(long, global = true)]
    pub database_url: Option<String>,

    /// Default tenant slug.
    #[arg(long, global = true)]
    pub tenant: Option<String>,

    /// Relocatable mount prefix for authentication routes (`/sign-in`, `/session`, ...).
    #[arg(long, global = true)]
    pub auth_prefix: Option<String>,

    /// Relocatable mount prefix for OIDC 1.0 endpoints (`/.well-known/openid-configuration`, ...).
    #[arg(long, global = true)]
    pub oidc_prefix: Option<String>,

    /// Relocatable mount prefix for platform endpoints (`/healthz`, `/forward-auth`, `/metrics`, ...).
    #[arg(long, global = true)]
    pub api_prefix: Option<String>,

    /// Mount prefix for embedded Obsidian Forge console UI (`/ui`).
    #[arg(long, global = true)]
    pub ui_prefix: Option<String>,

    /// Console UI hosting mode.
    #[arg(long, value_enum, global = true)]
    pub ui_mode: Option<CliUiMode>,
}

/// Options controlling `vaelspire serve`.
#[derive(Debug, Clone, Default, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServeArgs {
    /// Allow non-`Secure` cookies over plain HTTP (for local development only).
    #[arg(long, env = "VAELSPIRE_INSECURE_HTTP")]
    pub insecure_http: bool,

    /// Shared `Domain` attribute for cross-subdomain cookies (e.g. `.example.com`).
    #[arg(long, env = "VAELSPIRE_COOKIE_DOMAIN")]
    pub cookie_domain: Option<String>,

    /// Login URL returned as `302 Found` `?next=` redirect on unauthenticated browser `/forward-auth`.
    #[arg(long, env = "VAELSPIRE_FORWARD_AUTH_LOGIN_URL")]
    pub forward_auth_login_url: Option<String>,

    /// Header source for trusted client IP extraction (`direct`, `x-forwarded-for`, `cf-connecting-ip`, `forwarded`).
    #[arg(long, env = "VAELSPIRE_IP_SOURCE")]
    pub ip_source: Option<String>,

    /// Trusted reverse-proxy CIDR blocks (repeatable or comma-separated).
    #[arg(
        long = "trusted-proxy",
        env = "VAELSPIRE_TRUSTED_PROXIES",
        value_delimiter = ','
    )]
    pub trusted_proxies: Vec<String>,

    /// Email PII redaction mode (`masked`, `id-only`, or `full`).
    #[arg(long, env = "VAELSPIRE_PII_LOG_MODE")]
    pub pii_log_mode: Option<String>,

    /// IP retention mode in audit logs (`full`, `truncated`, or `none`).
    #[arg(long, env = "VAELSPIRE_AUDIT_IP_MODE")]
    pub audit_ip_mode: Option<String>,

    /// Disable sliding session expiration (fixed TTL instead).
    #[arg(long, env = "VAELSPIRE_SESSION_FIXED")]
    pub session_fixed: bool,

    /// Idle (or fixed) session timeout in seconds.
    #[arg(long, env = "VAELSPIRE_SESSION_IDLE_SECS")]
    pub session_idle_secs: Option<u64>,

    /// Absolute session lifetime ceiling in seconds (`0` disables cap).
    #[arg(long, env = "VAELSPIRE_SESSION_MAX_SECS")]
    pub session_max_secs: Option<u64>,

    /// Optional `WebAuthn` Relying Party ID (defaults to issuer host).
    #[arg(long, env = "VAELSPIRE_RP_ID")]
    pub rp_id: Option<String>,

    /// Optional `WebAuthn` Relying Party origin.
    #[arg(long, env = "VAELSPIRE_RP_ORIGIN")]
    pub rp_origin: Option<String>,

    /// Optional initial admin email to bootstrap idempotently at startup.
    #[arg(long, env = "VAELSPIRE_ADMIN_EMAIL")]
    pub admin_email: Option<String>,

    /// Initial admin password paired with `--admin-email`.
    #[arg(long, env = "VAELSPIRE_ADMIN_PASSWORD")]
    pub admin_password: Option<String>,

    /// Disable RBAC tables and `/admin/rbac/*` endpoints.
    #[arg(long)]
    pub disable_roles: bool,

    /// Disable OIDC 1.0 Identity Provider endpoints.
    #[arg(long)]
    pub disable_oidc: bool,

    /// Disable SAML 2.0 Identity Provider endpoints.
    #[arg(long)]
    pub disable_saml: bool,

    /// Disable SCIM 2.0 directory endpoints.
    #[arg(long)]
    pub disable_scim: bool,

    /// Disable GDPR export and erasure endpoints.
    #[arg(long)]
    pub disable_gdpr: bool,

    /// Disable Org Portal, `DoH` verification, HRD, and upstream SSO endpoints.
    #[arg(long)]
    pub disable_org_portal: bool,

    /// Disable Authentik-style protected sites (`vs_proxy_app`) & `/outpost/{slug}`.
    #[arg(long)]
    pub disable_proxy_apps: bool,

    /// Dedicated bot/agent requests-per-minute cap (`0` disables bot tier).
    #[arg(long, env = "VAELSPIRE_RATE_LIMIT_BOT_PER_MIN")]
    pub rate_limit_bot_per_min: Option<u32>,

    /// Enable gated RFC 7591 Dynamic Client Registration (`POST /oauth2/register`).
    #[arg(long, env = "VAELSPIRE_ENABLE_DCR")]
    pub enable_dcr: bool,

    /// Optional Initial Access Token required by `POST /oauth2/register`.
    #[arg(long, env = "VAELSPIRE_DCR_INITIAL_ACCESS_TOKEN")]
    pub dcr_initial_access_token: Option<String>,

    /// Lifetime in seconds for dynamically registered clients (`0` disables expiry).
    #[arg(long, env = "VAELSPIRE_DCR_CLIENT_TTL_SECS")]
    pub dcr_client_ttl_secs: Option<u64>,

    /// Maximum `POST /oauth2/register` requests per IP per minute (`0` disables limit).
    #[arg(long, env = "VAELSPIRE_RATE_LIMIT_DCR_PER_MIN")]
    pub rate_limit_dcr_per_min: Option<u32>,

    /// Require RFC 9449 §8-9 `DPoP-Nonce` headers on `DPoP`-bound requests.
    #[arg(long, env = "VAELSPIRE_REQUIRE_DPOP_NONCE")]
    pub require_dpop_nonce: bool,

    /// Periodic cleanup interval in seconds for expired bot/agent artifacts (`0` disables).
    #[arg(long, env = "VAELSPIRE_CLEANUP_INTERVAL_SECS")]
    pub cleanup_interval_secs: Option<u64>,

    /// Alerting sink configuration flags.
    #[command(flatten)]
    pub alerts: AlertSinkArgs,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the HTTP server with relocatable routes and layered `neotales-config`.
    Serve(Box<ServeArgs>),
    /// Run pending conditional `neotales-migration` database migrations and exit.
    Migrate,
    /// Generate fresh cryptographic `APP_KEY` and `VAELSPIRE_DIGEST_KEY` secrets.
    Keygen,
    /// Administrative provisioning operations.
    Admin {
        /// Admin sub-action.
        #[command(subcommand)]
        action: AdminAction,
    },
    /// User lifecycle & GDPR management commands.
    User {
        /// User sub-action.
        #[command(subcommand)]
        action: UserAction,
    },
    /// Organization policy, DNS domain & upstream `IdP` commands.
    Org {
        /// Organization sub-action.
        #[command(subcommand)]
        action: OrgAction,
    },
    /// Org-wide and per-app RBAC management commands.
    Rbac {
        /// RBAC sub-action.
        #[command(subcommand)]
        action: RbacAction,
    },
    /// Protected site & embedded reverse-proxy outpost commands.
    Proxy {
        /// Proxy sub-action.
        #[command(subcommand)]
        action: ProxyAction,
    },
    /// Append-only audit log inspection commands.
    Audit {
        /// Audit sub-action.
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Multi-sink alerting diagnostics & test dispatch.
    Alert {
        /// Alert sub-action.
        #[command(subcommand)]
        action: AlertAction,
    },
    /// Probe health, readiness, discovery & Prometheus metrics of a running server.
    Status(StatusArgs),
    /// Continuously poll a running Vaelspire server status.
    Watch(WatchArgs),
    /// Print effective mounted routes honoring configured prefixes.
    Routes {
        /// Output routes as JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Inspect effective configuration & provenance with secrets redacted.
    Config {
        /// Config sub-action.
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Authenticate a local agent/CLI session via RFC 8628 Device Flow (with optional RFC 9449 `DPoP` binding).
    DeviceLogin(DeviceLoginArgs),
    /// Prune expired temporary DCR clients, device codes, agent grants, and expired revocation rows.
    Cleanup(CleanupArgs),
}

/// Arguments for `vaelspire cleanup`.
#[derive(Debug, Args)]
pub struct CleanupArgs {
    /// Emit JSON summary instead of plain text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `vaelspire device-login`.
#[derive(Debug, Clone, Args)]
pub struct DeviceLoginArgs {
    /// Vaelspire OIDC issuer base URL (e.g. `https://auth.example.com`).
    #[arg(long, env = "VAELSPIRE_ISSUER_URL")]
    pub issuer: String,
    /// OAuth `client_id` enabled for RFC 8628 device flow (or CIMD URL).
    #[arg(long)]
    pub client_id: String,
    /// Optional RFC 8707 `resource` target audience URL.
    #[arg(long)]
    pub resource: Option<String>,
    /// Requested whitespace-delimited OAuth scopes.
    #[arg(long, default_value = "openid profile email")]
    pub scope: String,
    /// Bind the issued token to an ephemeral `Ed25519` RFC 9449 `DPoP` proof key.
    #[arg(long)]
    pub dpop: bool,
    /// Optional path to write the issued JSON token response (`chmod 0600` on Unix).
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Maximum polling timeout in seconds before aborting.
    #[arg(long, default_value_t = 300)]
    pub timeout_secs: u64,
}

/// Administrative subcommands.
#[derive(Debug, Subcommand)]
pub enum AdminAction {
    /// Create a tenant administrator user and assign the `admin` role.
    Bootstrap {
        /// Administrator email address.
        #[arg(long, env = "VAELSPIRE_ADMIN_EMAIL")]
        email: String,
        /// Administrator password.
        #[arg(long, env = "VAELSPIRE_ADMIN_PASSWORD")]
        password: String,
    },
    /// Manage global & per-tenant email/domain blocklists and bot-domain rules.
    EmailRules {
        /// Email-rule sub-action.
        #[command(subcommand)]
        action: mgmt::EmailRuleAction,
    },
    /// Inspect or update tenant bot detection & guardrail policy.
    BotPolicy {
        /// Bot-policy sub-action.
        #[command(subcommand)]
        action: mgmt::BotPolicyAction,
    },
    /// Suspend or unsuspend registered bot/agent OAuth clients.
    BotClients {
        /// Bot-client sub-action.
        #[command(subcommand)]
        action: mgmt::BotClientAction,
    },
}

/// Configuration inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Dump effective bootstrap settings (secrets redacted) and key origins.
    Dump,
}

/// Applies `vaelspire serve` CLI flags onto a hydrated [`VaelspireBootstrapConfig`].
///
/// # Errors
/// Returns a descriptive error string if any enum, CIDR, or alert sink option is invalid.
pub fn apply_serve_overrides(
    cfg: &mut VaelspireBootstrapConfig,
    serve: &ServeArgs,
) -> Result<(), String> {
    if serve.insecure_http {
        cfg.cookie_secure = false;
    }
    if let Some(domain) = serve.cookie_domain.as_deref().map(str::trim)
        && !domain.is_empty()
    {
        cfg.cookie_domain = Some(domain.to_owned());
    }
    if let Some(login_url) = serve.forward_auth_login_url.as_deref().map(str::trim)
        && !login_url.is_empty()
    {
        cfg.forward_auth_login_url = Some(login_url.to_owned());
    }
    if let Some(ref src) = serve.ip_source {
        cfg.ip_source = IpSource::parse(src).ok_or_else(|| format!("unknown ip_source '{src}'"))?;
    }
    if !serve.trusted_proxies.is_empty() {
        let mut parsed = Vec::with_capacity(serve.trusted_proxies.len());
        for raw in &serve.trusted_proxies {
            parsed.push(
                IpCidr::parse(raw).ok_or_else(|| format!("invalid trusted proxy CIDR '{raw}'"))?,
            );
        }
        cfg.trusted_proxies = parsed;
    }
    if let Some(ref mode) = serve.pii_log_mode {
        cfg.pii_log_mode =
            PiiLogMode::parse(mode).ok_or_else(|| format!("unknown pii_log_mode '{mode}'"))?;
    }
    if let Some(ref mode) = serve.audit_ip_mode {
        cfg.audit_ip_mode =
            AuditIpMode::parse(mode).ok_or_else(|| format!("unknown audit_ip_mode '{mode}'"))?;
    }
    if serve.session_fixed {
        cfg.session_sliding = false;
    }
    if let Some(idle) = serve.session_idle_secs {
        cfg.session_idle_secs = idle;
    }
    if let Some(max_s) = serve.session_max_secs {
        cfg.session_max_lifetime_secs = (max_s > 0).then_some(max_s);
    }
    if let Some(ref rp_id) = serve.rp_id {
        cfg.rp_id = Some(rp_id.clone());
    }
    if let Some(ref rp_origin) = serve.rp_origin {
        cfg.rp_origin = Some(rp_origin.clone());
    }
    if let Some(bot_rpm) = serve.rate_limit_bot_per_min {
        cfg.rate_limit_bot_per_min = bot_rpm;
    }
    if serve.enable_dcr {
        cfg.enable_dcr = true;
    }
    if let Some(ref iat) = serve.dcr_initial_access_token {
        let trimmed = iat.trim();
        if !trimmed.is_empty() {
            cfg.dcr_initial_access_token = Some(trimmed.to_owned());
        }
    }
    if let Some(ttl) = serve.dcr_client_ttl_secs {
        cfg.dcr_client_ttl_secs = ttl;
    }
    if let Some(dcr_rpm) = serve.rate_limit_dcr_per_min {
        cfg.rate_limit_dcr_per_min = dcr_rpm;
    }
    if serve.require_dpop_nonce {
        cfg.require_dpop_nonce = true;
    }
    if let Some(secs) = serve.cleanup_interval_secs {
        cfg.cleanup_interval_secs = secs;
    }
    apply_feature_toggles(cfg, serve);
    if let Some(alerts_cfg) = serve.alerts.to_alerts_config()? {
        cfg.alerts = alerts_cfg;
    }
    Ok(())
}

const fn apply_feature_toggles(cfg: &mut VaelspireBootstrapConfig, serve: &ServeArgs) {
    if serve.disable_roles {
        cfg.enable_roles = false;
    }
    if serve.disable_oidc {
        cfg.enable_oidc = false;
    }
    if serve.disable_saml {
        cfg.enable_saml = false;
    }
    if serve.disable_scim {
        cfg.enable_scim = false;
    }
    if serve.disable_gdpr {
        cfg.enable_gdpr = false;
    }
    if serve.disable_org_portal {
        cfg.enable_org_portal = false;
    }
    if serve.disable_proxy_apps {
        cfg.enable_proxy_apps = false;
    }
}

/// Builds a layered [`NeotalesConfig`] and resolves [`VaelspireBootstrapConfig`].
///
/// # Errors
/// Returns a descriptive error string when a specified file fails to parse or validation fails.
pub fn load_bootstrap_config(
    args: &BootstrapArgs,
) -> Result<(VaelspireBootstrapConfig, NeotalesConfig), String> {
    let mut builder = Builder::new();

    if let Some(env_path) = &args.env_file {
        builder = builder.dotenv_file("dotenv", DotenvFile::new(env_path));
    } else {
        builder = builder.dotenv_file("dotenv", DotenvFile::new(".env").optional(true));
    }

    if let Some(cfg_path) = &args.config {
        builder = builder.toml_file("config-file", TomlFile::new(cfg_path));
    } else {
        builder = builder.toml_file(
            "config-file",
            TomlFile::new("vaelspire.toml").optional(true),
        );
    }

    builder = builder.environment("process-env", Environment::process());

    let cli_pairs = collect_cli_overrides(args);
    if !cli_pairs.is_empty() {
        builder = builder.memory("cli-args", Value::map(cli_pairs));
    }

    let raw_cfg = builder
        .build()
        .map_err(|e| format!("failed to load layered config: {e}"))?;
    let neotales_cfg = NeotalesConfig::new(raw_cfg);
    let bootstrap = VaelspireBootstrapConfig::from_neotales_config(&neotales_cfg)
        .map_err(|e| format!("invalid Vaelspire bootstrap config: {e}"))?;
    Ok((bootstrap, neotales_cfg))
}

fn collect_cli_overrides(args: &BootstrapArgs) -> Vec<(&'static str, Value)> {
    let mut entries: Vec<(&'static str, Value)> = Vec::new();
    let mut route_entries: Vec<(&'static str, Value)> = Vec::new();
    let mut vaelspire_entries: Vec<(&'static str, Value)> = Vec::new();

    if let Some(bind) = &args.bind {
        entries.push(("server", Value::map([("bind", Value::from(bind.as_str()))])));
    }
    if let Some(issuer) = &args.issuer_url {
        vaelspire_entries.push(("issuer_url", Value::from(issuer.as_str())));
    }
    if let Some(db) = &args.database_url {
        vaelspire_entries.push(("database_url", Value::from(db.as_str())));
    }
    if let Some(tenant) = &args.tenant {
        vaelspire_entries.push(("tenant_slug", Value::from(tenant.as_str())));
    }
    if !vaelspire_entries.is_empty() {
        entries.push(("vaelspire", Value::map(vaelspire_entries)));
    }

    if let Some(p) = &args.auth_prefix {
        route_entries.push(("auth_prefix", Value::from(p.as_str())));
    }
    if let Some(p) = &args.oidc_prefix {
        route_entries.push(("oidc_prefix", Value::from(p.as_str())));
    }
    if let Some(p) = &args.api_prefix {
        route_entries.push(("api_prefix", Value::from(p.as_str())));
    }
    if let Some(p) = &args.ui_prefix {
        route_entries.push(("ui_prefix", Value::from(p.as_str())));
    }
    if let Some(mode) = args.ui_mode {
        let label = UiMode::from(mode).as_str();
        route_entries.push(("ui_mode", Value::from(label)));
    }
    if !route_entries.is_empty() {
        entries.push(("routes", Value::map(route_entries)));
    }

    entries
}

/// Generates fresh `APP_KEY` and `VAELSPIRE_DIGEST_KEY` formatted for `.env` or TOML.
///
/// # Errors
/// Returns an error if OS cryptographic randomness fails.
pub fn generate_keygen_output() -> Result<String, String> {
    use std::fmt::Write as _;
    let (app_key, digest_key) =
        VaelspireBootstrapConfig::random_keys().map_err(|e| e.to_string())?;
    let mut digest_hex = String::with_capacity(64);
    for b in digest_key {
        let _ = write!(digest_hex, "{b:02x}");
    }
    Ok(format!(
        "APP_KEY={app_key}\nVAELSPIRE_DIGEST_KEY={digest_hex}\n"
    ))
}

/// Formats effective routes either as JSON or aligned plain-text lines.
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn format_routes(cfg: &VaelspireBootstrapConfig, as_json: bool) -> Result<String, String> {
    let entries: Vec<RouteEntry> = cfg.routes.describe_routes(
        cfg.enable_api_keys,
        cfg.enable_roles,
        cfg.enable_oidc,
        cfg.enable_saml,
        cfg.enable_scim,
        cfg.enable_gdpr,
    );
    if as_json {
        serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())
    } else {
        use std::fmt::Write as _;
        let mut out = String::new();
        for entry in entries {
            let _ = writeln!(
                out,
                "[{:<8}] {:<6} {:<42} {}",
                entry.group, entry.method, entry.path, entry.description
            );
        }
        Ok(out)
    }
}

/// Formats redacted configuration and provenance origins from [`NeotalesConfig`].
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn format_config_dump(
    cfg: &VaelspireBootstrapConfig,
    neotales: &NeotalesConfig,
) -> Result<String, String> {
    let tracked_keys = [
        "app.name",
        "app.env",
        "app.url",
        "app.key",
        "server.bind",
        "vaelspire.database_url",
        "vaelspire.tenant_slug",
        "vaelspire.digest_key",
        "routes.auth_prefix",
        "routes.oidc_prefix",
        "routes.api_prefix",
        "routes.ui_prefix",
        "routes.ui_mode",
    ];
    let mut origins = BTreeMap::new();
    for key in tracked_keys {
        if let Ok(origin) = neotales.origin(key) {
            origins.insert(key, origin.to_owned());
        }
    }

    let payload = json!({
        "config": cfg.redacted_summary(),
        "origins": origins,
    });
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

/// Executes the parsed CLI command.
///
/// # Errors
/// Returns an error string on configuration, migration, management, or server runtime failure.
pub async fn run_cli_with(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Keygen => {
            let text = generate_keygen_output()?;
            print!("{text}");
            Ok(())
        }
        Command::Routes { json } => {
            let (cfg, _) = load_bootstrap_config(&cli.bootstrap)?;
            let rendered = format_routes(&cfg, json)?;
            print!("{rendered}");
            Ok(())
        }
        Command::Config {
            action: ConfigAction::Dump,
        } => {
            let (cfg, neotales) = load_bootstrap_config(&cli.bootstrap)?;
            let rendered = format_config_dump(&cfg, &neotales)?;
            println!("{rendered}");
            Ok(())
        }
        Command::Migrate => {
            let (cfg_snap, app) = mgmt::boot_cli_runtime(&cli.bootstrap).await?;
            let dbapi = app.resolve::<DbapiManager>().await;
            let auth = app.resolve::<VaelAuth>().await;
            let has_pool = dbapi.default_pool().is_ok();
            let plan = vaelspire_app::migrations::build_vaelspire_migration_registry(&cfg_snap)
                .map_err(|e| e.to_string())?
                .plan(&dbapi, None)
                .await
                .map_err(|e| e.to_string())?;
            let summary: Vec<String> = plan
                .modules
                .iter()
                .map(|(m, st)| format!("{m}={st:?}"))
                .collect();
            println!(
                "Migrations verified (dbapi_pool={has_pool}, tenant_id={}, modules=[{}])",
                auth.tenant_id(),
                summary.join(", ")
            );
            dbapi.close();
            Ok(())
        }
        Command::Admin { action } => match action {
            AdminAction::Bootstrap { email, password } => {
                let (_, app) = mgmt::boot_cli_runtime(&cli.bootstrap).await?;
                let dbapi = app.resolve::<DbapiManager>().await;
                let auth = app.resolve::<VaelAuth>().await;
                let (uid, created) = bootstrap_admin_user(&auth, &email, &password).await?;
                println!(
                    "Bootstrapped admin user id={uid} tenant_id={} created={created}",
                    auth.tenant_id()
                );
                dbapi.close();
                Ok(())
            }
            AdminAction::EmailRules { action } => {
                mgmt::run_email_rule_action(&cli.bootstrap, action).await
            }
            AdminAction::BotPolicy { action } => {
                mgmt::run_bot_policy_action(&cli.bootstrap, action).await
            }
            AdminAction::BotClients { action } => {
                mgmt::run_bot_client_action(&cli.bootstrap, action).await
            }
        },
        Command::User { action } => run_user_action(&cli.bootstrap, action).await,
        Command::Org { action } => run_org_action(&cli.bootstrap, action).await,
        Command::Rbac { action } => run_rbac_action(&cli.bootstrap, action).await,
        Command::Proxy { action } => run_proxy_action(&cli.bootstrap, action).await,
        Command::Audit { action } => run_audit_action(&cli.bootstrap, action).await,
        Command::Alert { action } => run_alert_action(&cli.bootstrap, action).await,
        Command::Status(args) => run_status(&args).await,
        Command::Watch(args) => run_watch(&args).await,
        Command::Serve(serve_args) => run_serve(&cli.bootstrap, &serve_args).await,
        Command::DeviceLogin(args) => run_device_login(&args).await,
        Command::Cleanup(args) => run_cleanup(&cli.bootstrap, &args).await,
    }
}

/// Builds a compact RFC 9449 `DPoP` (`EdDSA`) proof JWT and returns `(proof_jwt, public_jwk, jkt)`.
///
/// # Errors
/// Returns an error string on RNG, key, or JSON serialization failure.
/// Builds an Ed25519 `DPoP` proof JWT (`typ: "dpop+jwt"`, `alg: "EdDSA"`).
///
/// # Errors
///
/// Returns an error string on RNG, key, or JSON serialization failure.
pub fn build_dpop_proof_ed25519(
    signing_key: &ed25519_dalek::SigningKey,
    htm: &str,
    htu: &str,
    access_token: Option<&str>,
) -> Result<(String, serde_json::Value, String), String> {
    build_dpop_proof_ed25519_with_nonce(signing_key, htm, htu, access_token, None)
}

/// Builds an Ed25519 `DPoP` proof JWT with an optional RFC 9449 `nonce` claim.
///
/// # Errors
///
/// Returns an error string on RNG, key, or JSON serialization failure.
pub fn build_dpop_proof_ed25519_with_nonce(
    signing_key: &ed25519_dalek::SigningKey,
    htm: &str,
    htu: &str,
    access_token: Option<&str>,
    nonce: Option<&str>,
) -> Result<(String, serde_json::Value, String), String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::Signer as _;
    use sha2::{Digest as _, Sha256};

    let vk = signing_key.verifying_key();
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(vk.to_bytes()),
    });
    let jkt = vaelspire_app::agent_oauth::compute_jwk_thumbprint(&jwk).map_err(str::to_owned)?;
    let mut jti_raw = [0_u8; 16];
    getrandom::fill(&mut jti_raw).map_err(|e| format!("RNG error: {e}"))?;
    let jti = URL_SAFE_NO_PAD.encode(jti_raw);
    let iat = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));

    let hdr = json!({
        "typ": "dpop+jwt",
        "alg": "EdDSA",
        "jwk": jwk,
    });
    let mut payload = json!({
        "htm": htm,
        "htu": htu,
        "iat": iat,
        "jti": jti,
    });
    if let Some(tok) = access_token
        && let Some(obj) = payload.as_object_mut()
    {
        let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));
        obj.insert("ath".to_owned(), json!(ath));
    }
    if let Some(n) = nonce
        && !n.trim().is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("nonce".to_owned(), json!(n.trim()));
    }

    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).map_err(|e| e.to_string())?);
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).map_err(|e| e.to_string())?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig: ed25519_dalek::Signature = signing_key.sign(signing_input.as_bytes());
    let proof = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    Ok((proof, jwk, jkt))
}

fn write_device_login_output(
    out_path: Option<&std::path::Path>,
    rendered: &str,
) -> Result<(), String> {
    let Some(path) = out_path else {
        println!("{rendered}");
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
        f.write_all(rendered.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, rendered.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    }
    Ok(())
}

async fn request_device_authorization(
    client: &reqwest::Client,
    dev_url: &str,
    args: &DeviceLoginArgs,
) -> Result<serde_json::Value, String> {
    let mut form = vec![
        ("client_id", args.client_id.as_str()),
        ("scope", args.scope.as_str()),
    ];
    if let Some(ref res) = args.resource {
        form.push(("resource", res.as_str()));
    }
    let dev_resp = client
        .post(dev_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("device authorization request failed: {e}"))?;
    if !dev_resp.status().is_success() {
        let status = dev_resp.status();
        let body = dev_resp.text().await.unwrap_or_default();
        return Err(format!("device authorization returned {status}: {body}"));
    }
    dev_resp
        .json()
        .await
        .map_err(|e| format!("invalid device authorization response: {e}"))
}

async fn run_device_login(args: &DeviceLoginArgs) -> Result<(), String> {
    let base = args.issuer.trim_end_matches('/');
    let dev_url = format!("{base}/oauth2/device_authorization");
    let token_url = format!("{base}/oauth2/token");
    let client = reqwest::Client::new();
    let dev_json = request_device_authorization(&client, &dev_url, args).await?;
    let device_code = dev_json["device_code"]
        .as_str()
        .ok_or_else(|| "missing device_code in response".to_owned())?;
    let user_code = dev_json["user_code"].as_str().unwrap_or("");
    let uri = dev_json["verification_uri_complete"]
        .as_str()
        .or_else(|| dev_json["verification_uri"].as_str())
        .unwrap_or("");
    let mut interval = dev_json["interval"].as_u64().unwrap_or(5).max(1);

    eprintln!("Verify this login in your browser:\n  URL:  {uri}\n  Code: {user_code}");

    let dpop_key = if args.dpop {
        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("RNG error: {e}"))?;
        Some(ed25519_dalek::SigningKey::from_bytes(&seed))
    } else {
        None
    };

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(args.timeout_secs.max(10));
    let mut dpop_nonce: Option<String> = None;
    let mut skip_sleep = false;
    loop {
        if std::time::Instant::now() >= deadline {
            return Err("timed out waiting for device authorization approval".to_owned());
        }
        if !skip_sleep {
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        }
        skip_sleep = false;

        let mut req = client.post(&token_url).form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", args.client_id.as_str()),
        ]);
        let mut dpop_jkt_opt = None;
        if let Some(ref key) = dpop_key {
            let (proof, _, jkt) = build_dpop_proof_ed25519_with_nonce(
                key,
                "POST",
                &token_url,
                None,
                dpop_nonce.as_deref(),
            )?;
            req = req.header("DPoP", proof);
            dpop_jkt_opt = Some(jkt);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("token poll request failed: {e}"))?;
        if let Some(hdr_nonce) = resp
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            dpop_nonce = Some(hdr_nonce.to_owned());
        }
        if resp.status().is_success() {
            let mut tok_json: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("invalid token response JSON: {e}"))?;
            if let Some(jkt) = dpop_jkt_opt
                && let Some(obj) = tok_json.as_object_mut()
            {
                obj.insert("dpop_jkt".to_owned(), json!(jkt));
            }
            let rendered = serde_json::to_string_pretty(&tok_json).map_err(|e| e.to_string())?;
            return write_device_login_output(args.output.as_deref(), &rendered);
        }
        let err_json: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
        let err_code = err_json["error"].as_str().unwrap_or("");
        if err_code == "use_dpop_nonce" && dpop_nonce.is_some() {
            skip_sleep = true;
        } else if err_code == "slow_down" {
            interval += 5;
        } else if err_code != "authorization_pending" {
            return Err(format!("device token exchange failed: {err_json}"));
        }
    }
}

async fn run_cleanup(bootstrap: &BootstrapArgs, args: &CleanupArgs) -> Result<(), String> {
    let (_, app) = mgmt::boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let report = vaelspire_app::cleanup_expired_bot_artifacts(
        &*pool,
        None,
        vaelx_auth_core::Timestamp::now_utc(),
    )
    .await;
    dbapi.close();
    if args.json {
        let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "Cleaned up {} expired bot artifact(s) (dcr_clients={}, device_codes={}, agent_grants={}, revoked_tokens={})",
            report.total(),
            report.expired_dcr_clients,
            report.expired_device_codes,
            report.expired_agent_grants,
            report.expired_revoked_tokens,
        );
    }
    Ok(())
}

async fn run_serve(bootstrap: &BootstrapArgs, serve_args: &ServeArgs) -> Result<(), String> {
    let (mut cfg, _) = load_bootstrap_config(bootstrap)?;
    apply_serve_overrides(&mut cfg, serve_args)?;
    let bind_addr = cfg.bind_addr;
    let enable_bots = cfg.enable_bots;
    let cleanup_interval_secs = cfg.cleanup_interval_secs;
    let app = build_application(cfg).map_err(|e| e.to_string())?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let cleanup_handle = if enable_bots && cleanup_interval_secs > 0 {
        let state = app.resolve::<vaelspire_app::VaelspireState>().await;
        let pool_opt = dbapi.default_pool().ok();
        pool_opt.map(|pool| {
            let oidc = state.oidc.clone();
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(cleanup_interval_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let report = vaelspire_app::cleanup_expired_bot_artifacts(
                        &*pool,
                        Some(&oidc),
                        vaelx_auth_core::Timestamp::now_utc(),
                    )
                    .await;
                    if report.total() > 0 {
                        tracing::info!(
                            expired_dcr_clients = report.expired_dcr_clients,
                            expired_device_codes = report.expired_device_codes,
                            expired_agent_grants = report.expired_agent_grants,
                            expired_revoked_tokens = report.expired_revoked_tokens,
                            "pruned expired bot artifacts"
                        );
                    }
                }
            })
        })
    } else {
        None
    };
    if let (Some(email), Some(pw)) = (
        serve_args.admin_email.as_deref(),
        serve_args.admin_password.as_deref(),
    ) {
        let auth = app.resolve::<VaelAuth>().await;
        let _ = bootstrap_admin_user(&auth, email, pw).await?;
    }
    tracing::info!(bind = %bind_addr, "starting Vaelspire server");
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let router = app.into_router();
    let res = laravel::axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("server exited with error: {e}"));
    if let Some(handle) = cleanup_handle {
        handle.abort();
    }
    dbapi.close();
    res
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_emits_base64_app_key_and_64_hex_digest_key() {
        let out = generate_keygen_output().expect("keygen");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("APP_KEY=base64:"));
        let hex_part = lines[1]
            .strip_prefix("VAELSPIRE_DIGEST_KEY=")
            .expect("digest key line");
        assert_eq!(hex_part.len(), 64);
        assert!(hex_part.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn layered_config_loads_toml_and_cli_prefix_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let toml_path = dir.path().join("vaelspire.toml");
        std::fs::write(
            &toml_path,
            r#"
[vaelspire]
tenant_slug = "forge"
database_url = "sqlite://:memory:"
issuer_url = "https://auth.forge.test"

[routes]
auth_prefix = "/auth"
"#,
        )
        .expect("write toml");

        let cli = Cli::try_parse_from([
            "vaelspire",
            "--config",
            toml_path.to_str().unwrap(),
            "--auth-prefix",
            "/identity",
            "--api-prefix",
            "/platform",
            "routes",
        ])
        .expect("parse cli");

        let (cfg, neotales) = load_bootstrap_config(&cli.bootstrap).expect("load config");
        assert_eq!(cfg.tenant_slug, "forge");
        assert_eq!(cfg.routes.auth_prefix, "/identity");
        assert_eq!(cfg.routes.api_prefix, "/platform");

        let routes_txt = format_routes(&cfg, false).expect("format routes");
        assert!(routes_txt.contains("/identity/sign-in"));
        assert!(routes_txt.contains("/platform/forward-auth"));

        let dump = format_config_dump(&cfg, &neotales).expect("config dump");
        assert!(dump.contains("\"[REDACTED]\""));
        assert!(dump.contains("https://auth.forge.test"));
    }

    #[test]
    fn serve_flags_parse_and_override_security_and_session_policy() {
        let cli = Cli::try_parse_from([
            "vaelspire",
            "serve",
            "--insecure-http",
            "--cookie-domain",
            ".acme.test",
            "--forward-auth-login-url",
            "https://auth.acme.test/ui/login",
            "--ip-source",
            "x-forwarded-for",
            "--trusted-proxy",
            "10.0.0.0/8",
            "--pii-log-mode",
            "id-only",
            "--audit-ip-mode",
            "truncated",
            "--session-fixed",
            "--session-idle-secs",
            "1800",
            "--session-max-secs",
            "7200",
            "--disable-proxy-apps",
            "--enable-dcr",
            "--dcr-initial-access-token",
            "iat-cli-secret",
            "--dcr-client-ttl-secs",
            "3600",
            "--rate-limit-dcr-per-min",
            "5",
        ])
        .expect("parse serve cli");

        let Command::Serve(serve_args) = cli.command else {
            panic!("expected serve command");
        };
        let mut cfg = VaelspireBootstrapConfig::for_testing();
        apply_serve_overrides(&mut cfg, &serve_args).expect("apply overrides");

        assert!(!cfg.cookie_secure);
        assert_eq!(cfg.cookie_domain.as_deref(), Some(".acme.test"));
        assert_eq!(
            cfg.forward_auth_login_url.as_deref(),
            Some("https://auth.acme.test/ui/login")
        );
        assert_eq!(cfg.ip_source, IpSource::XForwardedFor);
        assert_eq!(cfg.trusted_proxies.len(), 1);
        assert_eq!(cfg.pii_log_mode, PiiLogMode::IdOnly);
        assert_eq!(cfg.audit_ip_mode, AuditIpMode::Truncated);
        assert!(!cfg.session_sliding);
        assert_eq!(cfg.session_idle_secs, 1800);
        assert_eq!(cfg.session_max_lifetime_secs, Some(7200));
        assert!(!cfg.enable_proxy_apps);
        assert!(cfg.enable_dcr);
        assert_eq!(
            cfg.dcr_initial_access_token.as_deref(),
            Some("iat-cli-secret")
        );
        assert_eq!(cfg.dcr_client_ttl_secs, 3600);
        assert_eq!(cfg.rate_limit_dcr_per_min, 5);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cli_management_user_org_rbac_proxy_and_audit_work_against_sqlite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cli-mgmt.sqlite");
        let db_url = format!("sqlite://{}", db_path.display());

        for argv in [
            vec!["vaelspire", "--database-url", &db_url, "migrate"],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "user",
                "create",
                "--email",
                "cli-op@acme.test",
                "--password",
                "CliOperatorPass123!",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "user",
                "list",
                "--json",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "org",
                "policy-set",
                "--email-policy",
                "business_domains_only",
            ],
            vec!["vaelspire", "--database-url", &db_url, "org", "policy-show"],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "rbac",
                "role-create",
                "--name",
                "outpost-admin",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "proxy",
                "create",
                "--slug",
                "grafana",
                "--name",
                "Grafana",
                "--host",
                "grafana.acme.test",
                "--upstream-url",
                "http://127.0.0.1:3000",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "proxy",
                "list",
                "--json",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "audit",
                "tail",
                "--json",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "user",
                "list",
                "--bots-only",
                "--json",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "admin",
                "bot-policy",
                "set",
                "--block-known-bot-domains",
                "false",
                "--bot-rate-limit-per-min",
                "45",
                "--max-token-ttl-secs",
                "900",
                "--forbidden-scopes",
                "admin,scim",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "admin",
                "bot-policy",
                "show",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "admin",
                "email-rules",
                "add",
                "--kind",
                "block_domain",
                "--pattern",
                "*.blocked-cli.test",
            ],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "admin",
                "email-rules",
                "list",
            ],
        ] {
            let cli = Cli::try_parse_from(argv).expect("parse mgmt command");
            run_cli_with(cli).await.expect("execute mgmt command");
        }
    }

    #[test]
    fn device_login_args_and_ed25519_dpop_proof_sign_and_verify() {
        let cli = Cli::try_parse_from([
            "vaelspire",
            "device-login",
            "--issuer",
            "https://auth.acme.test",
            "--client-id",
            "cursor-mcp",
            "--resource",
            "https://mcp.acme.test",
            "--scope",
            "openid agent:read",
            "--dpop",
            "--timeout-secs",
            "120",
        ])
        .expect("parse device-login");
        let Command::DeviceLogin(dl) = cli.command else {
            panic!("expected device-login command");
        };
        assert_eq!(dl.issuer, "https://auth.acme.test");
        assert_eq!(dl.client_id, "cursor-mcp");
        assert!(dl.dpop);

        let key = ed25519_dalek::SigningKey::from_bytes(&[0x19_u8; 32]);
        let (proof, jwk, jkt) = build_dpop_proof_ed25519(
            &key,
            "POST",
            "https://auth.acme.test/oauth2/token",
            Some("tok-abc"),
        )
        .expect("build dpop proof");
        let recomputed =
            vaelspire_app::agent_oauth::compute_jwk_thumbprint(&jwk).expect("thumbprint");
        assert_eq!(jkt, recomputed);
        let (hdr, pay) = vaelspire_app::agent_oauth::verify_jws_with_jwk(&proof, &jwk, &["EdDSA"])
            .expect("verify proof signature");
        assert_eq!(hdr["typ"], "dpop+jwt");
        assert_eq!(pay["htm"], "POST");
        assert_eq!(pay["htu"], "https://auth.acme.test/oauth2/token");
        assert!(pay["ath"].as_str().is_some());

        let (proof_n, _, _) = build_dpop_proof_ed25519_with_nonce(
            &key,
            "POST",
            "https://auth.acme.test/oauth2/token",
            Some("tok-abc"),
            Some("srv-nonce-42"),
        )
        .expect("build dpop proof with nonce");
        let (_, pay_n) =
            vaelspire_app::agent_oauth::verify_jws_with_jwk(&proof_n, &jwk, &["EdDSA"])
                .expect("verify nonced proof");
        assert_eq!(pay_n["nonce"], "srv-nonce-42");
    }

    #[tokio::test]
    async fn cli_cleanup_block_bots_and_serve_dpop_nonce_flags_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cli-cleanup.sqlite");
        let db_url = format!("sqlite://{}", db_path.display());

        let serve_cli = Cli::try_parse_from([
            "vaelspire",
            "--database-url",
            &db_url,
            "serve",
            "--insecure-http",
            "--require-dpop-nonce",
            "--cleanup-interval-secs",
            "60",
        ])
        .expect("parse serve");
        let Command::Serve(serve_args) = serve_cli.command else {
            panic!("expected serve");
        };
        let (mut cfg, _) = load_bootstrap_config(&serve_cli.bootstrap).expect("bootstrap");
        apply_serve_overrides(&mut cfg, &serve_args).expect("overrides");
        assert!(cfg.require_dpop_nonce);
        assert_eq!(cfg.cleanup_interval_secs, 60);

        for args in [
            vec!["vaelspire", "--database-url", &db_url, "migrate"],
            vec![
                "vaelspire",
                "--database-url",
                &db_url,
                "proxy",
                "create",
                "--slug",
                "human-app",
                "--name",
                "Human App",
                "--host",
                "human.acme.test",
                "--block-bots",
            ],
            vec!["vaelspire", "--database-url", &db_url, "cleanup", "--json"],
        ] {
            let parsed = Cli::try_parse_from(args).expect("parse cli");
            run_cli_with(parsed).await.expect("run cli");
        }

        let (_, app) = mgmt::boot_cli_runtime(
            &Cli::try_parse_from(["vaelspire", "--database-url", &db_url, "status"])
                .unwrap()
                .bootstrap,
        )
        .await
        .expect("boot");
        let dbapi = app.resolve::<DbapiManager>().await;
        let auth = app.resolve::<VaelAuth>().await;
        let pool = dbapi.default_pool().expect("pool");
        let apps = vaelspire_app::proxy::list_proxy_apps_for_tenant(&*pool, auth.tenant_id())
            .await
            .expect("list proxy apps");
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].slug, "human-app");
        assert!(!apps[0].allow_bots);
    }
}
