//! Administrative, directory, RBAC, protected-site, audit, and alerting CLI handlers.
//!
//! Operates through Vaelspire's `laravel-rust` container + `neotales-dbapi` pool and
//! layered `neotales-config` loader, ensuring PostgreSQL and `SQLite` parity without `SQLx`.

use std::collections::BTreeMap;

use clap::{Args, Subcommand};
use neotales_dbapi::Pool;
use neotales_notification_sinks::{AlertEvent, AlertsConfig, Severity, SinkConfig, SinkRuleConfig};
use serde_json::json;
use vaelspire_app::VaelspireBootstrapConfig;
use vaelspire_app::bots::{
    AccountKind, BotPolicy, BotSignal, EmailRuleKind, create_email_rule, delete_email_rule,
    list_email_rules, load_bot_policy, load_client_meta, load_user_account_meta_batch,
    revoke_sessions_and_keys_for_pattern, save_bot_policy, save_client_meta, set_user_account_kind,
};
use vaelspire_app::ext_store::{
    decode_id_cell, exec, exec_insert_ignore, exec_upsert, fetch_all, i64_param, id_param,
    opt_text_param, text_param,
};
use vaelspire_app::gdpr::{build_user_export, erase_user_gdpr};
use vaelspire_app::org::{EmailPolicy, load_org_policy};
use vaelspire_app::proxy::list_proxy_apps_for_tenant;
use vaelspire_app::rbac::resolve_effective_access;
use vaelx_auth_core::privacy::format_email_for_log;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::{AuthStore as _, VaelAuth, VaelAuthExt as _};
use vaelx_laravel_config::NeotalesConfigExt as _;
use vaelx_laravel_dbapi::{DbapiExt as _, DbapiManager};
use zeroize::Zeroizing;

use crate::{BootstrapArgs, load_bootstrap_config};

/// Alerting sink configuration flags shared by `vaelspire serve` and `vaelspire alert test`.
#[derive(Debug, Clone, Default, Args)]
pub struct AlertSinkArgs {
    /// Generic JSON webhook URL for security & anomaly alerts.
    #[arg(long, env = "VAELSPIRE_ALERT_WEBHOOK_URL")]
    pub alert_webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret for the generic webhook sink.
    #[arg(long, env = "VAELSPIRE_ALERT_WEBHOOK_SECRET")]
    pub alert_webhook_secret: Option<String>,
    /// Slack Incoming Webhook URL for alerts.
    #[arg(long, env = "VAELSPIRE_ALERT_SLACK_URL")]
    pub alert_slack_url: Option<String>,
    /// Discord Webhook URL for alerts.
    #[arg(long, env = "VAELSPIRE_ALERT_DISCORD_URL")]
    pub alert_discord_url: Option<String>,
    /// Full ntfy topic URL (e.g. `https://ntfy.sh/vaelspire-alerts`).
    #[arg(long, env = "VAELSPIRE_ALERT_NTFY_URL")]
    pub alert_ntfy_url: Option<String>,
    /// Minimum severity to dispatch alerts (`info`, `warn`, or `critical`).
    #[arg(long, env = "VAELSPIRE_ALERT_MIN_SEVERITY", default_value = "warn")]
    pub alert_min_severity: String,
}

impl AlertSinkArgs {
    /// Builds an optional [`AlertsConfig`] when any sink URL is set.
    ///
    /// # Errors
    /// Returns an error if `alert_min_severity` is invalid.
    pub fn to_alerts_config(&self) -> Result<Option<AlertsConfig>, String> {
        let min_severity: Severity = if self.alert_min_severity.trim().is_empty() {
            Severity::Warn
        } else {
            self.alert_min_severity
                .parse()
                .map_err(|e| format!("invalid alert min severity: {e}"))?
        };

        let mut sinks = Vec::new();
        if let Some(url) = self.alert_webhook_url.as_deref().filter(|s| !s.is_empty()) {
            sinks.push(SinkRuleConfig {
                min_severity,
                categories: Vec::new(),
                max_retries: 2,
                sink: SinkConfig::Webhook {
                    name: "webhook".to_owned(),
                    url: url.to_owned(),
                    signing_secret: self.alert_webhook_secret.clone(),
                    headers: BTreeMap::new(),
                },
            });
        }
        if let Some(url) = self.alert_slack_url.as_deref().filter(|s| !s.is_empty()) {
            sinks.push(SinkRuleConfig {
                min_severity,
                categories: Vec::new(),
                max_retries: 2,
                sink: SinkConfig::Slack {
                    name: "slack".to_owned(),
                    webhook_url: url.to_owned(),
                    channel: None,
                },
            });
        }
        if let Some(url) = self.alert_discord_url.as_deref().filter(|s| !s.is_empty()) {
            sinks.push(SinkRuleConfig {
                min_severity,
                categories: Vec::new(),
                max_retries: 2,
                sink: SinkConfig::Discord {
                    name: "discord".to_owned(),
                    webhook_url: url.to_owned(),
                    username: Some("Vaelspire".to_owned()),
                },
            });
        }
        if let Some(url) = self.alert_ntfy_url.as_deref().filter(|s| !s.is_empty()) {
            sinks.push(SinkRuleConfig {
                min_severity,
                categories: Vec::new(),
                max_retries: 2,
                sink: SinkConfig::Ntfy {
                    name: "ntfy".to_owned(),
                    topic_url: url.to_owned(),
                    bearer_token: None,
                },
            });
        }

        if sinks.is_empty() {
            Ok(None)
        } else {
            Ok(Some(AlertsConfig {
                dedupe_window_secs: 60,
                sinks,
            }))
        }
    }
}

/// User lifecycle & GDPR CLI subcommands (`vaelspire user ...`).
#[derive(Debug, Subcommand)]
pub enum UserAction {
    /// List users in the configured tenant.
    List {
        /// Output JSON instead of aligned rows.
        #[arg(long)]
        json: bool,
        /// Show only bot / service accounts.
        #[arg(long)]
        bots_only: bool,
        /// Maximum number of users to return (1..=500).
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Zero-based row offset for pagination.
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    /// Manually classify a user account (`human`, `bot`, or `service_account`).
    TagBot {
        /// User `UUIDv7`.
        #[arg(long)]
        id: String,
        /// Account kind (`human`, `bot`, `service_account`).
        #[arg(long)]
        kind: String,
    },
    /// Create a new user account (`Argon2id`).
    Create {
        /// User email address.
        #[arg(long)]
        email: String,
        /// Initial password.
        #[arg(long)]
        password: String,
    },
    /// Disable (soft-delete) a user and revoke active sessions.
    Disable {
        /// User `UUIDv7`.
        #[arg(long)]
        id: String,
    },
    /// Reset a user's password directly by administrator.
    ResetPassword {
        /// User `UUIDv7`.
        #[arg(long)]
        id: String,
        /// New password.
        #[arg(long)]
        password: String,
    },
    /// List active sessions for a user.
    Sessions {
        /// User `UUIDv7`.
        #[arg(long)]
        id: String,
    },
    /// Export a GDPR Article 20 portable JSON bundle for a user.
    Export {
        /// User `UUIDv7`.
        #[arg(long)]
        id: String,
    },
    /// Execute GDPR Article 17 Right to Erasure for a user.
    GdprErase {
        /// User `UUIDv7`.
        #[arg(long)]
        id: String,
    },
}

/// Organization policy, DNS domain & `IdP` CLI subcommands (`vaelspire org ...`).
#[derive(Debug, Subcommand)]
pub enum OrgAction {
    /// Show the current organization policy.
    PolicyShow,
    /// Configure email domain policy and session timeouts.
    PolicySet {
        /// Email policy (`allow_public`, `business_domains_only`, `verified_domains_only`).
        #[arg(long, default_value = "allow_public")]
        email_policy: String,
        /// Enable sliding session expirations.
        #[arg(long, default_value_t = true)]
        sliding: bool,
        /// Idle session timeout in seconds.
        #[arg(long, default_value_t = 86_400)]
        idle_secs: i64,
        /// Absolute session lifetime ceiling in seconds.
        #[arg(long, default_value_t = 604_800)]
        absolute_secs: i64,
        /// Keep local password fallback enabled when SSO exists.
        #[arg(long, default_value_t = true)]
        break_glass: bool,
    },
    /// List registered organization domains.
    DomainList,
    /// Register a domain for DNS TXT verification (`_vaelspire.<domain>`).
    DomainAdd {
        /// Domain hostname (e.g. `acme.com`).
        #[arg(long)]
        domain: String,
    },
    /// List configured upstream identity providers.
    IdpList,
}

/// Org-wide and per-app RBAC CLI subcommands (`vaelspire rbac ...`).
#[derive(Debug, Subcommand)]
pub enum RbacAction {
    /// List defined RBAC roles.
    RoleList,
    /// Create a role (org-wide or scoped to `app_id`).
    RoleCreate {
        /// Role name.
        #[arg(long)]
        name: String,
        /// Optional app identifier scoping this role.
        #[arg(long)]
        app_id: Option<String>,
        /// Optional description.
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Create a permission (org-wide or scoped to `app_id`).
    PermCreate {
        /// Permission name (e.g. `secrets:read`).
        #[arg(long)]
        name: String,
        /// Optional app identifier scoping this permission.
        #[arg(long)]
        app_id: Option<String>,
        /// Optional description.
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Grant an existing permission to a role.
    GrantPerm {
        /// Role `UUIDv7`.
        #[arg(long)]
        role_id: String,
        /// Permission `UUIDv7`.
        #[arg(long)]
        perm_id: String,
    },
    /// Assign a role directly to a user.
    AssignUser {
        /// User `UUIDv7`.
        #[arg(long)]
        user_id: String,
        /// Role `UUIDv7`.
        #[arg(long)]
        role_id: String,
    },
    /// Resolve effective groups, roles, and permissions for a user.
    Effective {
        /// User `UUIDv7`.
        #[arg(long)]
        user_id: String,
        /// Optional `app_id` filter.
        #[arg(long)]
        app_id: Option<String>,
    },
}

/// Protected site & embedded outpost CLI subcommands (`vaelspire proxy ...`).
#[derive(Debug, Subcommand)]
pub enum ProxyAction {
    /// List registered protected sites & reverse-proxy outposts.
    List {
        /// Emit JSON instead of plain-text rows.
        #[arg(long)]
        json: bool,
    },
    /// Register a protected site / outpost (`vs_proxy_app`).
    Create {
        /// Outpost URL slug (used for `/outpost/{slug}`).
        #[arg(long)]
        slug: String,
        /// Human-readable display name.
        #[arg(long)]
        name: String,
        /// External protected hostname (e.g. `grafana.acme.test`).
        #[arg(long)]
        host: String,
        /// Protected path prefix (default `/`).
        #[arg(long, default_value = "/")]
        path_prefix: String,
        /// Optional RBAC `app_id` filter.
        #[arg(long)]
        app_id: Option<String>,
        /// Required roles (repeatable or comma-delimited).
        #[arg(long = "require-role", value_delimiter = ',')]
        required_roles: Vec<String>,
        /// Required groups (repeatable or comma-delimited).
        #[arg(long = "require-group", value_delimiter = ',')]
        required_groups: Vec<String>,
        /// Path prefixes skipping auth (e.g. `/healthz`).
        #[arg(long = "skip-path", value_delimiter = ',')]
        skip_paths: Vec<String>,
        /// Optional upstream URL for `/outpost/{slug}`.
        #[arg(long, default_value = "")]
        upstream_url: String,
        /// Disallow bot and agent principals from accessing this protected site.
        #[arg(long)]
        block_bots: bool,
    },
    /// Remove a protected site by `UUIDv7`.
    Delete {
        /// Proxy app `UUIDv7`.
        #[arg(long)]
        id: String,
    },
}

/// Append-only audit log CLI subcommands (`vaelspire audit ...`).
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// Print recent append-only `auth_audit` entries.
    Tail {
        /// Maximum number of rows to fetch.
        #[arg(long, default_value_t = 25)]
        limit: i64,
        /// Emit JSON array instead of plain text.
        #[arg(long)]
        json: bool,
    },
}

/// Multi-sink alert CLI subcommands (`vaelspire alert ...`).
#[derive(Debug, Subcommand)]
pub enum AlertAction {
    /// Send a synthetic test alert through configured sinks.
    Test {
        /// Alert severity (`info`, `warn`, `critical`).
        #[arg(long, default_value = "warn")]
        severity: String,
        /// Custom alert title.
        #[arg(long, default_value = "Vaelspire synthetic alert")]
        title: String,
        /// Custom summary body.
        #[arg(long, default_value = "Synthetic test triggered via vaelspire CLI")]
        summary: String,
        /// Alert sink configuration flags.
        #[command(flatten)]
        sinks: AlertSinkArgs,
    },
}

pub(crate) async fn boot_cli_runtime(
    bootstrap: &BootstrapArgs,
) -> Result<(VaelspireBootstrapConfig, laravel::Application), String> {
    let (cfg, _) = load_bootstrap_config(bootstrap)?;
    let bridge = cfg.build_config_bridge();
    let db_cfg = cfg.dbapi_config().map_err(|e| e.to_string())?;
    let auth_cfg = cfg.vael_auth_config();
    let app = laravel::Application::configure()
        .with_neotales_config(bridge)
        .map_err(|e| e.to_string())?
        .with_dbapi(db_cfg)
        .with_vael_auth(auth_cfg)
        .create();
    let dbapi = app.resolve::<DbapiManager>().await;
    vaelspire_app::migrations::apply_vaelspire_migrations(&dbapi, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    Ok((cfg, app))
}

/// Idempotently creates or resolves an administrator account and grants the `admin` role.
///
/// # Errors
/// Returns an error if password hashing or user creation fails.
pub async fn bootstrap_admin_user(
    auth: &VaelAuth,
    email: &str,
    password: &str,
) -> Result<(Id, bool), String> {
    let now = Timestamp::now_utc();
    if let Ok(existing) = auth.store().find_user(auth.tenant_id(), email).await {
        let _ = vaelspire_app::rbac::grant_admin_role_by_email(auth, email).await;
        return Ok((existing.id, false));
    }
    let hash = auth
        .hash_password(Zeroizing::new(password.to_owned()))
        .await
        .map_err(|e| format!("password validation/hashing failed: {e:?}"))?;
    let engine = auth.engine();
    let user = engine
        .call()
        .sign_up(auth.tenant_id(), email, &hash, now)
        .await
        .map_err(|e| format!("failed to create admin user: {e:?}"))?;
    let _ = vaelspire_app::rbac::grant_admin_role_by_email(auth, email).await;
    Ok((user.id, true))
}

/// Executes `vaelspire user ...`.
///
/// # Errors
/// Returns a descriptive error string on failure.
pub async fn run_user_action(bootstrap: &BootstrapArgs, action: UserAction) -> Result<(), String> {
    let (cfg, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        UserAction::List {
            json,
            bots_only,
            limit,
            offset,
        } => list_users_cmd(&*pool, &cfg, &auth, json, bots_only, limit, offset).await,
        UserAction::TagBot { id, kind } => {
            let uid = Id::parse_str(&id).map_err(|_| "invalid user id".to_owned())?;
            let acct_kind = AccountKind::parse(&kind)
                .ok_or_else(|| format!("unknown account kind '{kind}'"))?;
            let sig = if acct_kind == AccountKind::Human {
                BotSignal::None
            } else {
                BotSignal::Manual
            };
            let meta =
                set_user_account_kind(&*pool, auth.tenant_id(), uid, acct_kind, sig, "", true)
                    .await
                    .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        UserAction::Create { email, password } => create_user_cmd(&auth, &email, &password).await,
        UserAction::Disable { id } => {
            let uid = Id::parse_str(&id).map_err(|_| "invalid user id".to_owned())?;
            auth.store()
                .delete_user(uid, None, Timestamp::now_utc())
                .await
                .map_err(|e| format!("failed to disable user: {e:?}"))?;
            println!("Disabled user {uid}");
            Ok(())
        }
        UserAction::ResetPassword { id, password } => {
            reset_password_cmd(&auth, &id, &password).await
        }
        UserAction::Sessions { id } => {
            let uid = Id::parse_str(&id).map_err(|_| "invalid user id".to_owned())?;
            let sessions = auth
                .store()
                .list_sessions(uid, Timestamp::now_utc())
                .await
                .map_err(|e| format!("failed to list sessions: {e:?}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "user_id": uid.to_string(),
                    "sessions": sessions.iter().map(|s| json!({
                        "id": s.id.to_string(),
                        "expires_at": s.expires_at.to_string(),
                    })).collect::<Vec<_>>(),
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        UserAction::Export { id } => {
            let uid = Id::parse_str(&id).map_err(|_| "invalid user id".to_owned())?;
            let bundle = build_user_export(&*pool, &auth, auth.tenant_id(), uid)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "user not found".to_owned())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        UserAction::GdprErase { id } => {
            let uid = Id::parse_str(&id).map_err(|_| "invalid user id".to_owned())?;
            let ok = erase_user_gdpr(&*pool, &auth, auth.tenant_id(), uid).await?;
            if !ok {
                return Err("user not found".to_owned());
            }
            println!("Executed GDPR erasure for user {uid}");
            Ok(())
        }
    };
    dbapi.close();
    res
}

async fn list_users_cmd(
    pool: &dyn Pool,
    cfg: &VaelspireBootstrapConfig,
    auth: &VaelAuth,
    as_json: bool,
    bots_only: bool,
    limit: i64,
    offset: i64,
) -> Result<(), String> {
    let tid = id_param(auth.tenant_id()).map_err(|e| e.to_string())?;
    let lim = i64_param(limit.clamp(1, 500)).map_err(|e| e.to_string())?;
    let off = i64_param(offset.max(0)).map_err(|e| e.to_string())?;
    let rows = fetch_all(
        pool,
        "SELECT id, email, status, created_at FROM auth_user WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
        &[tid, lim, off],
    )
    .await
    .map_err(|e| e.to_string())?;
    let ids: Vec<Id> = rows
        .iter()
        .filter_map(|r| decode_id_cell(r, "id").ok())
        .collect();
    let metas = load_user_account_meta_batch(pool, &ids).await;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .filter_map(|r| {
            let uid = decode_id_cell(r, "id").ok()?;
            let email = r.read::<String>("email").unwrap_or_default();
            let status = r.read::<String>("status").unwrap_or_default();
            let kind = metas
                .get(&uid)
                .map_or(AccountKind::Human, |m| m.account_kind);
            if bots_only && !kind.is_bot_or_service() {
                return None;
            }
            Some(json!({
                "id": uid.to_string(),
                "email": format_email_for_log(&email, cfg.pii_log_mode),
                "status": status,
                "account_kind": kind.as_str(),
                "is_bot": kind.is_bot_or_service(),
                "created_at": r.read::<String>("created_at").unwrap_or_default(),
            }))
        })
        .collect();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "users": items })).map_err(|e| e.to_string())?
        );
    } else {
        for u in items {
            println!(
                "{}  {:<10}  {:<15}  {}",
                u["id"].as_str().unwrap_or_default(),
                u["status"].as_str().unwrap_or_default(),
                u["account_kind"].as_str().unwrap_or("human"),
                u["email"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}

/// CLI subcommands for admin email/domain rules (`vaelspire admin email-rules ...`).
#[derive(Debug, Subcommand)]
pub enum EmailRuleAction {
    /// List global and tenant email/domain blocklist and bot-domain rules.
    List,
    /// Add an email or domain rule (`block_email`, `block_domain`, `bot_domain`).
    Add {
        /// Rule kind (`block_email`, `block_domain`, or `bot_domain`).
        #[arg(long)]
        kind: String,
        /// Exact email, exact domain, or `*.suffix` wildcard pattern.
        #[arg(long)]
        pattern: String,
        /// Rule scope (`tenant` or `global`).
        #[arg(long, default_value = "tenant")]
        scope: String,
        /// Optional administrator note.
        #[arg(long, default_value = "")]
        note: String,
        /// Revoke active sessions and API keys matching this rule immediately.
        #[arg(long)]
        revoke_existing: bool,
    },
    /// Remove an email/domain rule by `UUIDv7`.
    Remove {
        /// Rule `UUIDv7`.
        #[arg(long)]
        id: String,
    },
}

/// CLI subcommands for bot policies (`vaelspire admin bot-policy ...`).
#[derive(Debug, Subcommand)]
pub enum BotPolicyAction {
    /// Display the active tenant bot policy.
    Show,
    /// Configure tenant bot blocking & guardrail flags.
    Set {
        /// Reject signups from known bot domains (`mail.grokbot.com`, etc.).
        #[arg(long)]
        block_known_bot_domains: Option<bool>,
        /// Also enforce blocklist/bot-domain blocking on login.
        #[arg(long)]
        block_existing_on_login: Option<bool>,
        /// Block bot accounts and agent JWTs from mutating admin/org control planes.
        #[arg(long)]
        restrict_bot_sensitive_actions: Option<bool>,
        /// Tenant override rate limit (requests/min, `0` = runtime default).
        #[arg(long)]
        bot_rate_limit_per_min: Option<u32>,
        /// Require new bot/agent OAuth clients to specify an owner user ID.
        #[arg(long)]
        require_client_owner: Option<bool>,
        /// Maximum token TTL in seconds for bot/agent principals (`0` disables ceiling).
        #[arg(long)]
        max_token_ttl_secs: Option<u64>,
        /// Comma-delimited scopes forbidden for bot/agent principals (empty string clears).
        #[arg(long, value_delimiter = ',')]
        forbidden_scopes: Option<Vec<String>>,
    },
}

/// CLI subcommands for bot OAuth client lifecycle (`vaelspire admin bot-clients ...`).
#[derive(Debug, Subcommand)]
pub enum BotClientAction {
    /// Suspend an OAuth client and revoke its active agent session grants.
    Suspend {
        /// Target `client_id`.
        #[arg(long)]
        client_id: String,
        /// Suspension reason.
        #[arg(long, default_value = "suspended via CLI")]
        reason: String,
    },
    /// Reactivate a suspended OAuth client.
    Unsuspend {
        /// Target `client_id`.
        #[arg(long)]
        client_id: String,
    },
}

/// Executes `vaelspire admin email-rules ...`.
///
/// # Errors
/// Returns an error string on failure.
pub async fn run_email_rule_action(
    bootstrap: &BootstrapArgs,
    action: EmailRuleAction,
) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        EmailRuleAction::List => {
            let rules = list_email_rules(&*pool, auth.tenant_id())
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "rules": rules }))
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        EmailRuleAction::Add {
            kind,
            pattern,
            scope,
            note,
            revoke_existing,
        } => {
            let rk =
                EmailRuleKind::parse(&kind).ok_or_else(|| format!("invalid rule kind '{kind}'"))?;
            let target_tid = match scope.trim().to_ascii_lowercase().as_str() {
                "global" => Id::nil(),
                "tenant" | "" => auth.tenant_id(),
                _ => return Err("scope must be 'tenant' or 'global'".to_owned()),
            };
            let rule = create_email_rule(&*pool, target_tid, rk, &pattern, &note, None)
                .await
                .map_err(|(m, _)| m.to_owned())?;
            let revoked = if revoke_existing && rk != EmailRuleKind::BotDomain {
                revoke_sessions_and_keys_for_pattern(
                    &*pool,
                    &auth,
                    auth.tenant_id(),
                    rk,
                    &rule.pattern,
                )
                .await
            } else {
                0
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "rule": rule, "revoked_users": revoked }))
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        EmailRuleAction::Remove { id } => {
            let rid = Id::parse_str(&id).map_err(|_| "invalid rule id".to_owned())?;
            let removed = delete_email_rule(&*pool, auth.tenant_id(), rid)
                .await
                .map_err(|e| e.to_string())?;
            if !removed {
                return Err("email rule not found".to_owned());
            }
            println!("Removed email rule {rid}");
            Ok(())
        }
    };
    dbapi.close();
    res
}

/// Executes `vaelspire admin bot-policy ...`.
///
/// # Errors
/// Returns an error string on failure.
pub async fn run_bot_policy_action(
    bootstrap: &BootstrapArgs,
    action: BotPolicyAction,
) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        BotPolicyAction::Show => {
            let p = load_bot_policy(&*pool, auth.tenant_id()).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&p).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        BotPolicyAction::Set {
            block_known_bot_domains,
            block_existing_on_login,
            restrict_bot_sensitive_actions,
            bot_rate_limit_per_min,
            require_client_owner,
            max_token_ttl_secs,
            forbidden_scopes,
        } => {
            let mut p: BotPolicy = load_bot_policy(&*pool, auth.tenant_id()).await;
            if let Some(v) = block_known_bot_domains {
                p.block_known_bot_domains = v;
            }
            if let Some(v) = block_existing_on_login {
                p.block_existing_on_login = v;
            }
            if let Some(v) = restrict_bot_sensitive_actions {
                p.restrict_bot_sensitive_actions = v;
            }
            if let Some(v) = bot_rate_limit_per_min {
                p.bot_rate_limit_per_min = v;
            }
            if let Some(v) = require_client_owner {
                p.require_client_owner = v;
            }
            if let Some(v) = max_token_ttl_secs {
                p.bot_max_token_ttl_secs = v;
            }
            if let Some(list) = forbidden_scopes {
                p.bot_forbidden_scopes = vaelspire_app::bots::normalize_forbidden_scopes(&list);
            }
            save_bot_policy(&*pool, auth.tenant_id(), &p)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&p).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    };
    dbapi.close();
    res
}

/// Executes `vaelspire admin bot-clients ...`.
///
/// # Errors
/// Returns an error string on failure.
pub async fn run_bot_client_action(
    bootstrap: &BootstrapArgs,
    action: BotClientAction,
) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        BotClientAction::Suspend { client_id, reason } => {
            let mut meta = load_client_meta(&*pool, &client_id)
                .await
                .ok_or_else(|| "client metadata not found".to_owned())?;
            if meta.tenant_id != auth.tenant_id() {
                return Err("client belongs to another tenant".to_owned());
            }
            meta.suspended = true;
            meta.suspended_reason = reason;
            save_client_meta(&*pool, &meta)
                .await
                .map_err(|e| e.to_string())?;
            let now_p = text_param(&Timestamp::now_utc().to_string()).map_err(|e| e.to_string())?;
            let tid_p = id_param(auth.tenant_id()).map_err(|e| e.to_string())?;
            let cid_p = text_param(&client_id).map_err(|e| e.to_string())?;
            let _ = exec(
                &*pool,
                "UPDATE vs_agent_session_grant SET revoked_at = ? \
                 WHERE tenant_id = ? AND client_id = ? AND revoked_at IS NULL",
                &[now_p, tid_p, cid_p],
            )
            .await;
            println!("Suspended bot/agent client {client_id}");
            Ok(())
        }
        BotClientAction::Unsuspend { client_id } => {
            let mut meta = load_client_meta(&*pool, &client_id)
                .await
                .ok_or_else(|| "client metadata not found".to_owned())?;
            if meta.tenant_id != auth.tenant_id() {
                return Err("client belongs to another tenant".to_owned());
            }
            meta.suspended = false;
            meta.suspended_reason.clear();
            save_client_meta(&*pool, &meta)
                .await
                .map_err(|e| e.to_string())?;
            println!("Unsuspended bot/agent client {client_id}");
            Ok(())
        }
    };
    dbapi.close();
    res
}

async fn create_user_cmd(auth: &VaelAuth, email: &str, password: &str) -> Result<(), String> {
    let hash = auth
        .hash_password(Zeroizing::new(password.to_owned()))
        .await
        .map_err(|e| format!("password error: {e:?}"))?;
    let engine = auth.engine();
    let user = engine
        .call()
        .sign_up(auth.tenant_id(), email, &hash, Timestamp::now_utc())
        .await
        .map_err(|e| format!("failed to create user: {e:?}"))?;
    println!("Created user id={} email={}", user.id, user.email);
    Ok(())
}

async fn reset_password_cmd(auth: &VaelAuth, id: &str, new_password: &str) -> Result<(), String> {
    let uid = Id::parse_str(id).map_err(|_| "invalid user id".to_owned())?;
    let cred = auth
        .store()
        .password(uid)
        .await
        .map_err(|e| format!("user credential lookup failed: {e:?}"))?;
    let new_hash = auth
        .hash_password(Zeroizing::new(new_password.to_owned()))
        .await
        .map_err(|e| format!("password error: {e:?}"))?;
    auth.store()
        .change_password(
            uid,
            Id::now_v7(),
            &cred.password_hash,
            &new_hash,
            None,
            Timestamp::now_utc(),
        )
        .await
        .map_err(|e| format!("password reset failed: {e:?}"))?;
    println!("Reset password for user {uid}");
    Ok(())
}

/// Executes `vaelspire org ...`.
///
/// # Errors
/// Returns a descriptive error string on failure.
pub async fn run_org_action(bootstrap: &BootstrapArgs, action: OrgAction) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        OrgAction::PolicyShow => {
            let policy_doc = load_org_policy(&*pool, auth.tenant_id()).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&policy_doc).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        OrgAction::PolicySet {
            email_policy,
            sliding,
            idle_secs,
            absolute_secs,
            break_glass,
        } => {
            set_org_policy_cmd(
                &*pool,
                auth.tenant_id(),
                &email_policy,
                sliding,
                idle_secs,
                absolute_secs,
                break_glass,
            )
            .await
        }
        OrgAction::DomainList => {
            let tid = id_param(auth.tenant_id()).map_err(|e| e.to_string())?;
            let rows = fetch_all(
                &*pool,
                "SELECT id, domain, verification_token, verified_at FROM vs_org_domain WHERE tenant_id = ? ORDER BY domain ASC",
                &[tid],
            )
            .await
            .map_err(|e| e.to_string())?;
            let domains: Vec<serde_json::Value> = rows
                .iter()
                .filter_map(|r| {
                    let did = decode_id_cell(r, "id").ok()?.to_string();
                    Some(json!({
                        "id": did,
                        "domain": r.read::<String>("domain").unwrap_or_default(),
                        "verification_token": r.read::<String>("verification_token").unwrap_or_default(),
                        "verified_at": r.read::<Option<String>>("verified_at").ok().flatten(),
                    }))
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "domains": domains }))
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        OrgAction::DomainAdd { domain } => add_domain_cmd(&*pool, auth.tenant_id(), &domain).await,
        OrgAction::IdpList => {
            let tid = id_param(auth.tenant_id()).map_err(|e| e.to_string())?;
            let rows = fetch_all(
                &*pool,
                "SELECT id, name, protocol, issuer_url, enabled FROM vs_org_idp WHERE tenant_id = ? ORDER BY name ASC",
                &[tid],
            )
            .await
            .map_err(|e| e.to_string())?;
            let idps: Vec<serde_json::Value> = rows
                .iter()
                .filter_map(|r| {
                    let id = decode_id_cell(r, "id").ok()?.to_string();
                    Some(json!({
                        "id": id,
                        "name": r.read::<String>("name").unwrap_or_default(),
                        "protocol": r.read::<String>("protocol").unwrap_or_default(),
                        "issuer_url": r.read::<String>("issuer_url").unwrap_or_default(),
                        "enabled": r.read::<i64>("enabled").unwrap_or(1) != 0,
                    }))
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "idps": idps })).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    };
    dbapi.close();
    res
}

async fn set_org_policy_cmd(
    pool: &dyn Pool,
    tenant_id: Id,
    email_policy: &str,
    sliding: bool,
    idle_secs: i64,
    absolute_secs: i64,
    break_glass: bool,
) -> Result<(), String> {
    let parsed = EmailPolicy::parse(email_policy)
        .ok_or_else(|| format!("unknown email_policy '{email_policy}'"))?;
    let now = Timestamp::now_utc().to_string();
    let params = [
        id_param(tenant_id).map_err(|e| e.to_string())?,
        text_param(parsed.as_str()).map_err(|e| e.to_string())?,
        i64_param(i64::from(sliding)).map_err(|e| e.to_string())?,
        i64_param(idle_secs).map_err(|e| e.to_string())?,
        i64_param(absolute_secs).map_err(|e| e.to_string())?,
        i64_param(i64::from(break_glass)).map_err(|e| e.to_string())?,
        text_param(&now).map_err(|e| e.to_string())?,
    ];
    exec_upsert(
        pool,
        "vs_org_policy",
        &[
            "tenant_id",
            "email_policy",
            "session_sliding",
            "session_idle_secs",
            "session_absolute_secs",
            "break_glass_enabled",
            "updated_at",
        ],
        &["tenant_id"],
        &[
            "email_policy",
            "session_sliding",
            "session_idle_secs",
            "session_absolute_secs",
            "break_glass_enabled",
            "updated_at",
        ],
        &params,
    )
    .await
    .map_err(|e| e.to_string())?;
    println!("Updated org policy (email_policy={})", parsed.as_str());
    Ok(())
}

async fn add_domain_cmd(pool: &dyn Pool, tenant_id: Id, domain: &str) -> Result<(), String> {
    use std::fmt::Write as _;
    let norm = domain.trim().to_ascii_lowercase();
    let mut rnd = [0_u8; 12];
    getrandom::fill(&mut rnd).map_err(|_| "rng failure".to_owned())?;
    let mut hex_tok = String::with_capacity(24);
    for b in rnd {
        let _ = write!(hex_tok, "{b:02x}");
    }
    let token = format!("vaelspire-verify={hex_tok}");
    let did = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let params = [
        id_param(did).map_err(|e| e.to_string())?,
        id_param(tenant_id).map_err(|e| e.to_string())?,
        text_param(&norm).map_err(|e| e.to_string())?,
        text_param(&token).map_err(|e| e.to_string())?,
        text_param(&now).map_err(|e| e.to_string())?,
    ];
    exec(
        pool,
        "INSERT INTO vs_org_domain (id, tenant_id, domain, verification_token, created_at) VALUES (?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .map_err(|e| e.to_string())?;
    println!("Added domain {norm} id={did}\nDNS TXT: _vaelspire.{norm} -> {token}");
    Ok(())
}

/// Executes `vaelspire rbac ...`.
///
/// # Errors
/// Returns a descriptive error string on failure.
pub async fn run_rbac_action(bootstrap: &BootstrapArgs, action: RbacAction) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        RbacAction::RoleList => list_rbac_roles_cmd(&*pool, auth.tenant_id()).await,
        RbacAction::RoleCreate {
            name,
            app_id,
            description,
        } => {
            let rid = insert_rbac_entity(
                &*pool,
                "vs_app_role",
                auth.tenant_id(),
                app_id.as_deref(),
                &name,
                &description,
            )
            .await?;
            println!("Created role id={rid} name={name}");
            Ok(())
        }
        RbacAction::PermCreate {
            name,
            app_id,
            description,
        } => {
            let pid = insert_rbac_entity(
                &*pool,
                "vs_app_permission",
                auth.tenant_id(),
                app_id.as_deref(),
                &name,
                &description,
            )
            .await?;
            println!("Created permission id={pid} name={name}");
            Ok(())
        }
        RbacAction::GrantPerm { role_id, perm_id } => {
            let rid = Id::parse_str(&role_id).map_err(|_| "invalid role_id".to_owned())?;
            let pid = Id::parse_str(&perm_id).map_err(|_| "invalid perm_id".to_owned())?;
            let params = [
                id_param(rid).map_err(|e| e.to_string())?,
                id_param(pid).map_err(|e| e.to_string())?,
            ];
            exec_insert_ignore(
                &*pool,
                "vs_app_role_permission",
                &["role_id", "permission_id"],
                &["role_id", "permission_id"],
                &params,
            )
            .await
            .map_err(|e| e.to_string())?;
            println!("Granted permission {pid} to role {rid}");
            Ok(())
        }
        RbacAction::AssignUser { user_id, role_id } => {
            let uid = Id::parse_str(&user_id).map_err(|_| "invalid user_id".to_owned())?;
            let rid = Id::parse_str(&role_id).map_err(|_| "invalid role_id".to_owned())?;
            let params = [
                id_param(auth.tenant_id()).map_err(|e| e.to_string())?,
                id_param(uid).map_err(|e| e.to_string())?,
                id_param(rid).map_err(|e| e.to_string())?,
            ];
            exec_insert_ignore(
                &*pool,
                "vs_user_role",
                &["tenant_id", "user_id", "role_id"],
                &["tenant_id", "user_id", "role_id"],
                &params,
            )
            .await
            .map_err(|e| e.to_string())?;
            println!("Assigned role {rid} to user {uid}");
            Ok(())
        }
        RbacAction::Effective { user_id, app_id } => {
            let uid = Id::parse_str(&user_id).map_err(|_| "invalid user_id".to_owned())?;
            let access = resolve_effective_access(&*pool, auth.tenant_id(), uid, app_id.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&access).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    };
    dbapi.close();
    res
}

async fn insert_rbac_entity(
    pool: &dyn Pool,
    table: &str,
    tenant_id: Id,
    app_id: Option<&str>,
    name: &str,
    description: &str,
) -> Result<Id, String> {
    let eid = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let params = [
        id_param(eid).map_err(|e| e.to_string())?,
        id_param(tenant_id).map_err(|e| e.to_string())?,
        opt_text_param(app_id).map_err(|e| e.to_string())?,
        text_param(name).map_err(|e| e.to_string())?,
        text_param(description).map_err(|e| e.to_string())?,
        text_param(&now).map_err(|e| e.to_string())?,
    ];
    let sql = format!(
        "INSERT INTO {table} (id, tenant_id, app_id, name, description, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    );
    exec(pool, &sql, &params).await.map_err(|e| e.to_string())?;
    Ok(eid)
}

async fn list_rbac_roles_cmd(pool: &dyn Pool, tenant_id: Id) -> Result<(), String> {
    let tid = id_param(tenant_id).map_err(|e| e.to_string())?;
    let rows = fetch_all(
        pool,
        "SELECT id, app_id, name, description FROM vs_app_role WHERE tenant_id = ? ORDER BY name ASC",
        &[tid],
    )
    .await
    .map_err(|e| e.to_string())?;
    let roles: Vec<serde_json::Value> = rows
        .iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(json!({
                "id": id,
                "app_id": r.read::<Option<String>>("app_id").ok().flatten(),
                "name": r.read::<String>("name").unwrap_or_default(),
                "description": r.read::<String>("description").unwrap_or_default(),
            }))
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({ "roles": roles })).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Executes `vaelspire proxy ...`.
///
/// # Errors
/// Returns a descriptive error string on failure.
pub async fn run_proxy_action(
    bootstrap: &BootstrapArgs,
    action: ProxyAction,
) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        ProxyAction::List { json } => {
            let apps = list_proxy_apps_for_tenant(&*pool, auth.tenant_id())
                .await
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "apps": apps }))
                        .map_err(|e| e.to_string())?
                );
            } else {
                for a in apps {
                    println!(
                        "{}  slug={}  host={}{}  upstream={}  allow_bots={}",
                        a.id, a.slug, a.external_host, a.path_prefix, a.upstream_url, a.allow_bots
                    );
                }
            }
            Ok(())
        }
        ProxyAction::Create {
            slug,
            name,
            host,
            path_prefix,
            app_id,
            required_roles,
            required_groups,
            skip_paths,
            upstream_url,
            block_bots,
        } => {
            let allow_bots = !block_bots;
            let id = Id::now_v7();
            let now = Timestamp::now_utc().to_string();
            let params = [
                id_param(id).map_err(|e| e.to_string())?,
                id_param(auth.tenant_id()).map_err(|e| e.to_string())?,
                text_param(&slug.trim().to_ascii_lowercase()).map_err(|e| e.to_string())?,
                text_param(name.trim()).map_err(|e| e.to_string())?,
                text_param(host.trim()).map_err(|e| e.to_string())?,
                text_param(path_prefix.trim()).map_err(|e| e.to_string())?,
                opt_text_param(app_id.as_deref()).map_err(|e| e.to_string())?,
                text_param(&serde_json::to_string(&required_roles).unwrap_or_else(|_| "[]".into()))
                    .map_err(|e| e.to_string())?,
                text_param(
                    &serde_json::to_string(&required_groups).unwrap_or_else(|_| "[]".into()),
                )
                .map_err(|e| e.to_string())?,
                text_param(&serde_json::to_string(&skip_paths).unwrap_or_else(|_| "[]".into()))
                    .map_err(|e| e.to_string())?,
                text_param(upstream_url.trim()).map_err(|e| e.to_string())?,
                i64_param(1).map_err(|e| e.to_string())?,
                i64_param(i64::from(allow_bots)).map_err(|e| e.to_string())?,
                text_param(&now).map_err(|e| e.to_string())?,
            ];
            exec(
                &*pool,
                "INSERT INTO vs_proxy_app \
                 (id, tenant_id, slug, name, external_host, path_prefix, app_id, \
                  required_roles_json, required_groups_json, skip_paths_json, upstream_url, enabled, allow_bots, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &params,
            )
            .await
            .map_err(|e| e.to_string())?;
            println!(
                "Created protected site id={id} slug={slug} host={host} allow_bots={allow_bots}"
            );
            Ok(())
        }
        ProxyAction::Delete { id } => {
            let pid = Id::parse_str(&id).map_err(|_| "invalid proxy app id".to_owned())?;
            let params = [
                id_param(auth.tenant_id()).map_err(|e| e.to_string())?,
                id_param(pid).map_err(|e| e.to_string())?,
            ];
            let affected = exec(
                &*pool,
                "DELETE FROM vs_proxy_app WHERE tenant_id = ? AND id = ?",
                &params,
            )
            .await
            .map_err(|e| e.to_string())?;
            if affected == 0 {
                return Err("proxy app not found".to_owned());
            }
            println!("Deleted protected site {pid}");
            Ok(())
        }
    };
    dbapi.close();
    res
}

/// Executes `vaelspire audit ...`.
///
/// # Errors
/// Returns a descriptive error string on failure.
pub async fn run_audit_action(
    bootstrap: &BootstrapArgs,
    action: AuditAction,
) -> Result<(), String> {
    let (_, app) = boot_cli_runtime(bootstrap).await?;
    let dbapi = app.resolve::<DbapiManager>().await;
    let auth = app.resolve::<VaelAuth>().await;
    let pool = dbapi.default_pool().map_err(|e| e.to_string())?;
    let res = match action {
        AuditAction::Tail { limit, json } => {
            let params = [
                id_param(auth.tenant_id()).map_err(|e| e.to_string())?,
                i64_param(limit.clamp(1, 500)).map_err(|e| e.to_string())?,
            ];
            let rows = fetch_all(
                &*pool,
                "SELECT id, action, outcome, ip, created_at FROM auth_audit WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                &params,
            )
            .await
            .map_err(|e| e.to_string())?;
            let events: Vec<serde_json::Value> = rows
                .iter()
                .filter_map(|r| {
                    let id = decode_id_cell(r, "id").ok()?.to_string();
                    Some(json!({
                        "id": id,
                        "action": r.read::<String>("action").unwrap_or_default(),
                        "outcome": r.read::<String>("outcome").unwrap_or_default(),
                        "ip": r.read::<Option<String>>("ip").ok().flatten(),
                        "created_at": r.read::<String>("created_at").unwrap_or_default(),
                    }))
                })
                .collect();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "events": events }))
                        .map_err(|e| e.to_string())?
                );
            } else {
                for ev in events {
                    println!(
                        "{}  {:<20}  {:<8}  {}",
                        ev["created_at"].as_str().unwrap_or_default(),
                        ev["action"].as_str().unwrap_or_default(),
                        ev["outcome"].as_str().unwrap_or_default(),
                        ev["id"].as_str().unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
    };
    dbapi.close();
    res
}

/// Executes `vaelspire alert ...`.
///
/// # Errors
/// Returns a descriptive error string on invalid configuration or failed delivery.
pub async fn run_alert_action(
    bootstrap: &BootstrapArgs,
    action: AlertAction,
) -> Result<(), String> {
    match action {
        AlertAction::Test {
            severity,
            title,
            summary,
            sinks,
        } => {
            let sev: Severity = severity
                .parse()
                .map_err(|e| format!("invalid severity '{severity}': {e}"))?;
            let alerts_cfg = if let Some(cfg) = sinks.to_alerts_config()? {
                cfg
            } else {
                let (boot_cfg, _) = load_bootstrap_config(bootstrap)?;
                if boot_cfg.alerts.sinks.is_empty() {
                    AlertsConfig::default()
                } else {
                    boot_cfg.alerts
                }
            };
            if alerts_cfg.sinks.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "enabled": false,
                        "message": "no alert sinks configured",
                    }))
                    .map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            let router = alerts_cfg.build_router().map_err(|e| e.to_string())?;
            let report = router
                .dispatch(&AlertEvent::new(sev, "cli.test", title, summary))
                .await;
            let outcomes: Vec<serde_json::Value> = report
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
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "enabled": true, "outcomes": outcomes }))
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}
