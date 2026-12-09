//! Bot account classification, known bot-inbox domain catalog, and global/per-org
//! email & domain blocklists (allowed & tagged by default unless explicitly blocked by an admin).

use std::collections::BTreeMap;

use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use vaelx_auth_core::{AuthStore as _, Id, Session, Timestamp};
use vaelx_laravel_auth::{VaelAuth, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::ext_store::{
    decode_id_cell, exec, exec_upsert, fetch_all, fetch_one, i64_param, id_param, opt_id_param,
    opt_text_param, text_param,
};
use crate::http_util::{
    created_json, fail, no_content, ok_json, parse_json_body, query_params, require_admin,
};
use crate::state::VaelspireState;

/// Default catalog of known AI-agent / bot inbox domains.
///
/// Accounts registering from these domains are **allowed and tagged** as `bot`
/// by default; admins can opt into blocking them via `vs_bot_policy.block_known_bot_domains`
/// or explicit email/domain blocklist rules.
pub const DEFAULT_KNOWN_BOT_DOMAINS: &[&str] = &[
    "mail.grokbot.com",
    "agentmail.to",
    "mail.agentmail.to",
    "agentemail.co",
    "botmail.ai",
    "clawmail.dev",
    "agentinbox.ai",
];

/// Classification of an enrolled user principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    /// Interactive human user account.
    #[default]
    Human,
    /// Bot account (for example, registered from a known bot email domain or manually tagged).
    Bot,
    /// Automated service account or delegated workload identity.
    ServiceAccount,
}

impl AccountKind {
    /// Stable database and JWT string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Bot => "bot",
            Self::ServiceAccount => "service_account",
        }
    }

    /// Parses a stored or API account kind string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "human" => Some(Self::Human),
            "bot" => Some(Self::Bot),
            "service_account" | "service-account" => Some(Self::ServiceAccount),
            _ => None,
        }
    }

    /// Returns `true` for non-human principals (`bot` or `service_account`).
    #[must_use]
    pub const fn is_bot_or_service(self) -> bool {
        !matches!(self, Self::Human)
    }
}

/// Signal that triggered an account's bot classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotSignal {
    /// No bot signal observed.
    #[default]
    None,
    /// Matched known or custom bot-inbox domain.
    EmailDomain,
    /// Explicitly tagged or untagged by an administrator.
    Manual,
    /// Attributed via an OAuth/agent client flow.
    OauthClient,
}

impl BotSignal {
    /// Stable database string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::EmailDomain => "email_domain",
            Self::Manual => "manual",
            Self::OauthClient => "oauth_client",
        }
    }

    /// Parses a stored bot signal string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "email_domain" => Some(Self::EmailDomain),
            "manual" => Some(Self::Manual),
            "oauth_client" => Some(Self::OauthClient),
            _ => None,
        }
    }
}

/// Kind of email or domain rule in `vs_email_rule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailRuleKind {
    /// Reject exact normalized email address.
    BlockEmail,
    /// Reject exact domain or `*.suffix` wildcard domain.
    BlockDomain,
    /// Classify matching domains as bots (tag-only unless `block_known_bot_domains` is enabled).
    BotDomain,
}

impl EmailRuleKind {
    /// Stable database and API string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockEmail => "block_email",
            Self::BlockDomain => "block_domain",
            Self::BotDomain => "bot_domain",
        }
    }

    /// Parses a rule kind string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "block_email" => Some(Self::BlockEmail),
            "block_domain" => Some(Self::BlockDomain),
            "bot_domain" => Some(Self::BotDomain),
            _ => None,
        }
    }
}

/// Admin email or domain rule persisted in `vs_email_rule`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailRule {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Rule scope (`"global"` when `tenant_id == Id::nil()`, otherwise `"tenant"`).
    pub scope: String,
    /// Owning tenant UUID string (`00000000-...` for global rules).
    pub tenant_id: String,
    /// Rule kind.
    pub rule_kind: EmailRuleKind,
    /// Normalized lowercase email or domain / wildcard pattern.
    pub pattern: String,
    /// Optional administrator note.
    pub note: String,
    /// Creator user ID, if known.
    pub created_by: Option<String>,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
}

/// Per-tenant bot and email-blocking policy (`vs_bot_policy`).
///
/// Every restriction flag defaults to `false` so bot-inbox emails and bots are
/// permitted and observable unless explicitly blocked by an administrator.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct BotPolicy {
    /// Block registration/JIT/SCIM from built-in and custom `bot_domain` domains.
    pub block_known_bot_domains: bool,
    /// Also enforce block rules during sign-in for existing accounts.
    pub block_existing_on_login: bool,
    /// Prevent bot-tagged accounts or agent JWTs from mutating control-plane endpoints.
    pub restrict_bot_sensitive_actions: bool,
    /// Tenant override for bot rate-limit requests/minute (`0` uses runtime default).
    pub bot_rate_limit_per_min: u32,
    /// Require new bot/agent OAuth clients to specify an existing `owner_user_id`.
    pub require_client_owner: bool,
    /// Maximum token TTL in seconds for bot/agent principals (`0` disables ceiling).
    pub bot_max_token_ttl_secs: u64,
    /// Scopes disallowed for bot/agent principals and gated DCR registrations.
    #[serde(default)]
    pub bot_forbidden_scopes: Vec<String>,
}

/// Normalizes a list of forbidden scopes into unique lowercase tokens.
#[must_use]
pub fn normalize_forbidden_scopes(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            let norm = part.trim().to_ascii_lowercase();
            if !norm.is_empty() && !out.iter().any(|existing| existing == &norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Checks whether a single scope token is forbidden by a forbidden-scope rule list.
#[must_use]
pub fn is_scope_forbidden(scope: &str, forbidden_rules: &[String]) -> bool {
    let norm = scope.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    forbidden_rules.iter().any(|rule| {
        let r = rule.trim().to_ascii_lowercase();
        if r.is_empty() {
            return false;
        }
        if let Some(prefix) = r.strip_suffix(":*") {
            norm == prefix || norm.starts_with(&format!("{prefix}:"))
        } else {
            norm == r || norm.starts_with(&format!("{r}:"))
        }
    })
}

/// Enforces `BotPolicy` forbidden-scope and max-TTL ceilings when `is_bot_context` is true.
///
/// # Errors
/// Returns `Err("invalid_scope: ...")` when a requested scope is forbidden for bot/agent principals.
pub fn enforce_bot_policy_ceilings(
    policy: &BotPolicy,
    requested_scope: &str,
    requested_ttl_secs: i64,
    is_bot_context: bool,
) -> Result<(String, i64), &'static str> {
    if !is_bot_context {
        return Ok((requested_scope.to_owned(), requested_ttl_secs));
    }
    if !policy.bot_forbidden_scopes.is_empty() {
        for scope in requested_scope.split_whitespace() {
            if is_scope_forbidden(scope, &policy.bot_forbidden_scopes) {
                return Err("invalid_scope: scope is forbidden for bot/agent principals");
            }
        }
    }
    let effective_ttl = if policy.bot_max_token_ttl_secs > 0 {
        let cap = i64::try_from(policy.bot_max_token_ttl_secs.clamp(60, 86_400)).unwrap_or(3600);
        requested_ttl_secs.min(cap).max(60)
    } else {
        requested_ttl_secs
    };
    Ok((requested_scope.to_owned(), effective_ttl))
}

/// Stored classification metadata for a user account (`vs_user_account_meta`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccountMeta {
    /// User UUID string.
    pub user_id: String,
    /// Tenant UUID string.
    pub tenant_id: String,
    /// Account kind (`human`, `bot`, or `service_account`).
    pub account_kind: AccountKind,
    /// Classification trigger signal.
    pub bot_signal: BotSignal,
    /// Matched bot domain if tagged via domain catalog.
    pub matched_domain: String,
    /// Whether an admin manually locked this classification against auto-retagging.
    pub manual_override: bool,
    /// RFC 3339 update timestamp.
    pub updated_at: String,
}

/// Ownership, lifecycle, and MCP capability metadata for an OAuth client (`vs_oidc_client_meta`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct OidcClientMeta {
    /// Target OAuth `client_id`.
    pub client_id: String,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Optional owning human user ID; suspending/erasing the owner suspends owned bots.
    pub owner_user_id: Option<Id>,
    /// Logical kind (`"app"`, `"bot"`, `"agent"`, or `"cimd"`).
    pub client_kind: String,
    /// Suspended flag preventing any token issuance or consent.
    pub suspended: bool,
    /// Optional human-readable suspension reason.
    pub suspended_reason: String,
    /// Allowed RFC 8707 `resource` prefixes/URLs (empty permits any valid https resource).
    pub allowed_resources: Vec<String>,
    /// Whether this confidential client may perform RFC 8693 token exchange.
    pub allow_token_exchange: bool,
    /// Whether this client may initiate RFC 8628 device authorization.
    pub allow_device_flow: bool,
    /// Maximum TTL allowed for session-scoped grants in seconds.
    pub max_session_grant_secs: i64,
    /// Whether this client was created via gated RFC 7591 Dynamic Client Registration.
    pub dcr_registered: bool,
    /// Optional RFC 3339 expiration deadline for temporary DCR clients.
    pub dcr_expires_at: Option<String>,
    /// Optional inline public JWK Set JSON for `private_key_jwt` authentication.
    pub jwks_json: String,
    /// Optional remote `jwks_uri` URL for `private_key_jwt` authentication.
    pub jwks_uri: String,
    /// RFC 3339 update timestamp.
    pub updated_at: String,
}

impl OidcClientMeta {
    /// Builds default metadata for an OAuth client.
    #[must_use]
    pub fn default_for(client_id: impl Into<String>, tenant_id: Id) -> Self {
        Self {
            client_id: client_id.into(),
            tenant_id,
            owner_user_id: None,
            client_kind: "app".to_owned(),
            suspended: false,
            suspended_reason: String::new(),
            allowed_resources: Vec::new(),
            allow_token_exchange: false,
            allow_device_flow: false,
            max_session_grant_secs: 3600,
            dcr_registered: false,
            dcr_expires_at: None,
            jwks_json: String::new(),
            jwks_uri: String::new(),
            updated_at: Timestamp::now_utc().to_string(),
        }
    }
}

/// Returns `true` when `meta` is a DCR-registered client whose expiry deadline has passed.
#[must_use]
pub fn is_dcr_client_expired(meta: &OidcClientMeta, now: Timestamp) -> bool {
    let Some(ref exp_str) = meta.dcr_expires_at else {
        return false;
    };
    let trimmed = exp_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    time::OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339)
        .is_ok_and(|exp| exp.unix_timestamp() <= now.unix_timestamp())
}

/// Deletes expired temporary DCR clients from `vs_oidc_client` and `vs_oidc_client_meta`.
pub async fn prune_expired_dcr_clients(pool: &dyn Pool, now_rfc3339: &str) -> Vec<String> {
    let Ok(now_p) = text_param(now_rfc3339) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT client_id FROM vs_oidc_client_meta \
         WHERE dcr_registered = 1 AND dcr_expires_at IS NOT NULL \
         AND dcr_expires_at != '' AND dcr_expires_at <= ?",
        &[now_p],
    )
    .await
    else {
        return Vec::new();
    };
    let mut expired = Vec::new();
    for row in rows {
        if let Ok(cid) = row.read::<String>("client_id") {
            expired.push(cid);
        }
    }
    for cid in &expired {
        if let Ok(cid_p) = text_param(cid) {
            let _ = exec(
                pool,
                "DELETE FROM vs_oidc_client WHERE client_id = ?",
                std::slice::from_ref(&cid_p),
            )
            .await;
            let _ = exec(
                pool,
                "DELETE FROM vs_oidc_client_meta WHERE client_id = ?",
                &[cid_p],
            )
            .await;
        }
    }
    expired
}

/// Counts of expired bot/agent artifacts removed by [`cleanup_expired_bot_artifacts`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    /// Expired Dynamic Client Registration clients removed.
    pub expired_dcr_clients: u64,
    /// Expired RFC 8628 device authorization codes removed.
    pub expired_device_codes: u64,
    /// Expired delegated agent session grants removed.
    pub expired_agent_grants: u64,
    /// Expired JTI revocation entries removed (whose underlying token expiry has passed).
    pub expired_revoked_tokens: u64,
}

impl CleanupReport {
    /// Returns the total number of expired artifacts deleted across all tables.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.expired_dcr_clients
            + self.expired_device_codes
            + self.expired_agent_grants
            + self.expired_revoked_tokens
    }
}

async fn delete_expired_by_timestamp(pool: &dyn Pool, sql: &str, now_rfc3339: &str) -> u64 {
    let Ok(now_p) = text_param(now_rfc3339) else {
        return 0;
    };
    exec(pool, sql, &[now_p]).await.unwrap_or(0)
}

/// Deletes expired temporary DCR clients, device codes, agent session grants, and
/// expired JTI revocation entries whose token `exp` has already elapsed.
///
/// When `oidc` is provided, expired DCR client registrations are also evicted
/// from the in-memory `vaelx-auth-oidc` provider store.
pub async fn cleanup_expired_bot_artifacts(
    pool: &dyn Pool,
    oidc: Option<&vaelx_auth_oidc::OidcProvider>,
    now: Timestamp,
) -> CleanupReport {
    let now_str = now.to_string();
    let expired_cids = prune_expired_dcr_clients(pool, &now_str).await;
    if let Some(provider) = oidc {
        for cid in &expired_cids {
            let _ = provider.delete_client(cid);
        }
    }
    let expired_device_codes = delete_expired_by_timestamp(
        pool,
        "DELETE FROM vs_device_code WHERE expires_at != '' AND expires_at <= ?",
        &now_str,
    )
    .await;
    let expired_agent_grants = delete_expired_by_timestamp(
        pool,
        "DELETE FROM vs_agent_session_grant WHERE expires_at != '' AND expires_at <= ?",
        &now_str,
    )
    .await;
    let expired_revoked_tokens = delete_expired_by_timestamp(
        pool,
        "DELETE FROM vs_revoked_token WHERE expires_at != '' AND expires_at <= ?",
        &now_str,
    )
    .await;
    CleanupReport {
        expired_dcr_clients: expired_cids.len() as u64,
        expired_device_codes,
        expired_agent_grants,
        expired_revoked_tokens,
    }
}

/// Evaluation outcome of email blocklists and bot domain classification.
#[derive(Debug, Clone)]
pub struct EmailAccessDecision {
    /// Whether enrollment or sign-in is permitted.
    pub allowed: bool,
    /// Human-readable denial reason when `allowed == false`.
    pub block_reason: Option<String>,
    /// Matching block rule kind, if blocked by an explicit rule.
    pub matched_rule_kind: Option<EmailRuleKind>,
    /// Matching pattern or domain.
    pub matched_pattern: Option<String>,
    /// Inferred account kind.
    pub account_kind: AccountKind,
    /// Inferred classification signal.
    pub bot_signal: BotSignal,
    /// Matched bot domain (when email belongs to built-in or custom bot domain catalog).
    pub matched_bot_domain: Option<String>,
}

/// Normalizes and extracts the lowercase domain portion of an email address.
#[must_use]
pub fn extract_email_domain(email: &str) -> Option<String> {
    let trimmed = email.trim();
    let (_, domain) = trimmed.rsplit_once('@')?;
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    (!norm.is_empty() && norm.contains('.')).then_some(norm)
}

fn is_valid_domain_body(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && !domain.contains('@')
        && !domain.contains('*')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Validates and normalizes an admin email/domain rule pattern.
///
/// # Errors
/// Returns a static validation message if the pattern is malformed or contains control characters.
pub fn normalize_email_pattern(kind: EmailRuleKind, raw: &str) -> Result<String, &'static str> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty()
        || norm.len() > 254
        || norm.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err("invalid email or domain pattern");
    }
    match kind {
        EmailRuleKind::BlockEmail => {
            let Some((local, dom)) = norm.rsplit_once('@') else {
                return Err("block_email pattern must include '@'");
            };
            if local.is_empty() || local.contains('@') || !is_valid_domain_body(dom) {
                return Err("invalid email address pattern");
            }
            Ok(format!("{local}@{dom}"))
        }
        EmailRuleKind::BlockDomain | EmailRuleKind::BotDomain => {
            if let Some(suffix) = norm.strip_prefix("*.") {
                if !is_valid_domain_body(suffix) {
                    return Err("invalid wildcard domain pattern");
                }
                Ok(format!("*.{suffix}"))
            } else {
                let dom = norm.trim_end_matches('.');
                if !is_valid_domain_body(dom) {
                    return Err("invalid domain pattern");
                }
                Ok(dom.to_owned())
            }
        }
    }
}

/// Checks whether lowercase normalized `domain` matches an exact domain or `*.suffix` pattern.
#[must_use]
pub fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() || pat.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        dom == suffix || dom.ends_with(&format!(".{suffix}"))
    } else {
        dom == pat
    }
}

/// Checks whether a domain matches the built-in catalog or any custom [`EmailRuleKind::BotDomain`] rule.
#[must_use]
pub fn match_known_bot_domain(domain: &str, rules: &[EmailRule]) -> Option<String> {
    for &known in DEFAULT_KNOWN_BOT_DOMAINS {
        if domain_matches_pattern(domain, known) {
            return Some(known.to_owned());
        }
    }
    for rule in rules {
        if rule.rule_kind == EmailRuleKind::BotDomain
            && domain_matches_pattern(domain, &rule.pattern)
        {
            return Some(rule.pattern.clone());
        }
    }
    None
}

/// Evaluates whether `email` should be allowed and/or classified as a bot for `tenant_id`.
pub async fn evaluate_email_access(
    pool: &dyn Pool,
    tenant_id: Id,
    email: &str,
    is_login: bool,
) -> EmailAccessDecision {
    let email_lower = email.trim().to_ascii_lowercase();
    let domain = extract_email_domain(&email_lower);
    let policy = load_bot_policy(pool, tenant_id).await;
    let rules = list_email_rules(pool, tenant_id).await.unwrap_or_default();

    let matched_bot_domain = domain
        .as_deref()
        .and_then(|d| match_known_bot_domain(d, &rules));
    let account_kind = if matched_bot_domain.is_some() {
        AccountKind::Bot
    } else {
        AccountKind::Human
    };
    let bot_signal = if matched_bot_domain.is_some() {
        BotSignal::EmailDomain
    } else {
        BotSignal::None
    };

    let mut matched_rule: Option<(EmailRuleKind, String, &'static str)> = None;
    for rule in &rules {
        match rule.rule_kind {
            EmailRuleKind::BlockEmail if email_lower == rule.pattern => {
                matched_rule = Some((
                    EmailRuleKind::BlockEmail,
                    rule.pattern.clone(),
                    "email address is blocked by administrator policy",
                ));
                break;
            }
            EmailRuleKind::BlockDomain
                if domain
                    .as_deref()
                    .is_some_and(|d| domain_matches_pattern(d, &rule.pattern)) =>
            {
                matched_rule = Some((
                    EmailRuleKind::BlockDomain,
                    rule.pattern.clone(),
                    "email domain is blocked by administrator policy",
                ));
                break;
            }
            _ => {}
        }
    }

    if let Some((kind, pattern, reason)) = matched_rule {
        let should_block = !is_login || policy.block_existing_on_login;
        return EmailAccessDecision {
            allowed: !should_block,
            block_reason: should_block.then(|| reason.to_owned()),
            matched_rule_kind: Some(kind),
            matched_pattern: Some(pattern),
            account_kind,
            bot_signal,
            matched_bot_domain,
        };
    }

    if let Some(ref bot_dom) = matched_bot_domain
        && policy.block_known_bot_domains
        && (!is_login || policy.block_existing_on_login)
    {
        return EmailAccessDecision {
            allowed: false,
            block_reason: Some("known bot email domain is blocked by policy".to_owned()),
            matched_rule_kind: Some(EmailRuleKind::BotDomain),
            matched_pattern: Some(bot_dom.clone()),
            account_kind,
            bot_signal,
            matched_bot_domain,
        };
    }

    EmailAccessDecision {
        allowed: true,
        block_reason: None,
        matched_rule_kind: None,
        matched_pattern: None,
        account_kind,
        bot_signal,
        matched_bot_domain,
    }
}

/// Loads `BotPolicy` for `tenant_id`, returning safe allow-all defaults when absent.
pub async fn load_bot_policy(pool: &dyn Pool, tenant_id: Id) -> BotPolicy {
    let Ok(tid) = id_param(tenant_id) else {
        return BotPolicy::default();
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT block_known_bot_domains, block_existing_on_login, \
         restrict_bot_sensitive_actions, bot_rate_limit_per_min, require_client_owner, \
         bot_max_token_ttl_secs, bot_forbidden_scopes_json \
         FROM vs_bot_policy WHERE tenant_id = ?",
        &[tid],
    )
    .await
    else {
        return BotPolicy::default();
    };
    let forbidden_raw: Vec<String> = row
        .read::<String>("bot_forbidden_scopes_json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    BotPolicy {
        block_known_bot_domains: row.read::<i64>("block_known_bot_domains").unwrap_or(0) != 0,
        block_existing_on_login: row.read::<i64>("block_existing_on_login").unwrap_or(0) != 0,
        restrict_bot_sensitive_actions: row
            .read::<i64>("restrict_bot_sensitive_actions")
            .unwrap_or(0)
            != 0,
        bot_rate_limit_per_min: u32::try_from(
            row.read::<i64>("bot_rate_limit_per_min")
                .unwrap_or(0)
                .max(0),
        )
        .unwrap_or(u32::MAX),
        require_client_owner: row.read::<i64>("require_client_owner").unwrap_or(0) != 0,
        bot_max_token_ttl_secs: u64::try_from(
            row.read::<i64>("bot_max_token_ttl_secs")
                .unwrap_or(0)
                .max(0),
        )
        .unwrap_or(0),
        bot_forbidden_scopes: normalize_forbidden_scopes(&forbidden_raw),
    }
}

/// Persists `BotPolicy` for `tenant_id`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database failure.
pub async fn save_bot_policy(
    pool: &dyn Pool,
    tenant_id: Id,
    policy: &BotPolicy,
) -> Result<(), neotales_dbapi::DbError> {
    let now = Timestamp::now_utc().to_string();
    let forbidden_norm = normalize_forbidden_scopes(&policy.bot_forbidden_scopes);
    let forbidden_json = serde_json::to_string(&forbidden_norm).unwrap_or_else(|_| "[]".to_owned());
    let max_ttl_i64 =
        i64::try_from(policy.bot_max_token_ttl_secs.min(86_400 * 30)).unwrap_or(86_400);
    let params = [
        id_param(tenant_id)?,
        i64_param(i64::from(policy.block_known_bot_domains))?,
        i64_param(i64::from(policy.block_existing_on_login))?,
        i64_param(i64::from(policy.restrict_bot_sensitive_actions))?,
        i64_param(i64::from(policy.bot_rate_limit_per_min))?,
        i64_param(i64::from(policy.require_client_owner))?,
        i64_param(max_ttl_i64)?,
        text_param(&forbidden_json)?,
        text_param(&now)?,
    ];
    exec_upsert(
        pool,
        "vs_bot_policy",
        &[
            "tenant_id",
            "block_known_bot_domains",
            "block_existing_on_login",
            "restrict_bot_sensitive_actions",
            "bot_rate_limit_per_min",
            "require_client_owner",
            "bot_max_token_ttl_secs",
            "bot_forbidden_scopes_json",
            "updated_at",
        ],
        &["tenant_id"],
        &[
            "block_known_bot_domains",
            "block_existing_on_login",
            "restrict_bot_sensitive_actions",
            "bot_rate_limit_per_min",
            "require_client_owner",
            "bot_max_token_ttl_secs",
            "bot_forbidden_scopes_json",
            "updated_at",
        ],
        &params,
    )
    .await?;
    Ok(())
}

/// Lists global (`Id::nil()`) and tenant-scoped `vs_email_rule` records visible to `tenant_id`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on query failure.
pub async fn list_email_rules(
    pool: &dyn Pool,
    tenant_id: Id,
) -> Result<Vec<EmailRule>, neotales_dbapi::DbError> {
    let global_tid = id_param(Id::nil())?;
    let tid = id_param(tenant_id)?;
    let rows = fetch_all(
        pool,
        "SELECT id, tenant_id, rule_kind, pattern, note, created_by, created_at \
         FROM vs_email_rule WHERE tenant_id = ? OR tenant_id = ? \
         ORDER BY created_at DESC",
        &[global_tid, tid],
    )
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(id) = decode_id_cell(&row, "id") else {
            continue;
        };
        let Ok(rtid) = decode_id_cell(&row, "tenant_id") else {
            continue;
        };
        let Some(rule_kind) =
            EmailRuleKind::parse(&row.read::<String>("rule_kind").unwrap_or_default())
        else {
            continue;
        };
        out.push(EmailRule {
            id: id.to_string(),
            scope: if rtid == Id::nil() {
                "global".to_owned()
            } else {
                "tenant".to_owned()
            },
            tenant_id: rtid.to_string(),
            rule_kind,
            pattern: row.read("pattern").unwrap_or_default(),
            note: row.read("note").unwrap_or_default(),
            created_by: decode_id_cell(&row, "created_by")
                .ok()
                .map(|v| v.to_string()),
            created_at: row.read("created_at").unwrap_or_default(),
        });
    }
    Ok(out)
}

/// Inserts a new `vs_email_rule`.
///
/// # Errors
/// Returns a message if validation fails or rule insertion hits a duplicate conflict.
pub async fn create_email_rule(
    pool: &dyn Pool,
    rule_tenant_id: Id,
    rule_kind: EmailRuleKind,
    raw_pattern: &str,
    note: &str,
    created_by: Option<Id>,
) -> Result<EmailRule, (&'static str, StatusCode)> {
    let pattern = normalize_email_pattern(rule_kind, raw_pattern)
        .map_err(|msg| (msg, StatusCode::BAD_REQUEST))?;
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let params = [
        id_param(id).map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
        id_param(rule_tenant_id)
            .map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
        text_param(rule_kind.as_str())
            .map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
        text_param(&pattern)
            .map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
        text_param(note.trim())
            .map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
        opt_id_param(created_by)
            .map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
        text_param(&now).map_err(|_| ("parameter failure", StatusCode::INTERNAL_SERVER_ERROR))?,
    ];
    exec(
        pool,
        "INSERT INTO vs_email_rule (id, tenant_id, rule_kind, pattern, note, created_by, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .map_err(|_| ("email rule already exists or failed to store", StatusCode::CONFLICT))?;

    Ok(EmailRule {
        id: id.to_string(),
        scope: if rule_tenant_id == Id::nil() {
            "global".to_owned()
        } else {
            "tenant".to_owned()
        },
        tenant_id: rule_tenant_id.to_string(),
        rule_kind,
        pattern,
        note: note.trim().to_owned(),
        created_by: created_by.map(|v| v.to_string()),
        created_at: now,
    })
}

/// Deletes an email rule scoped to either `tenant_id` or global `Id::nil()`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on failure.
pub async fn delete_email_rule(
    pool: &dyn Pool,
    tenant_id: Id,
    rule_id: Id,
) -> Result<bool, neotales_dbapi::DbError> {
    let rid = id_param(rule_id)?;
    let tid = id_param(tenant_id)?;
    let gid = id_param(Id::nil())?;
    let affected = exec(
        pool,
        "DELETE FROM vs_email_rule WHERE id = ? AND (tenant_id = ? OR tenant_id = ?)",
        &[rid, tid, gid],
    )
    .await?;
    Ok(affected > 0)
}

/// Loads `UserAccountMeta` for `user_id` if present.
pub async fn load_user_account_meta(pool: &dyn Pool, user_id: Id) -> Option<UserAccountMeta> {
    let uid = id_param(user_id).ok()?;
    let row = fetch_one(
        pool,
        "SELECT user_id, tenant_id, account_kind, bot_signal, matched_domain, \
         manual_override, updated_at FROM vs_user_account_meta WHERE user_id = ?",
        &[uid],
    )
    .await
    .ok()?;
    row_to_user_meta(&row)
}

fn row_to_user_meta(row: &neotales_dbapi::Row) -> Option<UserAccountMeta> {
    let uid = decode_id_cell(row, "user_id").ok()?;
    let tid = decode_id_cell(row, "tenant_id").ok()?;
    let kind = AccountKind::parse(&row.read::<String>("account_kind").unwrap_or_default())
        .unwrap_or_default();
    let signal =
        BotSignal::parse(&row.read::<String>("bot_signal").unwrap_or_default()).unwrap_or_default();
    Some(UserAccountMeta {
        user_id: uid.to_string(),
        tenant_id: tid.to_string(),
        account_kind: kind,
        bot_signal: signal,
        matched_domain: row.read("matched_domain").unwrap_or_default(),
        manual_override: row.read::<i64>("manual_override").unwrap_or(0) != 0,
        updated_at: row.read("updated_at").unwrap_or_default(),
    })
}

/// Loads `UserAccountMeta` rows for a slice of user IDs.
pub async fn load_user_account_meta_batch(
    pool: &dyn Pool,
    user_ids: &[Id],
) -> BTreeMap<Id, UserAccountMeta> {
    let mut map = BTreeMap::new();
    for chunk in user_ids.chunks(200) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT user_id, tenant_id, account_kind, bot_signal, matched_domain, \
             manual_override, updated_at FROM vs_user_account_meta WHERE user_id IN ({placeholders})"
        );
        let mut params = Vec::with_capacity(chunk.len());
        for &uid in chunk {
            if let Ok(p) = id_param(uid) {
                params.push(p);
            }
        }
        if params.len() != chunk.len() {
            continue;
        }
        if let Ok(rows) = fetch_all(pool, &sql, &params).await {
            for row in rows {
                if let Some(meta) = row_to_user_meta(&row)
                    && let Ok(uid) = Id::parse_str(&meta.user_id)
                {
                    map.insert(uid, meta);
                }
            }
        }
    }
    map
}

/// Persists explicit `vs_user_account_meta`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on failure.
pub async fn set_user_account_kind(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    kind: AccountKind,
    signal: BotSignal,
    matched_domain: &str,
    manual_override: bool,
) -> Result<UserAccountMeta, neotales_dbapi::DbError> {
    let now = Timestamp::now_utc().to_string();
    let params = [
        id_param(user_id)?,
        id_param(tenant_id)?,
        text_param(kind.as_str())?,
        text_param(signal.as_str())?,
        text_param(matched_domain)?,
        i64_param(i64::from(manual_override))?,
        text_param(&now)?,
    ];
    exec_upsert(
        pool,
        "vs_user_account_meta",
        &[
            "user_id",
            "tenant_id",
            "account_kind",
            "bot_signal",
            "matched_domain",
            "manual_override",
            "updated_at",
        ],
        &["user_id"],
        &[
            "tenant_id",
            "account_kind",
            "bot_signal",
            "matched_domain",
            "manual_override",
            "updated_at",
        ],
        &params,
    )
    .await?;
    Ok(UserAccountMeta {
        user_id: user_id.to_string(),
        tenant_id: tenant_id.to_string(),
        account_kind: kind,
        bot_signal: signal,
        matched_domain: matched_domain.to_owned(),
        manual_override,
        updated_at: now,
    })
}

/// Automatically tags a newly created/enrolled user as [`AccountKind::Bot`] when their email
/// domain matches built-in or custom bot domains, respecting `manual_override == true`.
///
/// Returns `Ok(Some(matched_domain))` if newly tagged as a bot.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database failure.
pub async fn auto_tag_user_if_bot(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    email: &str,
) -> Result<Option<String>, neotales_dbapi::DbError> {
    if let Some(existing) = load_user_account_meta(pool, user_id).await
        && existing.manual_override
    {
        return Ok(None);
    }
    let Some(domain) = extract_email_domain(email) else {
        return Ok(None);
    };
    let rules = list_email_rules(pool, tenant_id).await.unwrap_or_default();
    let Some(matched) = match_known_bot_domain(&domain, &rules) else {
        return Ok(None);
    };
    let already_bot = load_user_account_meta(pool, user_id)
        .await
        .is_some_and(|m| m.account_kind == AccountKind::Bot && m.matched_domain == matched);
    set_user_account_kind(
        pool,
        tenant_id,
        user_id,
        AccountKind::Bot,
        BotSignal::EmailDomain,
        &matched,
        false,
    )
    .await?;
    Ok((!already_bot).then_some(matched))
}

/// Revokes all active sessions and API keys for existing users in `tenant_id` matching a rule.
pub async fn revoke_sessions_and_keys_for_pattern(
    pool: &dyn Pool,
    auth: &VaelAuth,
    tenant_id: Id,
    kind: EmailRuleKind,
    pattern: &str,
) -> usize {
    let mut revoked_users = 0_usize;
    let mut page = 1_u64;
    let now = Timestamp::now_utc();
    loop {
        let Ok(paged) = VaelUserModel::for_tenant(pool, tenant_id)
            .paginate(page, 200)
            .await
        else {
            break;
        };
        if paged.items.is_empty() {
            break;
        }
        for user in &paged.items {
            let matches = match kind {
                EmailRuleKind::BlockEmail => user.email.eq_ignore_ascii_case(pattern),
                EmailRuleKind::BlockDomain | EmailRuleKind::BotDomain => {
                    extract_email_domain(&user.email)
                        .is_some_and(|d| domain_matches_pattern(&d, pattern))
                }
            };
            if !matches {
                continue;
            }
            let synthetic = Session {
                id: Id::nil(),
                user_id: user.id,
                tenant_id,
                token_digest: Vec::new(),
                expires_at: now,
            };
            let _ = auth
                .engine()
                .call()
                .revoke_other_sessions(&synthetic, now)
                .await;
            if let Ok(keys) = auth.list_api_keys(user.id).await {
                for key in keys {
                    if key.revoked_at.is_none() {
                        let _ = auth
                            .store()
                            .revoke_api_key(user.id, key.id, None, now)
                            .await;
                    }
                }
            }
            revoked_users += 1;
        }
        if paged.current_page >= paged.last_page {
            break;
        }
        page += 1;
    }
    revoked_users
}

/// Loads `OidcClientMeta` for `client_id` if present.
pub async fn load_client_meta(pool: &dyn Pool, client_id: &str) -> Option<OidcClientMeta> {
    let cid = text_param(client_id).ok()?;
    let row = fetch_one(
        pool,
        "SELECT client_id, tenant_id, owner_user_id, client_kind, suspended, \
         suspended_reason, allowed_resources_json, allow_token_exchange, \
         allow_device_flow, max_session_grant_secs, dcr_registered, dcr_expires_at, \
         jwks_json, jwks_uri, updated_at \
         FROM vs_oidc_client_meta WHERE client_id = ?",
        &[cid],
    )
    .await
    .ok()?;
    let tenant_id = decode_id_cell(&row, "tenant_id").ok()?;
    let allowed_resources: Vec<String> = row
        .read::<String>("allowed_resources_json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    Some(OidcClientMeta {
        client_id: row.read("client_id").unwrap_or_default(),
        tenant_id,
        owner_user_id: decode_id_cell(&row, "owner_user_id").ok(),
        client_kind: row
            .read::<String>("client_kind")
            .unwrap_or_else(|_| "app".to_owned()),
        suspended: row.read::<i64>("suspended").unwrap_or(0) != 0,
        suspended_reason: row.read("suspended_reason").unwrap_or_default(),
        allowed_resources,
        allow_token_exchange: row.read::<i64>("allow_token_exchange").unwrap_or(0) != 0,
        allow_device_flow: row.read::<i64>("allow_device_flow").unwrap_or(0) != 0,
        max_session_grant_secs: row
            .read::<i64>("max_session_grant_secs")
            .unwrap_or(3600)
            .clamp(60, 86_400 * 30),
        dcr_registered: row.read::<i64>("dcr_registered").unwrap_or(0) != 0,
        dcr_expires_at: row
            .read::<String>("dcr_expires_at")
            .ok()
            .filter(|s| !s.is_empty()),
        jwks_json: row.read("jwks_json").unwrap_or_default(),
        jwks_uri: row.read("jwks_uri").unwrap_or_default(),
        updated_at: row.read("updated_at").unwrap_or_default(),
    })
}

/// Loads all `OidcClientMeta` rows for `tenant_id` keyed by `client_id`.
pub async fn load_client_meta_for_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
) -> BTreeMap<String, OidcClientMeta> {
    let mut map = BTreeMap::new();
    let Ok(tid) = id_param(tenant_id) else {
        return map;
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT client_id, tenant_id, owner_user_id, client_kind, suspended, \
         suspended_reason, allowed_resources_json, allow_token_exchange, \
         allow_device_flow, max_session_grant_secs, dcr_registered, dcr_expires_at, \
         jwks_json, jwks_uri, updated_at \
         FROM vs_oidc_client_meta WHERE tenant_id = ?",
        &[tid],
    )
    .await
    else {
        return map;
    };
    for row in rows {
        let Ok(cid) = row.read::<String>("client_id") else {
            continue;
        };
        let Ok(rtid) = decode_id_cell(&row, "tenant_id") else {
            continue;
        };
        let allowed_resources: Vec<String> = row
            .read::<String>("allowed_resources_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        map.insert(
            cid.clone(),
            OidcClientMeta {
                client_id: cid,
                tenant_id: rtid,
                owner_user_id: decode_id_cell(&row, "owner_user_id").ok(),
                client_kind: row
                    .read::<String>("client_kind")
                    .unwrap_or_else(|_| "app".to_owned()),
                suspended: row.read::<i64>("suspended").unwrap_or(0) != 0,
                suspended_reason: row.read("suspended_reason").unwrap_or_default(),
                allowed_resources,
                allow_token_exchange: row.read::<i64>("allow_token_exchange").unwrap_or(0) != 0,
                allow_device_flow: row.read::<i64>("allow_device_flow").unwrap_or(0) != 0,
                max_session_grant_secs: row
                    .read::<i64>("max_session_grant_secs")
                    .unwrap_or(3600)
                    .clamp(60, 86_400 * 30),
                dcr_registered: row.read::<i64>("dcr_registered").unwrap_or(0) != 0,
                dcr_expires_at: row
                    .read::<String>("dcr_expires_at")
                    .ok()
                    .filter(|s| !s.is_empty()),
                jwks_json: row.read("jwks_json").unwrap_or_default(),
                jwks_uri: row.read("jwks_uri").unwrap_or_default(),
                updated_at: row.read("updated_at").unwrap_or_default(),
            },
        );
    }
    map
}

/// Persists `OidcClientMeta`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on failure.
pub async fn save_client_meta(
    pool: &dyn Pool,
    meta: &OidcClientMeta,
) -> Result<(), neotales_dbapi::DbError> {
    let resources =
        serde_json::to_string(&meta.allowed_resources).unwrap_or_else(|_| "[]".to_owned());
    let now = Timestamp::now_utc().to_string();
    let dcr_exp_param = opt_text_param(meta.dcr_expires_at.as_deref())?;
    let params = [
        text_param(&meta.client_id)?,
        id_param(meta.tenant_id)?,
        opt_id_param(meta.owner_user_id)?,
        text_param(&meta.client_kind)?,
        i64_param(i64::from(meta.suspended))?,
        text_param(&meta.suspended_reason)?,
        text_param(&resources)?,
        i64_param(i64::from(meta.allow_token_exchange))?,
        i64_param(i64::from(meta.allow_device_flow))?,
        i64_param(meta.max_session_grant_secs.clamp(60, 86_400 * 30))?,
        i64_param(i64::from(meta.dcr_registered))?,
        dcr_exp_param,
        text_param(&meta.jwks_json)?,
        text_param(&meta.jwks_uri)?,
        text_param(&now)?,
    ];
    exec_upsert(
        pool,
        "vs_oidc_client_meta",
        &[
            "client_id",
            "tenant_id",
            "owner_user_id",
            "client_kind",
            "suspended",
            "suspended_reason",
            "allowed_resources_json",
            "allow_token_exchange",
            "allow_device_flow",
            "max_session_grant_secs",
            "dcr_registered",
            "dcr_expires_at",
            "jwks_json",
            "jwks_uri",
            "updated_at",
        ],
        &["client_id"],
        &[
            "owner_user_id",
            "client_kind",
            "suspended",
            "suspended_reason",
            "allowed_resources_json",
            "allow_token_exchange",
            "allow_device_flow",
            "max_session_grant_secs",
            "dcr_registered",
            "dcr_expires_at",
            "jwks_json",
            "jwks_uri",
            "updated_at",
        ],
        &params,
    )
    .await?;
    Ok(())
}

/// Suspends all OAuth/bot clients owned by `owner_user_id` and revokes their active session grants.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database failure.
pub async fn suspend_bots_owned_by(
    pool: &dyn Pool,
    tenant_id: Id,
    owner_user_id: Id,
    reason: &str,
) -> Result<Vec<String>, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let oid = id_param(owner_user_id)?;
    let rows = fetch_all(
        pool,
        "SELECT client_id FROM vs_oidc_client_meta \
         WHERE tenant_id = ? AND owner_user_id = ? AND suspended = 0",
        &[tid.clone(), oid.clone()],
    )
    .await?;
    let mut suspended_ids = Vec::new();
    for row in rows {
        if let Ok(cid) = row.read::<String>("client_id") {
            suspended_ids.push(cid);
        }
    }
    if suspended_ids.is_empty() {
        return Ok(suspended_ids);
    }

    let now = Timestamp::now_utc().to_string();
    exec(
        pool,
        "UPDATE vs_oidc_client_meta SET suspended = 1, suspended_reason = ?, updated_at = ? \
         WHERE tenant_id = ? AND owner_user_id = ? AND suspended = 0",
        &[text_param(reason)?, text_param(&now)?, tid.clone(), oid],
    )
    .await?;

    for chunk in suspended_ids.chunks(200) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "UPDATE vs_agent_session_grant SET revoked_at = ? \
             WHERE tenant_id = ? AND revoked_at IS NULL AND client_id IN ({placeholders})"
        );
        let mut params = vec![text_param(&now)?, tid.clone()];
        for cid in chunk {
            params.push(text_param(cid)?);
        }
        exec(pool, &sql, &params).await?;
    }

    Ok(suspended_ids)
}

pub(crate) async fn admin_list_email_rules(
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
    let rules = list_email_rules(&*pool, auth.tenant_id())
        .await
        .unwrap_or_default();
    let policy = load_bot_policy(&*pool, auth.tenant_id()).await;
    ok_json(json!({
        "rules": rules,
        "known_bot_domains": DEFAULT_KNOWN_BOT_DOMAINS,
        "policy": policy,
    }))
}

#[derive(Deserialize)]
struct CreateEmailRuleBody {
    #[serde(default = "default_tenant_scope")]
    scope: String,
    rule_kind: EmailRuleKind,
    pattern: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    revoke_existing: bool,
}

fn default_tenant_scope() -> String {
    "tenant".to_owned()
}

pub(crate) async fn admin_create_email_rule(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, admin_user) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateEmailRuleBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let target_tenant = match body.scope.trim().to_ascii_lowercase().as_str() {
        "global" => Id::nil(),
        "tenant" | "" => auth.tenant_id(),
        _ => {
            return fail(
                StatusCode::BAD_REQUEST,
                "scope must be 'tenant' or 'global'",
            );
        }
    };
    let rule = match create_email_rule(
        &*pool,
        target_tenant,
        body.rule_kind,
        &body.pattern,
        &body.note,
        Some(admin_user.id),
    )
    .await
    {
        Ok(r) => r,
        Err((msg, status)) => return fail(status, msg),
    };

    let revoked_users = if body.revoke_existing && body.rule_kind != EmailRuleKind::BotDomain {
        revoke_sessions_and_keys_for_pattern(
            &*pool,
            &auth,
            auth.tenant_id(),
            body.rule_kind,
            &rule.pattern,
        )
        .await
    } else {
        0
    };

    created_json(json!({
        "rule": rule,
        "revoked_users": revoked_users,
    }))
}

pub(crate) async fn admin_delete_email_rule(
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
        return fail(StatusCode::BAD_REQUEST, "missing rule id");
    };
    let Ok(rule_id) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid rule id");
    };
    match delete_email_rule(&*pool, auth.tenant_id(), rule_id).await {
        Ok(true) => no_content(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "email rule not found"),
        Err(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to delete email rule",
        ),
    }
}

pub(crate) async fn admin_get_bot_policy(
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
    ok_json(json!(load_bot_policy(&*pool, auth.tenant_id()).await))
}

#[derive(Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct UpdateBotPolicyBody {
    #[serde(default)]
    block_known_bot_domains: bool,
    #[serde(default)]
    block_existing_on_login: bool,
    #[serde(default)]
    restrict_bot_sensitive_actions: bool,
    #[serde(default)]
    bot_rate_limit_per_min: u32,
    #[serde(default)]
    require_client_owner: bool,
    #[serde(default)]
    bot_max_token_ttl_secs: u64,
    #[serde(default)]
    bot_forbidden_scopes: Vec<String>,
}

pub(crate) async fn admin_update_bot_policy(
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
    let body: UpdateBotPolicyBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let policy = BotPolicy {
        block_known_bot_domains: body.block_known_bot_domains,
        block_existing_on_login: body.block_existing_on_login,
        restrict_bot_sensitive_actions: body.restrict_bot_sensitive_actions,
        bot_rate_limit_per_min: body.bot_rate_limit_per_min,
        require_client_owner: body.require_client_owner,
        bot_max_token_ttl_secs: body.bot_max_token_ttl_secs.min(86_400 * 30),
        bot_forbidden_scopes: normalize_forbidden_scopes(&body.bot_forbidden_scopes),
    };
    if save_bot_policy(&*pool, auth.tenant_id(), &policy)
        .await
        .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to save bot policy",
        );
    }
    ok_json(json!(policy))
}

pub(crate) async fn admin_list_bot_users(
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
    let qp = query_params(&request);
    let kind_filter = qp.get("kind").and_then(|s| AccountKind::parse(s));
    let limit = qp
        .get("limit")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);

    let Ok(paged) = VaelUserModel::for_tenant(&*pool, auth.tenant_id())
        .paginate(1, limit)
        .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to query users");
    };
    let ids: Vec<Id> = paged.items.iter().map(|u| u.id).collect();
    let metas = load_user_account_meta_batch(&*pool, &ids).await;
    let rules = list_email_rules(&*pool, auth.tenant_id())
        .await
        .unwrap_or_default();

    let mut users_out = Vec::new();
    for u in paged.items {
        let meta = metas.get(&u.id);
        let (kind, signal, matched_domain, manual_override) = if let Some(m) = meta {
            (
                m.account_kind,
                m.bot_signal,
                m.matched_domain.clone(),
                m.manual_override,
            )
        } else if let Some(dom) =
            extract_email_domain(&u.email).and_then(|d| match_known_bot_domain(&d, &rules))
        {
            (AccountKind::Bot, BotSignal::EmailDomain, dom, false)
        } else {
            (AccountKind::Human, BotSignal::None, String::new(), false)
        };
        if let Some(filter) = kind_filter
            && kind != filter
        {
            continue;
        }
        users_out.push(json!({
            "id": u.id.to_string(),
            "email": u.email,
            "status": u.status,
            "account_kind": kind.as_str(),
            "is_bot": kind.is_bot_or_service(),
            "bot_signal": signal.as_str(),
            "matched_domain": matched_domain,
            "manual_override": manual_override,
            "created_at": u.created_at,
        }));
    }

    ok_json(json!({
        "users": users_out,
        "total": paged.total,
    }))
}

#[derive(Deserialize)]
struct SetAccountKindBody {
    account_kind: AccountKind,
    #[serde(default = "default_true_flag")]
    manual_override: bool,
}

const fn default_true_flag() -> bool {
    true
}

pub(crate) async fn admin_set_user_account_kind(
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
    let Some(raw_id) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(user_id) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    let body: SetAccountKindBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(Some(user)) = VaelUserModel::find_by_id(&*pool, user_id).await else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    if user.tenant_id != auth.tenant_id() {
        return fail(StatusCode::NOT_FOUND, "user not found");
    }
    let signal = if body.account_kind == AccountKind::Human {
        BotSignal::None
    } else {
        BotSignal::Manual
    };
    match set_user_account_kind(
        &*pool,
        auth.tenant_id(),
        user_id,
        body.account_kind,
        signal,
        "",
        body.manual_override,
    )
    .await
    {
        Ok(meta) => ok_json(json!(meta)),
        Err(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update account kind",
        ),
    }
}

#[derive(Deserialize)]
struct SuspendBotsBody {
    #[serde(default = "default_suspend_reason")]
    reason: String,
}

fn default_suspend_reason() -> String {
    "suspended by administrator".to_owned()
}

pub(crate) async fn admin_suspend_user_bots(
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
    let Some(raw_id) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(user_id) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    let reason = if let Ok(b) = parse_json_body::<SuspendBotsBody>(request).await {
        b.reason
    } else {
        default_suspend_reason()
    };

    match suspend_bots_owned_by(&*pool, auth.tenant_id(), user_id, &reason).await {
        Ok(suspended_clients) => {
            if !suspended_clients.is_empty() {
                state
                    .metrics
                    .record_anomaly(crate::security::AnomalyKind::BotSuspendedOwnerOffboard);
                crate::alerts::notify_anomaly_with_metrics(
                    state.alerts.as_ref(),
                    Some(&state.metrics),
                    crate::security::AnomalyKind::BotSuspendedOwnerOffboard,
                    Some(user_id),
                    None,
                    None,
                    state.config.pii_log_mode,
                    state.config.audit_ip_mode,
                );
            }
            ok_json(json!({
                "owner_user_id": user_id.to_string(),
                "suspended_clients": suspended_clients,
            }))
        }
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to suspend bots"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_exact_domain_matching_avoids_suffix_spoofing() {
        assert!(domain_matches_pattern(
            "mail.grokbot.com",
            "mail.grokbot.com"
        ));
        assert!(domain_matches_pattern("sub.agentmail.to", "*.agentmail.to"));
        assert!(domain_matches_pattern("agentmail.to", "*.agentmail.to"));
        assert!(!domain_matches_pattern(
            "evilagentmail.to",
            "*.agentmail.to"
        ));
        assert!(!domain_matches_pattern("gmail.com", "mail.grokbot.com"));
    }

    #[test]
    fn pattern_normalization_validates_email_and_domain_rules() {
        assert_eq!(
            normalize_email_pattern(EmailRuleKind::BlockEmail, "  Bot@Mail.GrokBot.com ")
                .expect("valid email"),
            "bot@mail.grokbot.com"
        );
        assert!(normalize_email_pattern(EmailRuleKind::BlockEmail, "no-at.com").is_err());
        assert_eq!(
            normalize_email_pattern(EmailRuleKind::BlockDomain, "*.GrokBot.com ")
                .expect("valid wildcard"),
            "*.grokbot.com"
        );
        assert!(normalize_email_pattern(EmailRuleKind::BlockDomain, "localhost").is_err());
    }
}
