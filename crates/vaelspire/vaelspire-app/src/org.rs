//! Self-service organization `IdP` configuration, DNS TXT (`DoH`) domain verification,
//! email domain policies (`allow_public`, `business_domains_only`, `verified_domains_only`),
//! Home Realm Discovery (`POST /auth/discover`), per-org SCIM tokens, and upstream OIDC SSO + JIT.

use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead as _, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use laravel::axum::http::{HeaderValue, Method, StatusCode, header};
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use vaelx_auth::{hash_password, token_digest};
use vaelx_auth_core::{AuthStore as _, Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;
use vaelx_laravel_resilience::ResilientHttpClient;
use zeroize::Zeroizing;

use crate::config::VaelspireBootstrapConfig;
use crate::ext_store::{
    bytes_param, decode_id_cell, exec, exec_insert_ignore, exec_upsert, fetch_all, fetch_one,
    i64_param, id_param, text_param,
};
use crate::http_util::{
    created_json, extract_cookie, fail, no_content, ok_json, parse_json_body, query_params,
    read_body_bytes, require_admin, resolve_headers_auth,
};
use crate::proxy::validate_outbound_url;
use crate::state::{
    CachedOidcDiscovery, MAX_OIDC_DISCOVERY_CACHE, OIDC_DISCOVERY_TTL, PendingSsoState,
    VaelspireState,
};

const MAX_OUTBOUND_JSON_BYTES: usize = 256 * 1024;
const IDP_SECRET_PREFIX: &str = "enc:v1:";
const SSO_STATE_COOKIE_NAME: &str = "vs_sso_state";

const PUBLIC_EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.uk",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "aol.com",
    "mail.com",
    "gmx.com",
    "gmx.net",
    "yandex.com",
    "yandex.ru",
    "tutanota.com",
    "tuta.io",
    "fastmail.com",
    "zoho.com",
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
];

/// Email domain enrollment policy for an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailPolicy {
    /// Any valid email address is accepted (including consumer domains like `gmail.com`).
    #[default]
    AllowPublic,
    /// Block consumer/free/disposable domains; require a business domain.
    BusinessDomainsOnly,
    /// Restrict sign-up and provisioning strictly to DNS-verified organization domains.
    VerifiedDomainsOnly,
}

impl EmailPolicy {
    /// Stable API & database string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowPublic => "allow_public",
            Self::BusinessDomainsOnly => "business_domains_only",
            Self::VerifiedDomainsOnly => "verified_domains_only",
        }
    }

    /// Parses a policy string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "allow_public" => Some(Self::AllowPublic),
            "business_domains_only" => Some(Self::BusinessDomainsOnly),
            "verified_domains_only" => Some(Self::VerifiedDomainsOnly),
            _ => None,
        }
    }
}

/// Organization policy record exposed at `/org/portal/policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgPolicy {
    /// Email domain enrollment rule.
    pub email_policy: EmailPolicy,
    /// Whether active sessions slide their expiry deadline.
    pub session_sliding: bool,
    /// Idle session timeout in seconds.
    pub session_idle_secs: i64,
    /// Hard absolute session lifetime ceiling in seconds.
    pub session_absolute_secs: i64,
    /// Keep local admin sign-in enabled even if upstream `IdP` fails.
    pub break_glass_enabled: bool,
}

impl Default for OrgPolicy {
    fn default() -> Self {
        Self {
            email_policy: EmailPolicy::AllowPublic,
            session_sliding: true,
            session_idle_secs: 86_400,
            session_absolute_secs: 604_800,
            break_glass_enabled: true,
        }
    }
}

/// Verified DNS TXT domain entry exposed at `/org/portal/domains`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgDomain {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Lowercase normalized domain.
    pub domain: String,
    /// TXT record hostname (`_vaelspire-verify.<domain>`).
    pub txt_record_name: String,
    /// Expected TXT verification token (`vaelspire-site-verification=...`).
    pub verification_token: String,
    /// Whether DNS ownership was verified.
    pub verified: bool,
    /// RFC 3339 verification timestamp when verified.
    pub verified_at: Option<String>,
}

/// Self-service upstream OIDC or SAML 2.0 `IdP` record exposed at `/org/portal/idps`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct OrgIdp {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// `"oidc"` or `"saml"`.
    pub protocol: String,
    /// Upstream OIDC issuer URL.
    pub issuer_url: String,
    /// Upstream OIDC client ID.
    pub client_id: String,
    /// Whether a client secret is stored (never leaked in API responses).
    pub has_client_secret: bool,
    /// Whether SAML metadata XML is stored.
    pub has_metadata_xml: bool,
    /// Enable JIT user provisioning on first SSO sign-in.
    pub jit_provisioning: bool,
    /// Default RBAC role assigned to JIT-provisioned users.
    pub default_role: String,
    /// OIDC claim / SAML attribute carrying group memberships.
    pub group_claim: String,
    /// Whether active for Home Realm Discovery.
    pub enabled: bool,
}

/// Returns `true` if `domain` is a known public/consumer email domain.
#[must_use]
pub fn is_public_email_domain(domain: &str) -> bool {
    let lower = domain.trim().to_ascii_lowercase();
    PUBLIC_EMAIL_DOMAINS.contains(&lower.as_str())
}

/// Validates `email` against `policy` and verified domains.
///
/// # Errors
/// Returns a policy violation message when `email` is rejected.
pub fn validate_email_against_policy(
    email: &str,
    policy: EmailPolicy,
    verified_domains: &[String],
) -> Result<(), &'static str> {
    let domain = email
        .trim()
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty() && d.contains('.'))
        .ok_or("invalid email address")?;

    match policy {
        EmailPolicy::AllowPublic => Ok(()),
        EmailPolicy::BusinessDomainsOnly => {
            if is_public_email_domain(&domain) {
                Err(
                    "organization requires a business email domain (public email providers are disabled)",
                )
            } else {
                Ok(())
            }
        }
        EmailPolicy::VerifiedDomainsOnly => {
            if verified_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&domain))
            {
                Ok(())
            } else {
                Err("organization restricts accounts to verified company domains")
            }
        }
    }
}

/// Loads [`OrgPolicy`] for `tenant_id` (returning defaults if customized row absent).
pub async fn load_org_policy(pool: &dyn Pool, tenant_id: Id) -> OrgPolicy {
    let Ok(tid) = id_param(tenant_id) else {
        return OrgPolicy::default();
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT email_policy, session_sliding, session_idle_secs, session_absolute_secs, break_glass_enabled \
         FROM vs_org_policy WHERE tenant_id = ? LIMIT 1",
        &[tid],
    )
    .await
    else {
        return OrgPolicy::default();
    };
    OrgPolicy {
        email_policy: row
            .read::<String>("email_policy")
            .ok()
            .and_then(|s| EmailPolicy::parse(&s))
            .unwrap_or_default(),
        session_sliding: row.read::<i64>("session_sliding").unwrap_or(1) != 0,
        session_idle_secs: row.read::<i64>("session_idle_secs").unwrap_or(86_400),
        session_absolute_secs: row.read::<i64>("session_absolute_secs").unwrap_or(604_800),
        break_glass_enabled: row.read::<i64>("break_glass_enabled").unwrap_or(1) != 0,
    }
}

/// Loads verified organization domain names for `tenant_id`.
pub async fn load_verified_domains(pool: &dyn Pool, tenant_id: Id) -> Vec<String> {
    let Ok(tid) = id_param(tenant_id) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT domain FROM vs_org_domain WHERE tenant_id = ? AND verified_at IS NOT NULL",
        &[tid],
    )
    .await
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| r.read::<String>("domain").ok())
        .collect()
}

/// Verifies whether `raw_token` is an active per-org SCIM bearer token for `tenant_id`.
pub async fn verify_scim_token(
    pool: &dyn Pool,
    digest_key: &[u8; 32],
    tenant_id: Id,
    raw_token: &str,
) -> bool {
    if !raw_token.starts_with("vs_scim_") {
        return false;
    }
    let (digest, _) = token_digest(digest_key, "scim_token", raw_token);
    let (Ok(tid), Ok(dig)) = (id_param(tenant_id), bytes_param(&digest)) else {
        return false;
    };
    fetch_one(
        pool,
        "SELECT id FROM vs_scim_token WHERE tenant_id = ? AND token_digest = ? AND revoked_at IS NULL LIMIT 1",
        &[tid, dig],
    )
    .await
    .is_ok()
}

fn derive_idp_secret_aead_key(digest_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelspire:org-idp-secret:v1");
    hasher.update(digest_key);
    hasher.finalize().into()
}

fn encrypt_idp_secret(digest_key: &[u8; 32], plaintext: &str) -> Result<String, ()> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let key = derive_idp_secret_aead_key(digest_key);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ())?;
    let mut nonce_bytes = [0_u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|_| ())?;
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|_| ())?;
    let mut packed = Vec::with_capacity(12 + ct.len());
    packed.extend_from_slice(&nonce_bytes);
    packed.extend_from_slice(&ct);
    Ok(format!("{IDP_SECRET_PREFIX}{}", B64_STD.encode(packed)))
}

fn decrypt_idp_secret(digest_key: &[u8; 32], stored: &str) -> Result<String, ()> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    let Some(b64) = stored.strip_prefix(IDP_SECRET_PREFIX) else {
        // Legacy plaintext row written prior to v1 AEAD encryption.
        return Ok(stored.to_owned());
    };
    let packed = B64_STD.decode(b64.as_bytes()).map_err(|_| ())?;
    if packed.len() <= 12 {
        return Err(());
    }
    let (nonce_slice, ct) = packed.split_at(12);
    let nonce_bytes: [u8; 12] = nonce_slice.try_into().map_err(|_| ())?;
    let key = derive_idp_secret_aead_key(digest_key);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ())?;
    let pt = cipher
        .decrypt(&Nonce::from(nonce_bytes), ct)
        .map_err(|_| ())?;
    String::from_utf8(pt).map_err(|_| ())
}

async fn read_limited_json(resp: reqwest::Response) -> Result<serde_json::Value, String> {
    if let Some(len) = resp.content_length()
        && u64::try_from(MAX_OUTBOUND_JSON_BYTES).is_ok_and(|max| len > max)
    {
        return Err("outbound JSON response exceeded 256 KiB limit".to_owned());
    }
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
        let bytes = chunk.map_err(|e| format!("response stream error: {e}"))?;
        if buf.len().saturating_add(bytes.len()) > MAX_OUTBOUND_JSON_BYTES {
            return Err("outbound JSON response exceeded 256 KiB limit".to_owned());
        }
        buf.extend_from_slice(&bytes);
    }
    serde_json::from_slice(&buf).map_err(|e| format!("invalid JSON payload: {e}"))
}

fn is_allowed_doh_url(raw: &str, cfg: &VaelspireBootstrapConfig) -> bool {
    let trimmed = raw.trim();
    if trimmed == "https://cloudflare-dns.com/dns-query" || trimmed == "https://dns.google/resolve"
    {
        return true;
    }
    if cfg.allow_insecure_upstream
        && let Ok(parsed) = url::Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let h = host.trim_matches(['[', ']']);
        return matches!(h, "127.0.0.1" | "::1" | "localhost");
    }
    false
}

/// Queries a DNS-over-HTTPS JSON resolver for TXT records matching `expected_token`.
///
/// # Errors
/// Returns an error string when HTTP transport or JSON decoding fails.
pub async fn verify_dns_txt_over_doh(
    http: &ResilientHttpClient,
    doh_url: &str,
    record_name: &str,
    expected_token: &str,
) -> Result<bool, String> {
    let req = http
        .inner()
        .get(doh_url)
        .query(&[("name", record_name), ("type", "TXT")])
        .header("accept", "application/dns-json")
        .build()
        .map_err(|e| format!("failed to build DoH request: {e}"))?;
    let resp = http
        .send(req)
        .await
        .map_err(|e| format!("DNS-over-HTTPS lookup failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("DNS-over-HTTPS returned HTTP {}", resp.status()));
    }
    let body = read_limited_json(resp)
        .await
        .map_err(|e| format!("invalid DoH JSON response: {e}"))?;
    let answers = body["Answer"].as_array().map_or(&[][..], Vec::as_slice);
    for ans in answers {
        if let Some(raw_data) = ans["data"].as_str() {
            let unquoted = raw_data.trim().trim_matches('"').replace("\" \"", "");
            if unquoted.trim() == expected_token {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(crate) async fn get_org_policy(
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
    let policy = load_org_policy(&*pool, auth.tenant_id()).await;
    ok_json(json!(policy))
}

pub(crate) async fn update_org_policy(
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
    let body: OrgPolicy = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let idle = body.session_idle_secs.clamp(60, 86_400 * 30);
    let abs = body.session_absolute_secs.max(idle);
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(auth.tenant_id())?,
            text_param(body.email_policy.as_str())?,
            i64_param(i64::from(body.session_sliding))?,
            i64_param(idle)?,
            i64_param(abs)?,
            i64_param(i64::from(body.break_glass_enabled))?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_upsert(
        &*pool,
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
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update org policy",
        );
    }
    ok_json(json!(OrgPolicy {
        email_policy: body.email_policy,
        session_sliding: body.session_sliding,
        session_idle_secs: idle,
        session_absolute_secs: abs,
        break_glass_enabled: body.break_glass_enabled,
    }))
}

#[derive(Deserialize)]
struct AddDomainBody {
    domain: String,
}

pub(crate) async fn list_org_domains(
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
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT id, domain, verification_token, verified_at FROM vs_org_domain WHERE tenant_id = ? ORDER BY domain ASC",
        &[tid],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let domains: Vec<OrgDomain> = rows
        .iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            let domain = r.read::<String>("domain").ok()?;
            let token = r.read::<String>("verification_token").unwrap_or_default();
            let verified_at = r
                .read::<String>("verified_at")
                .ok()
                .filter(|s| !s.is_empty());
            Some(OrgDomain {
                id,
                txt_record_name: format!("_vaelspire-verify.{domain}"),
                domain,
                verification_token: token,
                verified: verified_at.is_some(),
                verified_at,
            })
        })
        .collect();
    ok_json(json!({ "domains": domains }))
}

pub(crate) async fn add_org_domain(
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
    let body: AddDomainBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let domain = body
        .domain
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if domain.is_empty() || !domain.contains('.') || domain.contains(' ') {
        return fail(StatusCode::BAD_REQUEST, "invalid domain name");
    }
    let Ok(dom_p) = text_param(&domain) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if let Ok(existing) = fetch_one(
        &*pool,
        "SELECT tenant_id, verified_at FROM vs_org_domain WHERE domain = ? LIMIT 1",
        std::slice::from_ref(&dom_p),
    )
    .await
    {
        let same_tenant =
            decode_id_cell(&existing, "tenant_id").is_ok_and(|tid| tid == auth.tenant_id());
        let is_verified = existing
            .read::<Option<String>>("verified_at")
            .ok()
            .flatten()
            .is_some();
        if same_tenant || is_verified {
            return fail(
                StatusCode::CONFLICT,
                if is_verified {
                    "domain already verified by an organization"
                } else {
                    "domain already registered"
                },
            );
        }
        let _ = exec(
            &*pool,
            "DELETE FROM vs_org_domain WHERE domain = ? AND verified_at IS NULL",
            &[dom_p],
        )
        .await;
    }

    let id = Id::now_v7();
    let mut rnd = [0_u8; 16];
    if getrandom::fill(&mut rnd).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let token = format!(
        "vaelspire-site-verification={}",
        URL_SAFE_NO_PAD.encode(rnd)
    );
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(&domain)?,
            text_param(&token)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_org_domain (id, tenant_id, domain, verification_token, created_at) VALUES (?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "domain already registered");
    }
    created_json(json!(OrgDomain {
        id: id.to_string(),
        txt_record_name: format!("_vaelspire-verify.{domain}"),
        domain,
        verification_token: token,
        verified: false,
        verified_at: None,
    }))
}

#[derive(Deserialize, Default)]
struct VerifyDomainBody {
    #[serde(default)]
    doh_url: Option<String>,
}

pub(crate) async fn verify_org_domain(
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
    let Some(raw_id) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "missing domain id");
    };
    let Ok(did) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid domain id");
    };
    let body_bytes = read_body_bytes(request).await.ok();
    let payload: VerifyDomainBody = body_bytes
        .as_deref()
        .filter(|b| !b.is_empty())
        .and_then(|b| serde_json::from_slice(b).ok())
        .unwrap_or_default();
    let (Ok(tid), Ok(dp)) = (id_param(auth.tenant_id()), id_param(did)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT domain, verification_token FROM vs_org_domain WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid.clone(), dp.clone()],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "domain not found");
    };
    let expected = row.read::<String>("verification_token").unwrap_or_default();
    let domain = row.read::<String>("domain").unwrap_or_default();
    let txt_name = format!("_vaelspire-verify.{domain}");

    let doh = payload
        .doh_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://cloudflare-dns.com/dns-query");
    if !is_allowed_doh_url(doh, &state.config) {
        return fail(StatusCode::BAD_REQUEST, "disallowed DoH resolver URL");
    }
    if let Err(msg) =
        validate_outbound_url(doh, &state.config, state.config.allow_insecure_upstream).await
    {
        return fail(StatusCode::FORBIDDEN, msg);
    }
    match verify_dns_txt_over_doh(&state.http_client, doh, &txt_name, &expected).await {
        Ok(true) => {}
        Ok(false) => {
            return fail(
                StatusCode::BAD_REQUEST,
                "DNS TXT record did not match verification token",
            );
        }
        Err(msg) => return fail(StatusCode::BAD_GATEWAY, &msg),
    }

    let now = Timestamp::now_utc().to_string();
    let Ok(now_p) = text_param(&now) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "UPDATE vs_org_domain SET verified_at = ? WHERE tenant_id = ? AND id = ?",
        &[now_p, tid, dp],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to verify domain");
    }
    ok_json(json!(OrgDomain {
        id: did.to_string(),
        txt_record_name: txt_name,
        domain,
        verification_token: expected,
        verified: true,
        verified_at: Some(now),
    }))
}

#[derive(Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct CreateOrgIdpBody {
    name: String,
    protocol: String,
    #[serde(default)]
    issuer_url: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    metadata_xml: String,
    #[serde(default = "default_true")]
    jit_provisioning: bool,
    #[serde(default = "default_member")]
    default_role: String,
    #[serde(default = "default_groups")]
    group_claim: String,
    #[serde(default)]
    enabled: bool,
}

const fn default_true() -> bool {
    true
}
fn default_member() -> String {
    "member".to_owned()
}
fn default_groups() -> String {
    "groups".to_owned()
}

pub(crate) async fn list_org_idps(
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
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT id, name, protocol, issuer_url, client_id, client_secret, metadata_xml, \
         jit_provisioning, default_role, group_claim, enabled \
         FROM vs_org_idp WHERE tenant_id = ? ORDER BY created_at DESC",
        &[tid],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let idps: Vec<OrgIdp> = rows
        .iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(OrgIdp {
                id,
                name: r.read("name").unwrap_or_default(),
                protocol: r.read("protocol").unwrap_or_default(),
                issuer_url: r.read("issuer_url").unwrap_or_default(),
                client_id: r.read("client_id").unwrap_or_default(),
                has_client_secret: !r
                    .read::<String>("client_secret")
                    .unwrap_or_default()
                    .is_empty(),
                has_metadata_xml: !r
                    .read::<String>("metadata_xml")
                    .unwrap_or_default()
                    .is_empty(),
                jit_provisioning: r.read::<i64>("jit_provisioning").unwrap_or(1) != 0,
                default_role: r.read("default_role").unwrap_or_else(|_| "member".into()),
                group_claim: r.read("group_claim").unwrap_or_else(|_| "groups".into()),
                enabled: r.read::<i64>("enabled").unwrap_or(0) != 0,
            })
        })
        .collect();
    ok_json(json!({ "idps": idps }))
}

pub(crate) async fn create_org_idp(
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
    let body: CreateOrgIdpBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let protocol = body.protocol.trim().to_ascii_lowercase();
    if protocol != "oidc" && protocol != "saml" {
        return fail(StatusCode::BAD_REQUEST, "protocol must be oidc or saml");
    }
    if body.name.trim().is_empty() {
        return fail(StatusCode::BAD_REQUEST, "IdP name cannot be empty");
    }
    let issuer_url = body.issuer_url.trim().to_owned();
    if protocol == "oidc" {
        if !state.config.allow_insecure_upstream && !issuer_url.starts_with("https://") {
            return fail(StatusCode::BAD_REQUEST, "OIDC issuer_url must use https://");
        }
        if let Err(msg) = validate_outbound_url(
            &issuer_url,
            &state.config,
            state.config.allow_insecure_upstream,
        )
        .await
        {
            return fail(StatusCode::BAD_REQUEST, msg);
        }
    }
    let Ok(enc_secret) = encrypt_idp_secret(&state.config.digest_key, body.client_secret.trim())
    else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret encryption failed",
        );
    };

    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(body.name.trim())?,
            text_param(&protocol)?,
            text_param(&issuer_url)?,
            text_param(body.client_id.trim())?,
            text_param(&enc_secret)?,
            text_param(body.metadata_xml.trim())?,
            i64_param(i64::from(body.jit_provisioning))?,
            text_param(body.default_role.trim())?,
            text_param(body.group_claim.trim())?,
            i64_param(i64::from(body.enabled))?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_org_idp (id, tenant_id, name, protocol, issuer_url, client_id, client_secret, \
         metadata_xml, jit_provisioning, default_role, group_claim, enabled, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to save IdP");
    }
    created_json(json!(OrgIdp {
        id: id.to_string(),
        name: body.name.trim().to_owned(),
        protocol,
        issuer_url,
        client_id: body.client_id.trim().to_owned(),
        has_client_secret: !body.client_secret.trim().is_empty(),
        has_metadata_xml: !body.metadata_xml.trim().is_empty(),
        jit_provisioning: body.jit_provisioning,
        default_role: body.default_role.trim().to_owned(),
        group_claim: body.group_claim.trim().to_owned(),
        enabled: body.enabled,
    }))
}

pub(crate) async fn test_org_idp(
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
        return fail(StatusCode::BAD_REQUEST, "missing IdP id");
    };
    let Ok(iid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid IdP id");
    };
    let (Ok(tid), Ok(ip)) = (id_param(auth.tenant_id()), id_param(iid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT protocol, issuer_url, client_id, metadata_xml FROM vs_org_idp WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid, ip],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "IdP not found");
    };
    let protocol = row.read::<String>("protocol").unwrap_or_default();
    let issuer = row.read::<String>("issuer_url").unwrap_or_default();
    let client_id = row.read::<String>("client_id").unwrap_or_default();
    let metadata_xml = row.read::<String>("metadata_xml").unwrap_or_default();

    let mut checks = Vec::new();
    let mut ok = true;
    if protocol == "oidc" {
        let issuer_ok = issuer.starts_with("https://") || issuer.starts_with("http://127.0.0.1");
        checks.push(json!({ "check": "issuer_url_https", "ok": issuer_ok }));
        let cid_ok = !client_id.is_empty();
        checks.push(json!({ "check": "client_id_present", "ok": cid_ok }));
        ok = issuer_ok && cid_ok;
    } else if protocol == "saml" {
        let has_entity = metadata_xml.contains("EntityDescriptor");
        let has_sso = metadata_xml.contains("SingleSignOnService");
        checks.push(json!({ "check": "saml_entity_descriptor", "ok": has_entity }));
        checks.push(json!({ "check": "saml_sso_service", "ok": has_sso }));
        ok = has_entity && has_sso;
    }

    ok_json(json!({
        "idp_id": iid.to_string(),
        "protocol": protocol,
        "ok": ok,
        "checks": checks,
    }))
}

pub(crate) async fn delete_org_idp(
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
        return fail(StatusCode::BAD_REQUEST, "missing IdP id");
    };
    let Ok(iid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid IdP id");
    };
    let (Ok(tid), Ok(ip)) = (id_param(auth.tenant_id()), id_param(iid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    match exec(
        &*pool,
        "DELETE FROM vs_org_idp WHERE tenant_id = ? AND id = ?",
        &[tid, ip],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "IdP not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

#[derive(Deserialize)]
struct CreateScimTokenBody {
    name: String,
}

pub(crate) async fn create_scim_token(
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
    let body: CreateScimTokenBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid token name");
    }
    let mut raw = [0_u8; 32];
    if getrandom::fill(&mut raw).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let token = format!("vs_scim_{}", URL_SAFE_NO_PAD.encode(raw));
    let (digest, _) = token_digest(auth.digest_key(), "scim_token", &token);
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(name)?,
            bytes_param(&digest)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_scim_token (id, tenant_id, name, token_digest, created_at) VALUES (?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to create SCIM token");
    }
    created_json(json!({
        "id": id.to_string(),
        "name": name,
        "token": token,
        "created_at": now,
    }))
}

#[derive(Deserialize)]
struct DiscoverBody {
    email: String,
}

pub(crate) async fn discover_home_realm(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let auth = match resolve_headers_auth(&auth, request.headers()).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let body: DiscoverBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let policy = load_org_policy(&*pool, auth.tenant_id()).await;
    let domain = body
        .email
        .trim()
        .rsplit_once('@')
        .map_or_default(|(_, d)| d.to_ascii_lowercase());
    let verified_domains = load_verified_domains(&*pool, auth.tenant_id()).await;
    let policy_allowed =
        validate_email_against_policy(&body.email, policy.email_policy, &verified_domains);
    let bot_decision =
        crate::bots::evaluate_email_access(&*pool, auth.tenant_id(), &body.email, false).await;
    let combined_allowed = policy_allowed.is_ok() && bot_decision.allowed;
    let combined_reason = policy_allowed
        .err()
        .map(ToOwned::to_owned)
        .or_else(|| bot_decision.block_reason.clone());
    let domain_verified = verified_domains
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&domain));

    if domain_verified
        && let Ok(tid) = id_param(auth.tenant_id())
        && let Ok(row) = fetch_one(
            &*pool,
            "SELECT id, name, protocol, issuer_url FROM vs_org_idp WHERE tenant_id = ? AND enabled = 1 LIMIT 1",
            &[tid],
        )
        .await
    {
        let idp_id = decode_id_cell(&row, "id").ok().map(|id| id.to_string());
        return ok_json(json!({
            "mode": "sso",
            "domain_verified": true,
            "email_policy": policy.email_policy.as_str(),
            "allowed": combined_allowed,
            "reason": combined_reason,
            "account_kind": bot_decision.account_kind.as_str(),
            "is_bot": bot_decision.account_kind.is_bot_or_service(),
            "break_glass_enabled": policy.break_glass_enabled,
            "idp": {
                "id": idp_id,
                "name": row.read::<String>("name").unwrap_or_default(),
                "protocol": row.read::<String>("protocol").unwrap_or_default(),
                "issuer_url": row.read::<String>("issuer_url").unwrap_or_default(),
            }
        }));
    }

    ok_json(json!({
        "mode": "local",
        "domain_verified": domain_verified,
        "email_policy": policy.email_policy.as_str(),
        "allowed": combined_allowed,
        "reason": combined_reason,
        "account_kind": bot_decision.account_kind.as_str(),
        "is_bot": bot_decision.account_kind.is_bot_or_service(),
        "break_glass_enabled": policy.break_glass_enabled,
    }))
}

fn build_sso_authorize_url(
    disc: &CachedOidcDiscovery,
    client_id: &str,
    redirect_uri: &str,
    sso_state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<url::Url, Response> {
    let Ok(mut auth_url) = url::Url::parse(&disc.authorization_endpoint) else {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "invalid upstream authorization_endpoint",
        ));
    };
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", sso_state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(auth_url)
}

pub(crate) async fn sso_start(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    if !state.config.enable_org_portal {
        return fail(StatusCode::NOT_FOUND, "organization SSO is disabled");
    }
    let headers = request.headers().clone();
    let auth = match resolve_headers_auth(&auth, &headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(iid) = request.route("idp_id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "missing or invalid idp_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(tid), Ok(ip)) = (id_param(auth.tenant_id()), id_param(iid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT protocol, issuer_url, client_id, enabled FROM vs_org_idp WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid, ip],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "IdP not found");
    };
    if row.read::<i64>("enabled").unwrap_or(0) == 0 {
        return fail(StatusCode::FORBIDDEN, "upstream IdP is disabled");
    }
    if row.read::<String>("protocol").unwrap_or_default() != "oidc" {
        return fail(
            StatusCode::BAD_REQUEST,
            "only OIDC upstream IdPs support /auth/sso/{id}/start",
        );
    }
    let issuer = row.read::<String>("issuer_url").unwrap_or_default();
    let client_id = row.read::<String>("client_id").unwrap_or_default();
    let disc = match fetch_upstream_oidc_endpoints(&state, &issuer).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    let Ok((sso_state, nonce, code_verifier, code_challenge)) = generate_sso_pkce() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    };
    let redirect_uri = sso_callback_url(&state, iid);
    let auth_url = match build_sso_authorize_url(
        &disc,
        &client_id,
        &redirect_uri,
        &sso_state,
        &nonce,
        &code_challenge,
    ) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let now_inst = Instant::now();
    state.insert_sso_pending(
        sso_state.clone(),
        PendingSsoState {
            tenant_id: auth.tenant_id(),
            idp_id: iid,
            nonce,
            code_verifier,
            issuer_url: disc.issuer,
            token_endpoint: disc.token_endpoint,
            userinfo_endpoint: disc.userinfo_endpoint,
            jwks_uri: disc.jwks_uri,
            created_at: now_inst,
            expires_at: now_inst + Duration::from_secs(600),
        },
    );

    let state_cookie = format_sso_state_cookie(&sso_state, state.config.cookie_secure, 600);
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));
    let mut resp = if wants_json {
        ok_json(json!({
            "authorization_url": auth_url.as_str(),
            "state": sso_state,
            "redirect_uri": redirect_uri,
        }))
    } else {
        match HeaderValue::from_str(auth_url.as_str()) {
            Ok(loc) => Response::from_http(laravel::axum::response::IntoResponse::into_response((
                StatusCode::FOUND,
                [(header::LOCATION, loc)],
            ))),
            Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect URL"),
        }
    };
    if let Ok(hv) = HeaderValue::from_str(&state_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

fn format_sso_state_cookie(value: &str, secure: bool, max_age_secs: i64) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{SSO_STATE_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{sec}"
    )
}

async fn validate_upstream_endpoint(
    url_str: &str,
    cfg: &VaelspireBootstrapConfig,
    label: &str,
) -> Result<(), Response> {
    if !cfg.allow_insecure_upstream && !url_str.starts_with("https://") {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            &format!("upstream {label} must use https://"),
        ));
    }
    validate_outbound_url(url_str, cfg, cfg.allow_insecure_upstream)
        .await
        .map(|_| ())
        .map_err(|msg| fail(StatusCode::FORBIDDEN, &format!("upstream {label}: {msg}")))
}

async fn fetch_upstream_oidc_endpoints(
    state: &VaelspireState,
    issuer: &str,
) -> Result<CachedOidcDiscovery, Response> {
    let norm_issuer = issuer.trim().trim_end_matches('/').to_owned();
    let now = Instant::now();
    if let Ok(mut guard) = state.oidc_discovery_cache.lock() {
        if let Some(cached) = guard.get(&norm_issuer)
            && cached.expires_at > now
        {
            return Ok(cached.clone());
        }
        guard.retain(|_, v| v.expires_at > now);
    }

    validate_upstream_endpoint(&norm_issuer, &state.config, "issuer").await?;
    let disc_url = format!("{norm_issuer}/.well-known/openid-configuration");
    let disc_req = state
        .http_client
        .inner()
        .get(&disc_url)
        .build()
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid discovery URL"))?;
    let resp = state.http_client.send(disc_req).await.map_err(|_| {
        fail(
            StatusCode::BAD_GATEWAY,
            "failed to reach upstream OIDC discovery endpoint",
        )
    })?;
    if !resp.status().is_success() {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "upstream OIDC discovery returned non-success status",
        ));
    }
    let doc = read_limited_json(resp).await.map_err(|_| {
        fail(
            StatusCode::BAD_GATEWAY,
            "invalid upstream OIDC discovery JSON",
        )
    })?;
    let auth_ep = doc["authorization_endpoint"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_GATEWAY,
                "upstream discovery missing authorization_endpoint",
            )
        })?;
    let token_ep = doc["token_endpoint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let userinfo_ep = doc["userinfo_endpoint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let jwks_uri = doc["jwks_uri"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let doc_issuer = doc["issuer"]
        .as_str()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| norm_issuer.clone());

    validate_upstream_endpoint(&auth_ep, &state.config, "authorization_endpoint").await?;
    if !token_ep.is_empty() {
        validate_upstream_endpoint(&token_ep, &state.config, "token_endpoint").await?;
    }
    if !userinfo_ep.is_empty() {
        validate_upstream_endpoint(&userinfo_ep, &state.config, "userinfo_endpoint").await?;
    }
    if let Some(ref jwks) = jwks_uri {
        validate_upstream_endpoint(jwks, &state.config, "jwks_uri").await?;
    }

    let cached = CachedOidcDiscovery {
        issuer: doc_issuer,
        authorization_endpoint: auth_ep,
        token_endpoint: token_ep,
        userinfo_endpoint: userinfo_ep,
        jwks_uri,
        fetched_at: Instant::now(),
        expires_at: Instant::now() + OIDC_DISCOVERY_TTL,
    };
    if let Ok(mut guard) = state.oidc_discovery_cache.lock() {
        if guard.len() >= MAX_OIDC_DISCOVERY_CACHE
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, v)| v.fetched_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(norm_issuer, cached.clone());
    }
    Ok(cached)
}

fn verify_sso_callback_params(
    state: &VaelspireState,
    tenant_id: Id,
    iid: Id,
    req_headers: &laravel::axum::http::HeaderMap,
    params: &std::collections::BTreeMap<String, String>,
) -> Result<(String, PendingSsoState), Response> {
    if let Some(err_code) = params.get("error") {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            &format!("upstream SSO error: {err_code}"),
        ));
    }
    let (Some(code), Some(sso_state)) = (params.get("code"), params.get("state")) else {
        return Err(fail(StatusCode::BAD_REQUEST, "missing code or state"));
    };
    let Some(cookie_state) = extract_cookie(req_headers, SSO_STATE_COOKIE_NAME) else {
        return Err(fail(StatusCode::UNAUTHORIZED, "missing SSO state cookie"));
    };
    if cookie_state
        .as_bytes()
        .ct_eq(sso_state.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(fail(StatusCode::UNAUTHORIZED, "SSO state cookie mismatch"));
    }
    let pending = {
        let mut guard = state
            .sso_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(sso_state)
    };
    let Some(pending) = pending
        .filter(|p| p.idp_id == iid && p.tenant_id == tenant_id && p.expires_at > Instant::now())
    else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "invalid or expired SSO state",
        ));
    };
    Ok((code.clone(), pending))
}

async fn load_org_idp_credentials(
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
    digest_key: &[u8; 32],
) -> Result<(String, String, bool), Response> {
    let (Ok(tid), Ok(ip)) = (id_param(tenant_id), id_param(idp_id)) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT client_id, client_secret, jit_provisioning FROM vs_org_idp WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid, ip],
    )
    .await
    else {
        return Err(fail(StatusCode::NOT_FOUND, "IdP not found"));
    };
    let client_id = row.read::<String>("client_id").unwrap_or_default();
    let stored_secret = row.read::<String>("client_secret").unwrap_or_default();
    let Ok(client_secret) = decrypt_idp_secret(digest_key, &stored_secret) else {
        return Err(fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to decrypt IdP secret",
        ));
    };
    let jit_enabled = row.read::<i64>("jit_provisioning").unwrap_or(1) != 0;
    Ok((client_id, client_secret, jit_enabled))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn sso_callback(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    if !state.config.enable_org_portal {
        return fail(StatusCode::NOT_FOUND, "organization SSO is disabled");
    }
    let req_headers = request.headers().clone();
    let auth = match resolve_headers_auth(&auth, &req_headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(iid) = request.route("idp_id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "missing or invalid idp_id");
    };
    let params: std::collections::BTreeMap<String, String> = if *request.method() == Method::POST {
        let body = match read_body_bytes(request).await {
            Ok(b) => b,
            Err(r) => return r,
        };
        url::form_urlencoded::parse(&body).into_owned().collect()
    } else {
        query_params(&request)
    };
    let (code, pending) =
        match verify_sso_callback_params(&state, auth.tenant_id(), iid, &req_headers, &params) {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (client_id, client_secret, jit_enabled) =
        match load_org_idp_credentials(&*pool, auth.tenant_id(), iid, &state.config.digest_key)
            .await
        {
            Ok(creds) => creds,
            Err(resp) => return resp,
        };
    let redirect_uri = sso_callback_url(&state, iid);

    let verified_claims = match exchange_sso_code(
        &state,
        &pending,
        &code,
        &redirect_uri,
        &client_id,
        &client_secret,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let policy = load_org_policy(&*pool, auth.tenant_id()).await;
    let verified_domains = load_verified_domains(&*pool, auth.tenant_id()).await;
    if let Err(reason) = validate_email_against_policy(
        &verified_claims.email,
        policy.email_policy,
        &verified_domains,
    ) {
        return fail(StatusCode::FORBIDDEN, reason);
    }
    if state.config.enable_bots {
        let decision = crate::bots::evaluate_email_access(
            &*pool,
            auth.tenant_id(),
            &verified_claims.email,
            false,
        )
        .await;
        if !decision.allowed {
            state.metrics.record_email_policy_blocked();
            crate::alerts::notify_anomaly_with_metrics(
                state.alerts.as_ref(),
                Some(&state.metrics),
                crate::security::AnomalyKind::BlockedEmailAttempt,
                None,
                Some(&verified_claims.email),
                None,
                state.config.pii_log_mode,
                state.config.audit_ip_mode,
            );
            return fail(
                StatusCode::FORBIDDEN,
                decision
                    .block_reason
                    .as_deref()
                    .unwrap_or("email or domain blocked by policy"),
            );
        }
    }

    let Ok((user_id, jit_provisioned)) = jit_find_or_provision(
        &auth,
        &*pool,
        iid,
        &verified_claims.sub,
        &verified_claims.email,
        jit_enabled,
    )
    .await
    else {
        return fail(
            StatusCode::FORBIDDEN,
            "user not found or JIT provisioning failed",
        );
    };
    if state.config.enable_bots
        && let Ok(Some(_)) = crate::bots::auto_tag_user_if_bot(
            &*pool,
            auth.tenant_id(),
            user_id,
            &verified_claims.email,
        )
        .await
    {
        state.metrics.record_bot_registration();
        crate::alerts::notify_anomaly_with_metrics(
            state.alerts.as_ref(),
            Some(&state.metrics),
            crate::security::AnomalyKind::BotAccountRegistered,
            Some(user_id),
            Some(&verified_claims.email),
            None,
            state.config.pii_log_mode,
            state.config.audit_ip_mode,
        );
    }

    let Ok(issued) = auth.issue_session(user_id, Timestamp::now_utc()).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "session issuance failed");
    };

    let cookie = auth.format_session_cookie(issued.token().expose());
    let clear_sso_cookie = format_sso_state_cookie("", state.config.cookie_secure, 0);
    let mut resp = ok_json(json!({
        "status": "authenticated",
        "user_id": user_id.to_string(),
        "email": verified_claims.email,
        "jit_provisioned": jit_provisioned,
    }));
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&clear_sso_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

struct VerifiedSsoClaims {
    sub: String,
    email: String,
}

async fn fetch_userinfo_claims(
    state: &VaelspireState,
    userinfo_endpoint: &str,
    access_token: &str,
) -> Result<(String, Option<String>, bool), Response> {
    if userinfo_endpoint.is_empty() {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "upstream identity missing verified email",
        ));
    }
    validate_upstream_endpoint(userinfo_endpoint, &state.config, "userinfo_endpoint").await?;
    let ui_req = state
        .http_client
        .inner()
        .get(userinfo_endpoint)
        .header("authorization", format!("Bearer {access_token}"))
        .build()
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid userinfo endpoint"))?;
    let ui_resp = state
        .http_client
        .send(ui_req)
        .await
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "upstream userinfo failed"))?;
    if !ui_resp.status().is_success() {
        return Err(fail(StatusCode::BAD_GATEWAY, "upstream userinfo failed"));
    }
    let ui_json = read_limited_json(ui_resp)
        .await
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid userinfo JSON"))?;
    let ui_sub = ui_json["sub"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| fail(StatusCode::BAD_GATEWAY, "upstream userinfo missing sub"))?;
    let ui_email = ui_json["email"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let ui_verified = ui_json["email_verified"].as_bool() == Some(true);
    Ok((ui_sub, ui_email, ui_verified))
}

async fn post_sso_token_exchange(
    state: &VaelspireState,
    pending: &PendingSsoState,
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    client_secret: &str,
) -> Result<serde_json::Value, Response> {
    if pending.token_endpoint.is_empty() {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "missing upstream token_endpoint",
        ));
    }
    validate_upstream_endpoint(&pending.token_endpoint, &state.config, "token_endpoint").await?;

    let form_body = {
        let mut form_ser = url::form_urlencoded::Serializer::new(String::new());
        form_ser
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("client_id", client_id)
            .append_pair("code_verifier", &pending.code_verifier);
        if !client_secret.is_empty() {
            form_ser.append_pair("client_secret", client_secret);
        }
        form_ser.finish()
    };

    let tok_req = state
        .http_client
        .inner()
        .post(&pending.token_endpoint)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .build()
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid upstream token endpoint"))?;
    let tok_resp = state
        .http_client
        .send_with_idempotency(tok_req, false)
        .await
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "upstream token request failed"))?;
    if !tok_resp.status().is_success() {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "upstream token exchange failed",
        ));
    }
    read_limited_json(tok_resp)
        .await
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid upstream token JSON"))
}

async fn exchange_sso_code(
    state: &VaelspireState,
    pending: &PendingSsoState,
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    client_secret: &str,
) -> Result<VerifiedSsoClaims, Response> {
    let tok_json =
        post_sso_token_exchange(state, pending, code, redirect_uri, client_id, client_secret)
            .await?;

    let mut verified_sub: Option<String> = None;
    let mut verified_email: Option<String> = None;
    let mut email_verified = false;

    if let Some(id_token) = tok_json["id_token"].as_str().filter(|s| !s.is_empty()) {
        let jwks_uri = pending.jwks_uri.as_deref().ok_or_else(|| {
            fail(
                StatusCode::BAD_GATEWAY,
                "upstream discovery missing jwks_uri for id_token verification",
            )
        })?;
        validate_upstream_endpoint(jwks_uri, &state.config, "jwks_uri").await?;
        let claims = verify_upstream_id_token(
            &state.http_client,
            jwks_uri,
            id_token,
            &pending.issuer_url,
            client_id,
            &pending.nonce,
        )
        .await?;
        verified_sub = Some(claims.sub);
        email_verified = claims.email_verified;
        verified_email = claims.email;
    }

    if !email_verified || verified_email.is_none() || verified_sub.is_none() {
        let access_token = tok_json["access_token"].as_str().ok_or_else(|| {
            fail(
                StatusCode::BAD_GATEWAY,
                "upstream token response missing access_token",
            )
        })?;
        let (ui_sub, ui_email, ui_verified) =
            fetch_userinfo_claims(state, &pending.userinfo_endpoint, access_token).await?;
        if let Some(ref tok_sub) = verified_sub
            && tok_sub != &ui_sub
        {
            return Err(fail(
                StatusCode::FORBIDDEN,
                "upstream id_token and userinfo subject mismatch",
            ));
        }
        verified_sub = verified_sub.or(Some(ui_sub));
        email_verified |= ui_verified;
        verified_email = verified_email.or(ui_email);
    }

    if !email_verified {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "upstream identity email is not verified",
        ));
    }
    let Some(sub) = verified_sub.filter(|s| !s.is_empty()) else {
        return Err(fail(StatusCode::BAD_GATEWAY, "upstream missing subject"));
    };
    let Some(email) = verified_email.filter(|s| !s.is_empty()) else {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "upstream missing email claim",
        ));
    };
    Ok(VerifiedSsoClaims { sub, email })
}

struct IdTokenClaims {
    sub: String,
    email: Option<String>,
    email_verified: bool,
}

fn validate_id_token_claims(
    payload: &serde_json::Value,
    expected_issuer: &str,
    client_id: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims, Response> {
    let iss = payload["iss"]
        .as_str()
        .map_or("", |s| s.trim().trim_end_matches('/'));
    if iss.is_empty() || iss != expected_issuer.trim().trim_end_matches('/') {
        return Err(fail(StatusCode::UNAUTHORIZED, "id_token issuer mismatch"));
    }
    let aud_ok = match &payload["aud"] {
        serde_json::Value::String(s) => s == client_id,
        serde_json::Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(fail(StatusCode::UNAUTHORIZED, "id_token audience mismatch"));
    }
    let now_unix = Timestamp::now_utc().unix_timestamp();
    let Some(exp) = payload["exp"].as_i64() else {
        return Err(fail(StatusCode::UNAUTHORIZED, "id_token missing exp"));
    };
    if exp.saturating_add(30) <= now_unix {
        return Err(fail(StatusCode::UNAUTHORIZED, "id_token expired"));
    }
    if let Some(nbf) = payload["nbf"].as_i64()
        && nbf.saturating_sub(60) > now_unix
    {
        return Err(fail(StatusCode::UNAUTHORIZED, "id_token not yet valid"));
    }
    let tok_nonce = payload["nonce"].as_str().unwrap_or("");
    if tok_nonce.is_empty()
        || tok_nonce
            .as_bytes()
            .ct_eq(expected_nonce.as_bytes())
            .unwrap_u8()
            != 1
    {
        return Err(fail(StatusCode::UNAUTHORIZED, "id_token nonce mismatch"));
    }
    let sub = payload["sub"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "id_token missing sub"))?;
    let email = payload["email"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let email_verified = payload["email_verified"].as_bool() == Some(true);
    Ok(IdTokenClaims {
        sub,
        email,
        email_verified,
    })
}

async fn verify_upstream_id_token(
    client: &ResilientHttpClient,
    jwks_uri: &str,
    id_token: &str,
    expected_issuer: &str,
    client_id: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims, Response> {
    let mut parts = id_token.split('.');
    let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "malformed upstream id_token",
        ));
    };
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(h_b64.as_bytes())
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid id_token header"))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(p_b64.as_bytes())
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid id_token payload"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64.as_bytes())
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid id_token signature"))?;
    let header_val: serde_json::Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid id_token header JSON"))?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid id_token payload JSON"))?;

    let alg = header_val["alg"].as_str().unwrap_or("");
    let kid = header_val["kid"].as_str();
    if !matches!(
        alg,
        "EdDSA" | "ES256" | "ES384" | "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512"
    ) {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "unsupported id_token signing algorithm",
        ));
    }

    let jwks_req = client
        .inner()
        .get(jwks_uri)
        .build()
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid jwks_uri"))?;
    let jwks_resp = client
        .send(jwks_req)
        .await
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "failed to fetch upstream JWKS"))?;
    if !jwks_resp.status().is_success() {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "upstream JWKS endpoint returned error",
        ));
    }
    let jwks = read_limited_json(jwks_resp)
        .await
        .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid upstream JWKS JSON"))?;
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| fail(StatusCode::BAD_GATEWAY, "upstream JWKS missing keys"))?;

    let signing_input = format!("{h_b64}.{p_b64}");
    let verified_sig = keys.iter().any(|jwk| {
        kid.is_none_or(|req_kid| jwk["kid"].as_str() == Some(req_kid))
            && jwk["use"].as_str().is_none_or(|u| u == "sig")
            && verify_jwk_signature(alg, jwk, signing_input.as_bytes(), &sig_bytes)
    });
    if !verified_sig {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "id_token signature verification failed",
        ));
    }

    validate_id_token_claims(&payload, expected_issuer, client_id, expected_nonce)
}

fn verify_jwk_signature(
    alg: &str,
    jwk: &serde_json::Value,
    signing_input: &[u8],
    sig: &[u8],
) -> bool {
    match (alg, jwk["kty"].as_str()) {
        ("EdDSA", Some("OKP")) if jwk["crv"].as_str() == Some("Ed25519") => {
            let Some(x_b64) = jwk["x"].as_str() else {
                return false;
            };
            let Ok(x) = URL_SAFE_NO_PAD.decode(x_b64.as_bytes()) else {
                return false;
            };
            let Ok(pk_bytes): Result<[u8; 32], _> = x.try_into() else {
                return false;
            };
            let Ok(sig_bytes): Result<[u8; 64], _> = sig.try_into() else {
                return false;
            };
            let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
                return false;
            };
            vk.verify_strict(signing_input, &EdSignature::from_bytes(&sig_bytes))
                .is_ok()
        }
        ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", Some("RSA")) => {
            let (Some(n_b64), Some(e_b64)) = (jwk["n"].as_str(), jwk["e"].as_str()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (
                URL_SAFE_NO_PAD.decode(n_b64.as_bytes()),
                URL_SAFE_NO_PAD.decode(e_b64.as_bytes()),
            ) else {
                return false;
            };
            let der = crate::agent_oauth::encode_rsa_spki_pkcs1_der(&n, &e);
            let rsa_alg = match alg {
                "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &RSA_PSS_2048_8192_SHA256,
                "PS384" => &RSA_PSS_2048_8192_SHA384,
                "PS512" => &RSA_PSS_2048_8192_SHA512,
                _ => return false,
            };
            UnparsedPublicKey::new(rsa_alg, &der)
                .verify(signing_input, sig)
                .is_ok()
        }
        ("ES256", Some("EC")) if jwk["crv"].as_str() == Some("P-256") => {
            verify_ec_uncompressed(signing_input, sig, jwk, 32, &ECDSA_P256_SHA256_FIXED)
        }
        ("ES384", Some("EC")) if jwk["crv"].as_str() == Some("P-384") => {
            verify_ec_uncompressed(signing_input, sig, jwk, 48, &ECDSA_P384_SHA384_FIXED)
        }
        _ => false,
    }
}

fn verify_ec_uncompressed(
    signing_input: &[u8],
    sig: &[u8],
    jwk: &serde_json::Value,
    coord_len: usize,
    alg: &'static dyn ring::signature::VerificationAlgorithm,
) -> bool {
    let (Some(x_b64), Some(y_b64)) = (jwk["x"].as_str(), jwk["y"].as_str()) else {
        return false;
    };
    let (Ok(x), Ok(y)) = (
        URL_SAFE_NO_PAD.decode(x_b64.as_bytes()),
        URL_SAFE_NO_PAD.decode(y_b64.as_bytes()),
    ) else {
        return false;
    };
    if x.len() != coord_len || y.len() != coord_len {
        return false;
    }
    let mut point = Vec::with_capacity(1 + coord_len * 2);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    UnparsedPublicKey::new(alg, &point)
        .verify(signing_input, sig)
        .is_ok()
}

fn sso_callback_url(state: &VaelspireState, idp_id: Id) -> String {
    let callback_rel = crate::config::join_route_path(
        &state.config.routes.api_prefix,
        &format!("/auth/sso/{idp_id}/callback"),
    );
    format!(
        "{}{callback_rel}",
        state.config.issuer_url.trim_end_matches('/'),
    )
}

fn generate_sso_pkce() -> Result<(String, String, String, String), ()> {
    let (mut state_bytes, mut nonce_bytes, mut verifier_bytes) =
        ([0_u8; 24], [0_u8; 24], [0_u8; 32]);
    getrandom::fill(&mut state_bytes).map_err(|_| ())?;
    getrandom::fill(&mut nonce_bytes).map_err(|_| ())?;
    getrandom::fill(&mut verifier_bytes).map_err(|_| ())?;
    let sso_state = URL_SAFE_NO_PAD.encode(state_bytes);
    let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    Ok((sso_state, nonce, code_verifier, code_challenge))
}

async fn jit_find_or_provision(
    auth: &VaelAuth,
    pool: &dyn Pool,
    idp_id: Id,
    external_sub: &str,
    email: &str,
    jit_enabled: bool,
) -> Result<(Id, bool), ()> {
    if let (Ok(tid_p), Ok(idp_p), Ok(sub_p)) = (
        id_param(auth.tenant_id()),
        id_param(idp_id),
        text_param(external_sub),
    ) && let Ok(row) = fetch_one(
        pool,
        "SELECT user_id FROM vs_user_identity WHERE tenant_id = ? AND idp_id = ? AND external_sub = ? LIMIT 1",
        &[tid_p, idp_p, sub_p],
    )
    .await
        && let Ok(existing_uid) = decode_id_cell(&row, "user_id")
    {
        return Ok((existing_uid, false));
    }

    let (user_id, jit_provisioned) =
        if let Ok(existing) = auth.store().find_user(auth.tenant_id(), email).await {
            (existing.id, false)
        } else {
            if !jit_enabled {
                return Err(());
            }
            let mut rnd = [0_u8; 24];
            getrandom::fill(&mut rnd).map_err(|_| ())?;
            let hash = tokio::task::spawn_blocking(move || {
                let pw = Zeroizing::new(URL_SAFE_NO_PAD.encode(rnd));
                hash_password(pw.as_bytes())
            })
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
            let engine = auth.engine();
            let user = engine
                .call()
                .sign_up(auth.tenant_id(), email, &hash, Timestamp::now_utc())
                .await
                .map_err(|_| ())?;
            (user.id, true)
        };

    let now = Timestamp::now_utc().to_string();
    if let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(Id::now_v7())?,
            id_param(auth.tenant_id())?,
            id_param(idp_id)?,
            text_param(external_sub)?,
            id_param(user_id)?,
            text_param(&now)?,
        ])
    })() {
        let _ = exec_insert_ignore(
            pool,
            "vs_user_identity",
            &[
                "id",
                "tenant_id",
                "idp_id",
                "external_sub",
                "user_id",
                "created_at",
            ],
            &["tenant_id", "idp_id", "external_sub"],
            &params,
        )
        .await;
    }

    Ok((user_id, jit_provisioned))
}
