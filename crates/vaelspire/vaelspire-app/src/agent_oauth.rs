//! Agent & MCP OAuth 2.1 capabilities:
//! - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
//! - RFC 8707 Resource Indicators (`resource` -> strict JWT `aud` binding)
//! - CIMD (Client ID Metadata Documents over SSRF-guarded HTTPS)
//! - RFC 8628 Device Authorization Grant (`/oauth2/device_authorization`)
//! - RFC 8693 OAuth 2.0 Token Exchange (`act` delegation + strict scope attenuation)
//! - Ephemeral session-scoped agent grants (`/agent-sessions`)

use std::collections::HashSet;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _};
use futures_util::StreamExt as _;
use laravel::axum::Json;
use laravel::axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
};
use ring::hmac;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha384};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_auth_oidc::{GrantType, OidcClient, OidcError, RegisterClientInput, SigningAlgorithm};
use vaelx_auth_verify::Jwk;
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

use crate::bots::{
    AccountKind, OidcClientMeta, auto_tag_user_if_bot, enforce_bot_policy_ceilings,
    is_dcr_client_expired, is_scope_forbidden, load_bot_policy, load_client_meta,
    load_user_account_meta, prune_expired_dcr_clients, save_client_meta,
};
use crate::config::{VaelspireBootstrapConfig, join_route_path, normalize_prefix};
use crate::ext_store::{
    bytes_param, decode_id_cell, exec, exec_insert_ignore, fetch_all, fetch_one, i64_param,
    id_param, opt_id_param, text_param,
};
use crate::http_util::{
    created_json, extract_bearer_token, fail, no_content, ok_json, parse_basic_auth,
    parse_form_or_json, parse_json_body, query_params, require_user, resolve_headers_auth,
    resolve_user_email, user_is_admin,
};
use crate::oidc_http::persist_oidc_client;
use crate::proxy::validate_outbound_url;
use crate::state::{MAX_REPLAY_JTIS, VaelspireState};

pub(crate) const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub(crate) const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub(crate) const CLIENT_ASSERTION_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

const MAX_CIMD_CACHE_ENTRIES: usize = 256;
const MAX_CIMD_BODY_BYTES: usize = 32 * 1024;
const CIMD_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_AUTH_CODE_BINDINGS: usize = 10_000;
const MAX_REVOKED_JTIS: usize = 50_000;
const DEVICE_CODE_TTL_SECS: i64 = 600;
const DEVICE_POLL_INTERVAL_SECS: i64 = 5;
const CLOCK_SKEW_SECS: i64 = 30;
const DPOP_CLOCK_SKEW_SECS: i64 = 300;
const DPOP_NONCE_BUCKET_SECS: i64 = 300;
/// Hard safety cap on recursive RFC 8693 `act` delegation chains in MIT Core.
pub const MAX_DELEGATION_DEPTH: usize = 5;

/// Recursive RFC 8693 `act` delegation claim identifying an agent acting on behalf of a subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorClaim {
    /// Actor subject (e.g. `"agent:cursor-mcp"`).
    pub sub: String,
    /// Actor OAuth client identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Nested prior actor in multi-hop delegation chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

/// RFC 9449 `DPoP` confirmation claim binding an access token to a client's public JWK thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationClaim {
    /// RFC 7638 SHA-256 JWK thumbprint (`jkt`).
    pub jkt: String,
}

/// JWT claims signed by [`AgentSigningKey`] and compatible with [`vaelx_auth_verify::TokenVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentJwtClaims {
    /// Issuer URL (`iss`).
    pub iss: String,
    /// Principal subject (`user_id` or `client_id` for pure `client_credentials`).
    pub sub: String,
    /// Strict RFC 8707 `resource` audience or fallback `client_id`.
    pub aud: String,
    /// Expiration Unix seconds.
    pub exp: i64,
    /// Issued-at Unix seconds.
    pub iat: i64,
    /// Unique JWT identifier (`jti`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Optional OIDC nonce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Normalized subject email if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Tenant UUID string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Space-delimited scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Presenting OAuth `client_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Always `"access"` for bearer tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_use: Option<String>,
    /// Subject account kind (`"human"`, `"bot"`, `"service_account"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_kind: Option<String>,
    /// True when subject or presenting actor is a bot/agent workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_bot: Option<bool>,
    /// RFC 8693 actor claim when an agent acts on behalf of a human/parent principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    /// Ephemeral `vs_agent_session_grant.id` bound to this token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    /// Owning human user ID when the client has an assigned owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Optional RFC 9449 `DPoP` JWK thumbprint binding (`cnf.jkt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<ConfirmationClaim>,
}

/// Deterministic signing key (`ES384` P-384 default, or `EdDSA`) for agent, resource-bound,
/// device-flow, token-exchange, and ephemeral-session JWTs published cleanly at `/.well-known/jwks.json`.
#[derive(Clone)]
pub enum AgentSigningKey {
    /// ECDSA NIST P-384 + SHA-384 signing key.
    Es384 {
        /// RFC 7638 JWK thumbprint key ID.
        kid: String,
        /// Private ECDSA P-384 key.
        signing_key: P384SigningKey,
        /// Corresponding public RFC 7517 JWK.
        jwk: Jwk,
    },
    /// `Ed25519` (`EdDSA`) signing key.
    Ed25519 {
        /// RFC 7638 JWK thumbprint key ID.
        kid: String,
        /// Private Ed25519 key.
        signing_key: SigningKey,
        /// Corresponding public RFC 7517 JWK.
        jwk: Jwk,
    },
}

impl std::fmt::Debug for AgentSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Es384 { kid, .. } => f
                .debug_struct("AgentSigningKey::Es384")
                .field("kid", kid)
                .finish_non_exhaustive(),
            Self::Ed25519 { kid, .. } => f
                .debug_struct("AgentSigningKey::Ed25519")
                .field("kid", kid)
                .finish_non_exhaustive(),
        }
    }
}

impl AgentSigningKey {
    /// Deterministically derives an [`AgentSigningKey`] from `digest_key` and `alg`.
    ///
    /// # Panics
    /// Never panics in practice: fallback scalar `[2_u8; 48]` is well below the NIST P-384 curve order.
    #[must_use]
    pub fn derive(digest_key: &[u8; 32], alg: SigningAlgorithm) -> Self {
        match alg {
            SigningAlgorithm::Es384 => {
                let mut chosen = None;
                for ctr in 0_u32..1024 {
                    let mut h = Sha384::new();
                    h.update(b"vaelspire:agent-jwt:es384:v1:");
                    h.update(digest_key);
                    h.update(ctr.to_be_bytes());
                    let candidate = h.finalize();
                    if let Ok(sk) = P384SigningKey::from_slice(&candidate) {
                        chosen = Some(sk);
                        break;
                    }
                }
                let signing_key = chosen.unwrap_or_else(|| {
                    P384SigningKey::from_slice(&[2_u8; 48]).expect("valid static P-384 fallback")
                });
                let pt = signing_key.verifying_key().to_sec1_point(false);
                let bytes = pt.as_bytes();
                let x = URL_SAFE_NO_PAD.encode(&bytes[1..49]);
                let y = URL_SAFE_NO_PAD.encode(&bytes[49..97]);
                let thumb = json!({ "crv": "P-384", "kty": "EC", "x": x, "y": y });
                let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(thumb.to_string().as_bytes()));
                let jwk = Jwk {
                    kty: "EC".to_owned(),
                    crv: "P-384".to_owned(),
                    alg: Some("ES384".to_owned()),
                    key_use: Some("sig".to_owned()),
                    kid: kid.clone(),
                    x,
                    y: Some(y),
                };
                Self::Es384 {
                    kid,
                    signing_key,
                    jwk,
                }
            }
            SigningAlgorithm::EdDsa => {
                let mut h = Sha256::new();
                h.update(b"vaelspire:agent-jwt:eddsa:v1:");
                h.update(digest_key);
                let seed: [u8; 32] = h.finalize().into();
                let signing_key = SigningKey::from_bytes(&seed);
                let x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
                let thumb = json!({ "crv": "Ed25519", "kty": "OKP", "x": x });
                let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(thumb.to_string().as_bytes()));
                let jwk = Jwk {
                    kty: "OKP".to_owned(),
                    crv: "Ed25519".to_owned(),
                    alg: Some("EdDSA".to_owned()),
                    key_use: Some("sig".to_owned()),
                    kid: kid.clone(),
                    x,
                    y: None,
                };
                Self::Ed25519 {
                    kid,
                    signing_key,
                    jwk,
                }
            }
        }
    }

    /// Public RFC 7517 JWK representation exposed inside `/.well-known/jwks.json`.
    #[must_use]
    pub fn public_jwk(&self) -> Jwk {
        match self {
            Self::Es384 { jwk, .. } | Self::Ed25519 { jwk, .. } => jwk.clone(),
        }
    }

    /// Signs `claims` into a compact JWS (`header.payload.signature`).
    ///
    /// # Errors
    /// Returns an error string on serialization or cryptographic failure.
    pub fn sign_jwt(&self, claims: &AgentJwtClaims) -> Result<String, String> {
        let (alg_str, kid) = match self {
            Self::Es384 { kid, .. } => ("ES384", kid.as_str()),
            Self::Ed25519 { kid, .. } => ("EdDSA", kid.as_str()),
        };
        let header_json = serde_json::to_vec(&json!({
            "typ": "JWT",
            "alg": alg_str,
            "kid": kid,
        }))
        .map_err(|e| format!("failed to serialize JWT header: {e}"))?;
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| format!("failed to serialize JWT claims: {e}"))?;
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let sig_b64 = match self {
            Self::Es384 { signing_key, .. } => {
                let sig: P384Signature = signing_key.sign(signing_input.as_bytes());
                URL_SAFE_NO_PAD.encode(sig.to_bytes())
            }
            Self::Ed25519 { signing_key, .. } => {
                let sig: Signature = signing_key.sign(signing_input.as_bytes());
                URL_SAFE_NO_PAD.encode(sig.to_bytes())
            }
        };
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Verifies a compact JWS minted by this key and checks issuer + expiration.
    ///
    /// # Errors
    /// Returns [`OidcError::InvalidToken`] on malformed tokens, bad signatures, or expiry.
    pub fn verify_jwt(
        &self,
        token: &str,
        expected_issuer: &str,
        now_unix: i64,
    ) -> Result<AgentJwtClaims, OidcError> {
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(OidcError::InvalidToken);
        };
        if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
            return Err(OidcError::InvalidToken);
        }
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64.as_bytes())
            .map_err(|_| OidcError::InvalidToken)?;
        let header_val: Value =
            serde_json::from_slice(&header_bytes).map_err(|_| OidcError::InvalidToken)?;
        let alg = header_val
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(OidcError::InvalidToken)?;
        let kid = header_val
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(OidcError::InvalidToken)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| OidcError::InvalidToken)?;
        let signing_input = format!("{header_b64}.{payload_b64}");

        match self {
            Self::Es384 {
                kid: my_kid,
                signing_key,
                ..
            } if alg == "ES384" && kid == my_kid => {
                let sig =
                    P384Signature::from_slice(&sig_bytes).map_err(|_| OidcError::InvalidToken)?;
                signing_key
                    .verifying_key()
                    .verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| OidcError::InvalidToken)?;
            }
            Self::Ed25519 {
                kid: my_kid,
                signing_key,
                ..
            } if alg == "EdDSA" && kid == my_kid => {
                let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| OidcError::InvalidToken)?;
                let sig = Signature::from_bytes(&arr);
                signing_key
                    .verifying_key()
                    .verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| OidcError::InvalidToken)?;
            }
            _ => return Err(OidcError::InvalidToken),
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| OidcError::InvalidToken)?;
        let claims: AgentJwtClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| OidcError::InvalidToken)?;
        if claims.iss != expected_issuer
            || claims.exp <= now_unix - CLOCK_SKEW_SECS
            || claims.iat > now_unix + CLOCK_SKEW_SECS
            || claims.token_use.as_deref() != Some("access")
        {
            return Err(OidcError::InvalidToken);
        }
        Ok(claims)
    }
}

/// Extra bindings remembered for an authorization code while waiting for `/oauth2/token`.
#[derive(Debug, Clone)]
pub(crate) struct AuthCodeBinding {
    pub resource: Option<String>,
    pub dpop_jkt: Option<String>,
    pub requested_redirect_uri: Option<String>,
    pub registered_redirect_uri: Option<String>,
    pub expires_at: Instant,
}

/// Errors returned when validating an RFC 9449 `DPoP` proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DpopVerifyError {
    Invalid(&'static str),
    UseDpopNonce(String),
}

/// Cached Client ID Metadata Document entry for URL-based public OAuth clients.
#[derive(Debug, Clone)]
pub(crate) struct CachedCimdClient {
    pub client_id: String,
    pub tenant_id: Id,
    pub expires_at: Instant,
}

#[derive(Deserialize)]
struct CimdDocument {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    allowed_resources: Option<Vec<String>>,
    #[serde(default)]
    jwks: Option<Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
}

/// Returns the canonical OIDC issuer URL matching [`VaelspireState::initialize`].
#[must_use]
pub fn effective_oidc_issuer(cfg: &VaelspireBootstrapConfig) -> String {
    let base_issuer = cfg.issuer_url.trim_end_matches('/');
    let oidc_prefix = normalize_prefix(&cfg.routes.oidc_prefix);
    if oidc_prefix.is_empty() {
        base_issuer.to_owned()
    } else {
        format!("{base_issuer}{oidc_prefix}")
    }
}

/// Validates an RFC 8707 `resource` indicator URI against syntax and `allowed_resources`.
///
/// # Errors
/// Returns an `invalid_target` description if malformed, carrying fragments/credentials, or disallowed.
pub fn validate_resource_uri(
    raw: &str,
    allowed_resources: &[String],
    allow_insecure: bool,
) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("invalid_target: resource URI must be non-empty");
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "invalid_target: malformed resource URI")?;
    let scheme_ok = parsed.scheme() == "https" || (allow_insecure && parsed.scheme() == "http");
    if !scheme_ok {
        return Err("invalid_target: resource URI must use https scheme");
    }
    if parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
    {
        return Err("invalid_target: resource URI must not contain fragment or credentials");
    }
    if !allowed_resources.is_empty() {
        let req_norm = trimmed.trim_end_matches('/');
        let ok = allowed_resources.iter().any(|allowed| {
            let allow_norm = allowed.trim().trim_end_matches('/');
            !allow_norm.is_empty()
                && (req_norm == allow_norm || req_norm.starts_with(&format!("{allow_norm}/")))
        });
        if !ok {
            return Err("invalid_target: resource URI is not permitted for this client");
        }
    }
    Ok(trimmed.to_owned())
}

/// Computes `sha256` digest for keying in-memory authorization code bindings or persisted device codes.
#[must_use]
pub fn sha256_digest(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

pub(crate) fn store_auth_code_binding(
    state: &VaelspireState,
    code: &str,
    resource: Option<String>,
    dpop_jkt: Option<String>,
    requested_redirect_uri: Option<String>,
    registered_redirect_uri: Option<String>,
) {
    let digest = sha256_digest(code);
    let now = Instant::now();
    let Ok(mut guard) = state.auth_code_bindings.lock() else {
        return;
    };
    guard.retain(|_, v| v.expires_at > now);
    if guard.len() >= MAX_AUTH_CODE_BINDINGS
        && let Some(oldest) = guard
            .iter()
            .min_by_key(|(_, v)| v.expires_at)
            .map(|(k, _)| *k)
    {
        guard.remove(&oldest);
    }
    guard.insert(
        digest,
        AuthCodeBinding {
            resource,
            dpop_jkt,
            requested_redirect_uri,
            registered_redirect_uri,
            expires_at: now + Duration::from_secs(600),
        },
    );
}

/// Validates an RFC 9449 §10 `dpop_jkt` SHA-256 base64url thumbprint parameter.
///
/// # Errors
/// Returns a static error description if `raw` is not a valid 32-byte base64url thumbprint.
pub fn validate_dpop_jkt(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|_| "invalid_request: malformed dpop_jkt")?;
    if bytes.len() != 32 {
        return Err("invalid_request: dpop_jkt must decode to 32 bytes");
    }
    Ok(trimmed.to_owned())
}

/// Enforces loop prevention and depth bounds on recursive RFC 8693 `act` delegation chains.
///
/// Returns `Ok(true)` when a new `act` hop should be prepended, or `Ok(false)` when
/// the outermost actor is self-attenuating its own token (so the existing `act` chain
/// is preserved without nesting a duplicate hop).
///
/// # Errors
/// Returns a static error description if a delegation cycle or depth limit exceeded is detected.
pub fn validate_delegation_chain(
    existing: Option<&ActorClaim>,
    next_actor_sub: &str,
) -> Result<bool, &'static str> {
    let mut seen: Vec<&str> = Vec::with_capacity(MAX_DELEGATION_DEPTH);
    let mut cur = existing;
    while let Some(actor) = cur {
        if seen.contains(&actor.sub.as_str()) {
            return Err("invalid_grant: delegation cycle detected in act claim");
        }
        seen.push(actor.sub.as_str());
        if seen.len() > MAX_DELEGATION_DEPTH {
            return Err("invalid_grant: delegation chain exceeds maximum depth");
        }
        cur = actor.act.as_deref();
    }
    if existing.is_some_and(|head| head.sub == next_actor_sub) {
        return Ok(false);
    }
    if seen.contains(&next_actor_sub) {
        return Err("invalid_grant: delegation cycle detected in act claim");
    }
    if seen.len() >= MAX_DELEGATION_DEPTH {
        return Err("invalid_grant: delegation chain exceeds maximum depth");
    }
    Ok(true)
}

/// Returns the canonical RFC 9728 Protected Resource Metadata endpoint URL.
#[must_use]
pub(crate) fn protected_resource_metadata_url(state: &VaelspireState) -> String {
    let base_issuer = state.config.issuer_url.trim_end_matches('/');
    let prm_path = join_route_path(
        &state.config.routes.oidc_prefix,
        "/.well-known/oauth-protected-resource",
    );
    format!("{base_issuer}{prm_path}")
}

fn dpop_nonce_for_bucket(state: &VaelspireState, bucket: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, state.config.digest_key.as_ref());
    let mut msg = Vec::with_capacity(32);
    msg.extend_from_slice(b"vaelspire:dpop-nonce:v1:");
    msg.extend_from_slice(&bucket.to_be_bytes());
    let tag = hmac::sign(&key, &msg);
    URL_SAFE_NO_PAD.encode(tag.as_ref())
}

/// Computes the current stateless server-issued `DPoP-Nonce`.
#[must_use]
pub(crate) fn current_dpop_nonce(state: &VaelspireState) -> String {
    let bucket = Timestamp::now_utc()
        .unix_timestamp()
        .div_euclid(DPOP_NONCE_BUCKET_SECS);
    dpop_nonce_for_bucket(state, bucket)
}

/// Validates a client-supplied `DPoP` `nonce` against the current and previous time buckets.
#[must_use]
pub(crate) fn is_valid_dpop_nonce(state: &VaelspireState, raw: &str) -> bool {
    let now_bucket = Timestamp::now_utc()
        .unix_timestamp()
        .div_euclid(DPOP_NONCE_BUCKET_SECS);
    let trimmed = raw.trim().as_bytes();
    for bucket in [now_bucket, now_bucket - 1] {
        let expected = dpop_nonce_for_bucket(state, bucket);
        if trimmed.len() == expected.len() && bool::from(trimmed.ct_eq(expected.as_bytes())) {
            return true;
        }
    }
    false
}

/// Builds an RFC 9449 §8 `use_dpop_nonce` (`400 Bad Request`) response with `DPoP-Nonce` header.
pub(crate) fn dpop_nonce_error_response(nonce: &str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(nv) = HeaderValue::from_str(nonce)
        && let Ok(hn) = laravel::axum::http::HeaderName::from_bytes(b"dpop-nonce")
    {
        headers.insert(hn, nv);
    }
    Response::from_http(
        (
            StatusCode::BAD_REQUEST,
            headers,
            Json(json!({
                "error": "use_dpop_nonce",
                "error_description": "DPoP proof requires a fresh server nonce",
            })),
        )
            .into_response(),
    )
}

pub(crate) fn take_auth_code_binding(
    state: &VaelspireState,
    code: &str,
) -> Option<AuthCodeBinding> {
    let digest = sha256_digest(code);
    let now = Instant::now();
    let Ok(mut guard) = state.auth_code_bindings.lock() else {
        return None;
    };
    guard.retain(|_, v| v.expires_at > now);
    guard.remove(&digest)
}

pub(crate) fn revoke_agent_jti(state: &VaelspireState, jti: &str, exp_unix: i64) {
    let now_unix = Timestamp::now_utc().unix_timestamp();
    let ttl = u64::try_from((exp_unix - now_unix).max(60)).unwrap_or(3600);
    let now = Instant::now();
    let Ok(mut guard) = state.revoked_agent_jtis.lock() else {
        return;
    };
    guard.retain(|_, exp| *exp > now);
    if guard.len() >= MAX_REVOKED_JTIS
        && let Some(oldest) = guard
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest);
    }
    guard.insert(jti.to_owned(), now + Duration::from_secs(ttl));
}

pub(crate) fn is_agent_jti_revoked(state: &VaelspireState, jti: &str) -> bool {
    let now = Instant::now();
    let Ok(mut guard) = state.revoked_agent_jtis.lock() else {
        return false;
    };
    guard.retain(|_, exp| *exp > now);
    guard.contains_key(jti)
}

pub(crate) async fn revoke_agent_jti_persisted(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    tenant_id: Id,
    jti: &str,
    exp_unix: i64,
) {
    revoke_agent_jti(state, jti, exp_unix);
    let Some(p) = pool else {
        return;
    };
    let now = Timestamp::now_utc();
    let now_unix = now.unix_timestamp();
    let effective_exp = exp_unix.max(now_unix + 60);
    let Ok(exp_rfc3339) = format_unix_rfc3339(effective_exp) else {
        return;
    };
    let revoked_at = now.to_string();
    let digest = sha256_digest(jti);
    if let (Ok(dig_p), Ok(tid_p), Ok(exp_p), Ok(rev_p)) = (
        bytes_param(&digest),
        id_param(tenant_id),
        text_param(&exp_rfc3339),
        text_param(&revoked_at),
    ) {
        let _ = exec_insert_ignore(
            p,
            "vs_revoked_token",
            &["jti_digest", "tenant_id", "expires_at", "revoked_at"],
            &["jti_digest"],
            &[dig_p, tid_p, exp_p, rev_p],
        )
        .await;
        if let Ok(now_p) = text_param(&revoked_at) {
            let _ = exec(
                p,
                "DELETE FROM vs_revoked_token WHERE expires_at < ?",
                &[now_p],
            )
            .await;
        }
    }
}

pub(crate) fn extract_auth_token(headers: &HeaderMap) -> Option<(&'static str, &str)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(' ')?;
    let tok = rest.trim();
    if tok.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("Bearer") {
        Some(("Bearer", tok))
    } else if scheme.eq_ignore_ascii_case("DPoP") {
        Some(("DPoP", tok))
    } else {
        None
    }
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    let be = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    if len < 128 {
        out.push(be[3]);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(be[3]);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&be[2..4]);
    } else {
        out.push(0x83);
        out.extend_from_slice(&be[1..4]);
    }
}

fn push_der_integer(out: &mut Vec<u8>, raw: &[u8]) {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map_or(&[0_u8][..], |idx| &raw[idx..]);
    let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    out.push(0x02);
    push_der_len(out, trimmed.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

pub(crate) fn encode_rsa_spki_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut seq_body = Vec::with_capacity(n.len() + e.len() + 16);
    push_der_integer(&mut seq_body, n);
    push_der_integer(&mut seq_body, e);
    let mut der = Vec::with_capacity(seq_body.len() + 8);
    der.push(0x30);
    push_der_len(&mut der, seq_body.len());
    der.extend_from_slice(&seq_body);
    der
}

fn decode_ec_uncompressed(
    jwk_obj: &serde_json::Map<String, Value>,
    coord_len: usize,
) -> Result<(String, String, Vec<u8>), &'static str> {
    let x = jwk_obj
        .get("x")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("EC JWK missing x")?;
    let y = jwk_obj
        .get("y")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("EC JWK missing y")?;
    let x_bytes = URL_SAFE_NO_PAD
        .decode(x.as_bytes())
        .map_err(|_| "invalid base64url in JWK x")?;
    let y_bytes = URL_SAFE_NO_PAD
        .decode(y.as_bytes())
        .map_err(|_| "invalid base64url in JWK y")?;
    if x_bytes.len() != coord_len || y_bytes.len() != coord_len {
        return Err("EC JWK coordinates have invalid byte length");
    }
    let mut sec1 = Vec::with_capacity(1 + coord_len * 2);
    sec1.push(0x04);
    sec1.extend_from_slice(&x_bytes);
    sec1.extend_from_slice(&y_bytes);
    Ok((x.to_owned(), y.to_owned(), sec1))
}

struct RsaJwkComponents {
    n: String,
    e: String,
    n_bytes: Vec<u8>,
    e_bytes: Vec<u8>,
}

fn decode_rsa_components(
    jwk_obj: &serde_json::Map<String, Value>,
) -> Result<RsaJwkComponents, &'static str> {
    let n = jwk_obj
        .get("n")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("RSA JWK missing n")?;
    let e = jwk_obj
        .get("e")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("RSA JWK missing e")?;
    let n_bytes = URL_SAFE_NO_PAD
        .decode(n.as_bytes())
        .map_err(|_| "invalid base64url in RSA JWK n")?;
    let e_bytes = URL_SAFE_NO_PAD
        .decode(e.as_bytes())
        .map_err(|_| "invalid base64url in RSA JWK e")?;
    if n_bytes.len() < 256 || e_bytes.is_empty() {
        return Err("RSA JWK modulus must be at least 2048 bits");
    }
    Ok(RsaJwkComponents {
        n: n.to_owned(),
        e: e.to_owned(),
        n_bytes,
        e_bytes,
    })
}

/// Validates a public JWK (no private `"d"` key material) and computes its RFC 7638 SHA-256 thumbprint.
///
/// Supports `Ed25519` (`OKP`), `P-256` / `P-384` (`EC`), and 2048-bit+ `RSA`.
///
/// # Errors
/// Returns an error string if the JWK is malformed, unsupported, or contains private parameters.
pub fn compute_jwk_thumbprint(jwk: &Value) -> Result<String, &'static str> {
    let obj = jwk.as_object().ok_or("JWK must be a JSON object")?;
    if obj.contains_key("d") {
        return Err("JWK must not contain private key parameter 'd'");
    }
    let kty = obj
        .get("kty")
        .and_then(Value::as_str)
        .ok_or("JWK missing kty")?;
    match kty {
        "OKP" => {
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or("OKP JWK missing crv")?;
            if crv != "Ed25519" {
                return Err("unsupported OKP curve (expected Ed25519)");
            }
            let x = obj
                .get("x")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("OKP JWK missing x")?;
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x.as_bytes())
                .map_err(|_| "invalid base64url in JWK x")?;
            let key_arr: [u8; 32] = x_bytes
                .try_into()
                .map_err(|_| "Ed25519 JWK x must decode to 32 bytes")?;
            let _ = ed25519_dalek::VerifyingKey::from_bytes(&key_arr)
                .map_err(|_| "invalid Ed25519 public key point")?;
            let canon = serde_json::to_string(&json!({
                "crv": "Ed25519",
                "kty": "OKP",
                "x": x,
            }))
            .map_err(|_| "failed canonicalizing JWK")?;
            Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canon.as_bytes())))
        }
        "EC" => {
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or("EC JWK missing crv")?;
            let coord_len = match crv {
                "P-256" => 32,
                "P-384" => 48,
                _ => return Err("unsupported EC curve (expected P-256 or P-384)"),
            };
            let (x, y, sec1) = decode_ec_uncompressed(obj, coord_len)?;
            if crv == "P-384" {
                let _ = P384VerifyingKey::from_sec1_bytes(&sec1)
                    .map_err(|_| "invalid P-384 public key point")?;
            }
            let canon = serde_json::to_string(&json!({
                "crv": crv,
                "kty": "EC",
                "x": x,
                "y": y,
            }))
            .map_err(|_| "failed canonicalizing JWK")?;
            Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canon.as_bytes())))
        }
        "RSA" => {
            let rsa = decode_rsa_components(obj)?;
            let canon = serde_json::to_string(&json!({
                "e": rsa.e,
                "kty": "RSA",
                "n": rsa.n,
            }))
            .map_err(|_| "failed canonicalizing JWK")?;
            Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canon.as_bytes())))
        }
        _ => Err("unsupported JWK kty (expected OKP, EC, or RSA)"),
    }
}

/// Validates a public JWK without private parameters.
///
/// # Errors
/// Returns a static error string when the JWK is invalid or unsupported.
pub fn validate_public_jwk(jwk: &Value) -> Result<(), &'static str> {
    compute_jwk_thumbprint(jwk).map(|_| ())
}

/// Verifies a compact JWS signature against a public JWK (`EdDSA`, `ES256`, `ES384`, or `RS256`).
///
/// # Errors
/// Returns a static error string when signature verification or JWK parsing fails.
pub fn verify_jws_with_jwk(
    compact_jwt: &str,
    jwk: &Value,
    expected_algs: &[&str],
) -> Result<(Value, Value), &'static str> {
    if jwk.get("d").is_some() {
        return Err("JWK must not contain private key parameter 'd'");
    }
    let obj = jwk.as_object().ok_or("JWK must be a JSON object")?;
    let mut parts = compact_jwt.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed compact JWS");
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err("empty segment in compact JWS");
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64.as_bytes())
        .map_err(|_| "invalid JWS header encoding")?;
    let header_val: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| "invalid JWS header JSON")?;
    let alg = header_val
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("JWS missing alg")?;
    if !expected_algs.contains(&alg) {
        return Err("unsupported JWS alg");
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| "invalid JWS signature encoding")?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let kty = obj.get("kty").and_then(Value::as_str).unwrap_or("");
    let crv = obj.get("crv").and_then(Value::as_str).unwrap_or("");
    match alg {
        "EdDSA" => {
            if kty != "OKP" || crv != "Ed25519" {
                return Err("EdDSA requires OKP Ed25519 JWK");
            }
            let x = obj
                .get("x")
                .and_then(Value::as_str)
                .ok_or("JWK missing x")?;
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x.as_bytes())
                .map_err(|_| "invalid JWK x")?;
            let pk_arr: [u8; 32] = x_bytes.try_into().map_err(|_| "invalid Ed25519 key size")?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr)
                .map_err(|_| "invalid Ed25519 key")?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| "invalid EdDSA signature")?;
            let sig = Signature::from_bytes(&sig_arr);
            vk.verify(signing_input.as_bytes(), &sig)
                .map_err(|_| "EdDSA signature verification failed")?;
        }
        "ES256" => {
            if kty != "EC" || crv != "P-256" {
                return Err("ES256 requires EC P-256 JWK");
            }
            let (_, _, sec1) = decode_ec_uncompressed(obj, 32)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .map_err(|_| "ES256 signature verification failed")?;
        }
        "ES384" => {
            if kty != "EC" || crv != "P-384" {
                return Err("ES384 requires EC P-384 JWK");
            }
            let (_, _, sec1) = decode_ec_uncompressed(obj, 48)?;
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &sec1)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .map_err(|_| "ES384 signature verification failed")?;
        }
        "RS256" => {
            if kty != "RSA" {
                return Err("RS256 requires RSA JWK");
            }
            let rsa = decode_rsa_components(obj)?;
            let der = encode_rsa_spki_pkcs1_der(&rsa.n_bytes, &rsa.e_bytes);
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .map_err(|_| "RS256 signature verification failed")?;
        }
        _ => return Err("unsupported JWS algorithm"),
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| "invalid JWS payload encoding")?;
    let payload_val: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| "invalid JWS payload JSON")?;
    Ok((header_val, payload_val))
}

pub(crate) fn canonical_htu_from_str(raw: &str) -> Option<String> {
    let mut url = url::Url::parse(raw.trim()).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port();
    let default_port = match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    let authority = if let Some(p) = port
        && Some(p) != default_port
    {
        format!("{host}:{p}")
    } else {
        host
    };
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    Some(format!("{scheme}://{authority}{path}"))
}

pub(crate) fn endpoint_allowed_htus(
    state: &VaelspireState,
    route_path: &str,
    headers: &HeaderMap,
) -> Vec<String> {
    let mut out = Vec::new();
    let issuer_url = format!(
        "{}{}",
        state.config.issuer_url.trim_end_matches('/'),
        route_path
    );
    if let Some(c) = canonical_htu_from_str(&issuer_url) {
        out.push(c);
    }
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(host) = host_hdr {
        let base_scheme = url::Url::parse(&state.config.issuer_url)
            .ok()
            .map_or("https".to_owned(), |u| u.scheme().to_owned());
        for scheme in [&base_scheme, "https", "http"] {
            if let Some(c) = canonical_htu_from_str(&format!("{scheme}://{host}{route_path}"))
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
    }
    out
}

pub(crate) fn proxy_allowed_htus(
    state: &VaelspireState,
    direct_path: &str,
    headers: &HeaderMap,
) -> Vec<String> {
    let mut out = endpoint_allowed_htus(state, direct_path, headers);
    let fwd_host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fwd_uri = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split('?').next().unwrap_or(s).trim())
        .filter(|s| s.starts_with('/'));
    let fwd_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| matches!(*s, "http" | "https"));
    if let (Some(h), Some(u)) = (fwd_host, fwd_uri) {
        let proto = fwd_proto.unwrap_or("https");
        if let Some(c) = canonical_htu_from_str(&format!("{proto}://{h}{u}"))
            && !out.contains(&c)
        {
            out.push(c);
        }
    }
    out
}

/// Verifies an RFC 9449 `DPoP` proof JWT (`typ: "dpop+jwt"`, `ES384`/`ES256`/`EdDSA`/`RS256`, `htm`, `htu`, `iat`, `jti`, `ath`, `nonce`).
///
/// Returns the verified RFC 7638 `jkt` thumbprint on success.
///
/// # Errors
/// Returns [`DpopVerifyError`] if the proof is malformed, replayed, expired, missing a required server nonce, or fails signature/binding checks.
pub(crate) fn verify_dpop_proof(
    state: &VaelspireState,
    dpop_header: &str,
    expected_htm: &str,
    allowed_htus: &[String],
    expected_access_token: Option<&str>,
) -> Result<String, DpopVerifyError> {
    let first_seg = dpop_header
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(DpopVerifyError::Invalid("malformed DPoP header"))?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(first_seg.as_bytes())
        .map_err(|_| DpopVerifyError::Invalid("invalid DPoP header encoding"))?;
    let unverified_hdr: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| DpopVerifyError::Invalid("invalid DPoP header JSON"))?;
    let typ = unverified_hdr
        .get("typ")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !typ.eq_ignore_ascii_case("dpop+jwt") {
        return Err(DpopVerifyError::Invalid("DPoP header typ must be dpop+jwt"));
    }
    let jwk = unverified_hdr
        .get("jwk")
        .ok_or(DpopVerifyError::Invalid("DPoP header missing embedded jwk"))?;
    let jkt = compute_jwk_thumbprint(jwk).map_err(DpopVerifyError::Invalid)?;
    let (_, payload) = verify_jws_with_jwk(dpop_header, jwk, &["ES384", "ES256", "EdDSA", "RS256"])
        .map_err(DpopVerifyError::Invalid)?;

    let htm = payload
        .get("htm")
        .and_then(Value::as_str)
        .ok_or(DpopVerifyError::Invalid("DPoP proof missing htm"))?;
    if !htm.eq_ignore_ascii_case(expected_htm) {
        return Err(DpopVerifyError::Invalid("DPoP proof htm mismatch"));
    }
    let raw_htu = payload
        .get("htu")
        .and_then(Value::as_str)
        .ok_or(DpopVerifyError::Invalid("DPoP proof missing htu"))?;
    let Some(norm_htu) = canonical_htu_from_str(raw_htu) else {
        return Err(DpopVerifyError::Invalid(
            "DPoP proof htu is not a valid http(s) URL",
        ));
    };
    if !allowed_htus.iter().any(|allowed| allowed == &norm_htu) {
        return Err(DpopVerifyError::Invalid("DPoP proof htu mismatch"));
    }

    let now_unix = Timestamp::now_utc().unix_timestamp();
    let iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(DpopVerifyError::Invalid("DPoP proof missing numeric iat"))?;
    if iat < now_unix - DPOP_CLOCK_SKEW_SECS || iat > now_unix + 60 {
        return Err(DpopVerifyError::Invalid(
            "DPoP proof iat outside acceptable clock skew",
        ));
    }

    let nonce_claim = payload.get("nonce").and_then(Value::as_str);
    if let Some(nonce) = nonce_claim {
        if !is_valid_dpop_nonce(state, nonce) {
            return Err(DpopVerifyError::UseDpopNonce(current_dpop_nonce(state)));
        }
    } else if state.config.require_dpop_nonce {
        return Err(DpopVerifyError::UseDpopNonce(current_dpop_nonce(state)));
    }

    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(DpopVerifyError::Invalid("DPoP proof missing jti"))?;
    if let Some(tok) = expected_access_token {
        let ath = payload
            .get("ath")
            .and_then(Value::as_str)
            .ok_or(DpopVerifyError::Invalid(
                "DPoP proof missing access token hash 'ath'",
            ))?;
        let expected_ath = URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));
        if ath.len() != expected_ath.len()
            || !bool::from(ath.as_bytes().ct_eq(expected_ath.as_bytes()))
        {
            return Err(DpopVerifyError::Invalid("DPoP proof ath mismatch"));
        }
    }

    let replay_key = format!("{jkt}|{jti}");
    if !VaelspireState::record_replay_jti(
        &state.dpop_replay_jtis,
        &replay_key,
        Duration::from_secs(u64::try_from(DPOP_CLOCK_SKEW_SECS).unwrap_or(300)),
        MAX_REPLAY_JTIS,
    ) {
        return Err(DpopVerifyError::Invalid("replayed DPoP proof jti"));
    }

    Ok(jkt)
}

pub(crate) fn verify_agent_request_dpop(
    state: &VaelspireState,
    headers: &HeaderMap,
    method: &str,
    allowed_htus: &[String],
    auth_scheme: &str,
    token: &str,
    claims: &AgentJwtClaims,
) -> Result<Option<String>, DpopVerifyError> {
    if let Some(ref cnf) = claims.cnf {
        if !auth_scheme.eq_ignore_ascii_case("DPoP") {
            return Err(DpopVerifyError::Invalid(
                "DPoP-bound token requires Authorization: DPoP scheme",
            ));
        }
        let dpop_hdr = headers
            .get("dpop")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(DpopVerifyError::Invalid("missing DPoP proof header"))?;
        let jkt = verify_dpop_proof(state, dpop_hdr, method, allowed_htus, Some(token))?;
        if jkt.len() != cnf.jkt.len() || !bool::from(jkt.as_bytes().ct_eq(cnf.jkt.as_bytes())) {
            return Err(DpopVerifyError::Invalid(
                "DPoP proof key does not match token cnf.jkt",
            ));
        }
        return Ok(Some(cnf.jkt.clone()));
    }
    if !auth_scheme.eq_ignore_ascii_case("Bearer") {
        return Err(DpopVerifyError::Invalid(
            "unbound token requires Authorization: Bearer scheme",
        ));
    }
    Ok(None)
}

pub(crate) fn maybe_insert_dpop_nonce_header(
    state: &VaelspireState,
    headers: &mut HeaderMap,
    is_dpop: bool,
) {
    if is_dpop
        && state.config.require_dpop_nonce
        && let Ok(nv) = HeaderValue::from_str(&current_dpop_nonce(state))
        && let Ok(hn) = laravel::axum::http::HeaderName::from_bytes(b"dpop-nonce")
    {
        headers.insert(hn, nv);
    }
}

/// Checks if `client_id` is an HTTPS/HTTP CIMD URL client identifier.
#[must_use]
pub fn is_cimd_client_id(client_id: &str) -> bool {
    let lower = client_id.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// Resolves a URL-based Client ID Metadata Document (CIMD) into an in-memory public [`OidcClient`]
/// when enabled (`cfg.enable_cimd`) with strict SSRF, redirect, size, and schema validation.
///
/// # Errors
/// Returns `(OidcError, &'static str)` if CIMD is disabled, invalid, or rejected by SSRF checks.
#[allow(clippy::too_many_lines)]
pub(crate) async fn resolve_or_fetch_cimd_client(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    tenant_id: Id,
    client_id: &str,
) -> Result<OidcClient, (OidcError, &'static str)> {
    if !state.config.enable_cimd {
        return Err((OidcError::InvalidClient, "CIMD client IDs are disabled"));
    }
    let parsed = url::Url::parse(client_id.trim())
        .map_err(|_| (OidcError::InvalidClient, "malformed CIMD client_id URL"))?;
    let scheme_ok = parsed.scheme() == "https"
        || (state.config.allow_insecure_local_cimd && parsed.scheme() == "http");
    if !scheme_ok {
        return Err((
            OidcError::InvalidClient,
            "CIMD client_id must use https URL",
        ));
    }
    if parsed.path().is_empty()
        || parsed.path() == "/"
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err((
            OidcError::InvalidClient,
            "CIMD client_id URL must include a path without fragment or credentials",
        ));
    }

    if let Ok(mut cache) = state.cimd_cache.lock() {
        let now = Instant::now();
        cache.retain(|_, v| v.expires_at > now);
        if let Some(hit) = cache.get(client_id)
            && hit.tenant_id == tenant_id
            && let Ok(existing) = state.oidc.get_client(&hit.client_id)
        {
            return Ok(existing);
        }
    }

    validate_outbound_url(
        client_id,
        &state.config,
        state.config.allow_insecure_local_cimd,
    )
    .await
    .map_err(|_| {
        (
            OidcError::InvalidClient,
            "CIMD metadata URL blocked by SSRF guard",
        )
    })?;

    let resp = state
        .outpost_client
        .get(parsed.as_str())
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| (OidcError::InvalidClient, "failed to fetch CIMD metadata"))?;
    if !resp.status().is_success() {
        return Err((
            OidcError::InvalidClient,
            "CIMD metadata endpoint returned non-2xx status",
        ));
    }

    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk =
            chunk_res.map_err(|_| (OidcError::InvalidClient, "failed reading CIMD metadata"))?;
        if buf.len() + chunk.len() > MAX_CIMD_BODY_BYTES {
            return Err((OidcError::InvalidClient, "CIMD metadata document too large"));
        }
        buf.extend_from_slice(&chunk);
    }

    let doc: CimdDocument = serde_json::from_slice(&buf)
        .map_err(|_| (OidcError::InvalidClient, "invalid CIMD JSON document"))?;
    if doc.client_id.trim() != client_id.trim() {
        return Err((OidcError::InvalidClient, "CIMD document client_id mismatch"));
    }
    let auth_method = doc.token_endpoint_auth_method.as_deref().unwrap_or("none");
    if !matches!(auth_method, "none" | "private_key_jwt") {
        return Err((
            OidcError::InvalidClient,
            "CIMD clients must use token_endpoint_auth_method=none or private_key_jwt",
        ));
    }
    let (jwks_json, jwks_uri) = parse_client_jwks_fields(
        state,
        auth_method,
        doc.jwks.as_ref(),
        doc.jwks_uri.as_deref(),
    )
    .await
    .map_err(|msg| (OidcError::InvalidClient, msg))?;
    if doc.redirect_uris.is_empty() {
        return Err((
            OidcError::InvalidClient,
            "CIMD client must declare redirect_uris",
        ));
    }
    for uri in &doc.redirect_uris {
        let Ok(u) = url::Url::parse(uri.trim()) else {
            return Err((OidcError::InvalidClient, "invalid redirect_uri in CIMD"));
        };
        if u.fragment().is_some() || !matches!(u.scheme(), "http" | "https") {
            return Err((OidcError::InvalidClient, "disallowed redirect_uri in CIMD"));
        }
    }

    let allowed_scopes: Vec<String> = doc
        .scope
        .as_deref()
        .unwrap_or("openid email profile offline_access")
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let grant_list = doc
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".to_owned(), "refresh_token".to_owned()]);
    let mut grant_types = vec![GrantType::AuthorizationCode];
    if grant_list.iter().any(|g| g == "refresh_token") {
        grant_types.push(GrantType::RefreshToken);
    }
    let allow_device_flow = grant_list.iter().any(|g| g == GRANT_DEVICE_CODE);
    let client_name = doc
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| parsed.host_str().unwrap_or("MCP Client").to_owned());

    let oidc_client = OidcClient::from_persisted(
        doc.client_id.clone(),
        client_name,
        tenant_id,
        doc.redirect_uris,
        allowed_scopes,
        grant_types,
        None,
        true,
    );
    state
        .oidc
        .restore_client(oidc_client.clone())
        .map_err(|_| (OidcError::ServerError, "failed to cache CIMD OIDC client"))?;

    let allowed_resources = doc.allowed_resources.unwrap_or_default();
    if let Some(p) = pool {
        let mut meta = OidcClientMeta::default_for(&doc.client_id, tenant_id);
        "cimd".clone_into(&mut meta.client_kind);
        meta.allowed_resources = allowed_resources;
        meta.allow_device_flow = allow_device_flow;
        meta.jwks_json = jwks_json;
        meta.jwks_uri = jwks_uri;
        let _ = save_client_meta(p, &meta).await;
    }

    if let Ok(mut cache) = state.cimd_cache.lock() {
        let now = Instant::now();
        cache.retain(|_, v| v.expires_at > now);
        if cache.len() >= MAX_CIMD_CACHE_ENTRIES
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(
            doc.client_id.clone(),
            CachedCimdClient {
                client_id: doc.client_id,
                tenant_id,
                expires_at: now + CIMD_CACHE_TTL,
            },
        );
    }

    Ok(oidc_client)
}

/// Ensures an OIDC client (explicitly registered or CIMD URL) is available and not suspended.
pub(crate) async fn resolve_active_client(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    tenant_id: Id,
    client_id: &str,
) -> Result<(OidcClient, OidcClientMeta), (OidcError, &'static str)> {
    let now = Timestamp::now_utc();
    if let Some(p) = pool {
        for expired_cid in prune_expired_dcr_clients(p, &now.to_string()).await {
            let _ = state.oidc.delete_client(&expired_cid);
        }
    }

    let client = if let Ok(c) = state.oidc.get_client(client_id) {
        c
    } else if is_cimd_client_id(client_id) {
        resolve_or_fetch_cimd_client(state, pool, tenant_id, client_id).await?
    } else {
        return Err((OidcError::InvalidClient, "unknown client_id"));
    };

    if client.tenant_id != tenant_id {
        return Err((
            OidcError::UnauthorizedClient,
            "client belongs to another tenant",
        ));
    }

    let meta = if let Some(p) = pool {
        load_client_meta(p, &client.client_id)
            .await
            .unwrap_or_else(|| OidcClientMeta::default_for(&client.client_id, client.tenant_id))
    } else {
        OidcClientMeta::default_for(&client.client_id, client.tenant_id)
    };

    if meta.suspended {
        return Err((OidcError::UnauthorizedClient, "client is suspended"));
    }
    if is_dcr_client_expired(&meta, now) {
        return Err((
            OidcError::UnauthorizedClient,
            "dynamically registered client has expired",
        ));
    }

    Ok((client, meta))
}

pub(crate) fn attenuate_scopes(
    requested: Option<&str>,
    allowed: &[String],
) -> Result<String, &'static str> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        let joined = allowed.join(" ");
        return Ok(if joined.is_empty() {
            "openid".to_owned()
        } else {
            joined
        });
    };
    let mut granted = Vec::new();
    for s in raw.split_whitespace() {
        if !allowed.iter().any(|a| a == s) {
            return Err("invalid_scope");
        }
        if !granted.iter().any(|g| g == s) {
            granted.push(s.to_owned());
        }
    }
    Ok(granted.join(" "))
}

pub(crate) struct MintAgentJwtInput<'a> {
    pub sub: &'a str,
    pub tenant_id: Id,
    pub email: Option<String>,
    pub aud: String,
    pub scope: String,
    pub client_id: &'a str,
    pub account_kind: AccountKind,
    pub is_bot: bool,
    pub act: Option<ActorClaim>,
    pub agent_session_id: Option<String>,
    pub owner_user_id: Option<String>,
    pub cnf_jkt: Option<String>,
    pub ttl_secs: i64,
}

pub(crate) fn mint_agent_jwt(
    state: &VaelspireState,
    input: MintAgentJwtInput<'_>,
) -> Result<(String, i64), String> {
    let now = Timestamp::now_utc().unix_timestamp();
    let ttl = input.ttl_secs.clamp(60, 86_400);
    let claims = AgentJwtClaims {
        iss: effective_oidc_issuer(&state.config),
        sub: input.sub.to_owned(),
        aud: input.aud,
        exp: now + ttl,
        iat: now,
        jti: Some(Id::now_v7().to_string()),
        nonce: None,
        email: input.email,
        tenant_id: Some(input.tenant_id.to_string()),
        scope: Some(input.scope),
        client_id: Some(input.client_id.to_owned()),
        token_use: Some("access".to_owned()),
        account_kind: Some(input.account_kind.as_str().to_owned()),
        is_bot: Some(input.is_bot),
        act: input.act,
        agent_session_id: input.agent_session_id,
        owner_user_id: input.owner_user_id,
        cnf: input.cnf_jkt.map(|jkt| ConfirmationClaim { jkt }),
    };
    let token = state.agent_signing_key.sign_jwt(&claims)?;
    Ok((token, ttl))
}

fn parse_rfc3339_unix(raw: &str) -> Option<i64> {
    OffsetDateTime::parse(raw.trim(), &Rfc3339)
        .ok()
        .map(OffsetDateTime::unix_timestamp)
}

fn format_unix_rfc3339(unix_secs: i64) -> Result<String, &'static str> {
    OffsetDateTime::from_unix_timestamp(unix_secs)
        .map_err(|_| "invalid timestamp")?
        .format(&Rfc3339)
        .map_err(|_| "timestamp format failure")
}

/// Verifies an [`AgentSigningKey`] compact JWT AND checks live revocation (`revoked_agent_jtis`,
/// `vs_oidc_client_meta.suspended`, and `vs_agent_session_grant.revoked_at`/`expires_at`).
pub(crate) async fn verify_agent_jwt_active(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    token: &str,
) -> Result<AgentJwtClaims, OidcError> {
    let now_ts = Timestamp::now_utc();
    let now = now_ts.unix_timestamp();
    let issuer = effective_oidc_issuer(&state.config);
    let claims = state.agent_signing_key.verify_jwt(token, &issuer, now)?;
    if let Some(ref jti) = claims.jti
        && is_agent_jti_revoked(state, jti)
    {
        return Err(OidcError::InvalidToken);
    }
    if let Some(p) = pool {
        if let Some(ref jti) = claims.jti
            && let Ok(dig_p) = bytes_param(&sha256_digest(jti))
            && let Ok(row) = fetch_one(
                p,
                "SELECT expires_at FROM vs_revoked_token WHERE jti_digest = ?",
                &[dig_p],
            )
            .await
        {
            let exp_unix = row
                .read::<String>("expires_at")
                .ok()
                .and_then(|s| parse_rfc3339_unix(&s))
                .unwrap_or(now + 300);
            if exp_unix > now - CLOCK_SKEW_SECS {
                revoke_agent_jti(state, jti, exp_unix);
                return Err(OidcError::InvalidToken);
            }
        }
        if let Some(ref cid) = claims.client_id
            && let Some(meta) = load_client_meta(p, cid).await
            && (meta.suspended || is_dcr_client_expired(&meta, now_ts))
        {
            return Err(OidcError::InvalidToken);
        }
        if let Some(ref grant_id_str) = claims.agent_session_id {
            let Ok(gid) = Id::parse_str(grant_id_str) else {
                return Err(OidcError::InvalidToken);
            };
            let Ok(gparam) = id_param(gid) else {
                return Err(OidcError::ServerError);
            };
            let Ok(row) = fetch_one(
                p,
                "SELECT expires_at, revoked_at FROM vs_agent_session_grant WHERE id = ?",
                &[gparam],
            )
            .await
            else {
                return Err(OidcError::InvalidToken);
            };
            if row
                .read::<String>("revoked_at")
                .is_ok_and(|s| !s.is_empty())
            {
                return Err(OidcError::InvalidToken);
            }
            let exp_unix = row
                .read::<String>("expires_at")
                .ok()
                .and_then(|s| parse_rfc3339_unix(&s))
                .unwrap_or(0);
            if exp_unix <= now {
                return Err(OidcError::InvalidToken);
            }
        }
    }
    Ok(claims)
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata (`GET /.well-known/oauth-protected-resource`).
pub(crate) async fn oauth_protected_resource_metadata(state: Inject<VaelspireState>) -> Response {
    let base_issuer = state.config.issuer_url.trim_end_matches('/');
    let auth_server = effective_oidc_issuer(&state.config);
    let forward_auth_path = join_route_path(&state.config.routes.api_prefix, "/forward-auth");
    ok_json(json!({
        "resource": base_issuer,
        "authorization_servers": [auth_server],
        "jwks_uri": format!("{auth_server}/.well-known/jwks.json"),
        "bearer_methods_supported": ["header"],
        "scopes_supported": [
            "openid",
            "email",
            "profile",
            "offline_access",
            "agent:read",
            "agent:write",
        ],
        "resource_name": state.config.app_name,
        "resource_indicators_supported": true,
        "client_id_metadata_document_supported": state.config.enable_cimd,
        "forward_auth_endpoint": format!("{base_issuer}{forward_auth_path}"),
    }))
}

fn generate_user_code() -> Result<String, &'static str> {
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXYZ23456789";
    let mut rnd = [0_u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| "rng failure")?;
    let mut out = String::with_capacity(9);
    for (idx, b) in rnd.into_iter().enumerate() {
        if idx == 4 {
            out.push('-');
        }
        let ch = ALPHABET[usize::from(b) % ALPHABET.len()] as char;
        out.push(ch);
    }
    Ok(out)
}

#[derive(Deserialize)]
struct DeviceAuthBody {
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

/// RFC 8628 Device Authorization initiation (`POST /oauth2/device_authorization`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn device_authorization(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(scoped) = resolve_headers_auth(&auth, request.headers()).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        );
    };
    let Ok(body) = parse_form_or_json::<DeviceAuthBody>(request).await else {
        return fail(StatusCode::BAD_REQUEST, "invalid_request");
    };

    let (client, meta) = match resolve_active_client(
        &state,
        Some(&*pool),
        scoped.tenant_id(),
        &body.client_id,
    )
    .await
    {
        Ok(v) => v,
        Err((_, msg)) => return fail(StatusCode::UNAUTHORIZED, msg),
    };
    if !meta.allow_device_flow && meta.client_kind != "cimd" {
        return fail(
            StatusCode::BAD_REQUEST,
            "unauthorized_client: device authorization flow is not enabled for this client",
        );
    }
    let bot_policy = load_bot_policy(&*pool, scoped.tenant_id()).await;
    let scope = match attenuate_scopes(body.scope.as_deref(), &client.allowed_scopes) {
        Ok(s) => match enforce_bot_policy_ceilings(&bot_policy, &s, 900, true) {
            Ok((checked_scope, _)) => checked_scope,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        },
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let resource = if let Some(raw_res) = body.resource.as_deref().filter(|s| !s.trim().is_empty())
    {
        match validate_resource_uri(
            raw_res,
            &meta.allowed_resources,
            state.config.allow_insecure_upstream,
        ) {
            Ok(r) => r,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        String::new()
    };

    let mut raw_dev = [0_u8; 32];
    if getrandom::fill(&mut raw_dev).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let device_code = URL_SAFE_NO_PAD.encode(raw_dev);
    let digest = sha256_digest(&device_code);
    let Ok(user_code) = generate_user_code() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    };

    let now = Timestamp::now_utc();
    let now_unix = now.unix_timestamp();
    let Ok(expires_at) = format_unix_rfc3339(now_unix + DEVICE_CODE_TTL_SECS) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "timestamp failure");
    };
    let created_at = now.to_string();

    let Ok(params) = (|| -> Result<Vec<neotales_dbapi::Parameter>, neotales_dbapi::DbError> {
        Ok(vec![
            bytes_param(&digest)?,
            text_param(&user_code)?,
            id_param(scoped.tenant_id())?,
            text_param(&client.client_id)?,
            text_param(&scope)?,
            text_param(&resource)?,
            i64_param(DEVICE_POLL_INTERVAL_SECS)?,
            text_param(&expires_at)?,
            text_param(&created_at)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };

    if exec(
        &*pool,
        "INSERT INTO vs_device_code (device_code_digest, user_code, tenant_id, client_id, \
         scope, resource, status, interval_secs, last_polled_at, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, 0, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to store device code",
        );
    }

    let ui_prefix = normalize_prefix(&state.config.routes.ui_prefix);
    let dev_path = if ui_prefix.is_empty() {
        "/ui/device".to_owned()
    } else {
        format!("{ui_prefix}/device")
    };
    let verification_uri = format!(
        "{}{}",
        state.config.issuer_url.trim_end_matches('/'),
        dev_path
    );
    let verification_uri_complete = format!("{verification_uri}?user_code={user_code}");

    Response::from_http(
        (
            StatusCode::OK,
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(json!({
                "device_code": device_code,
                "user_code": user_code,
                "verification_uri": verification_uri,
                "verification_uri_complete": verification_uri_complete,
                "expires_in": DEVICE_CODE_TTL_SECS,
                "interval": DEVICE_POLL_INTERVAL_SECS,
            })),
        )
            .into_response(),
    )
}

/// Inspects a pending RFC 8628 user code for the authenticated human approval screen (`GET /oauth2/device`).
pub(crate) async fn device_inspect(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, _) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let qp = query_params(&request);
    let Some(user_code) = qp
        .get("user_code")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
    else {
        return fail(StatusCode::BAD_REQUEST, "missing user_code");
    };
    let (Ok(uc_p), Ok(tid_p)) = (text_param(&user_code), id_param(scoped.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT user_code, client_id, scope, resource, status, expires_at \
         FROM vs_device_code WHERE user_code = ? AND tenant_id = ?",
        &[uc_p, tid_p],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "device authorization code not found");
    };
    let client_id = row.read::<String>("client_id").unwrap_or_default();
    let client_name = state
        .oidc
        .get_client(&client_id)
        .map_or_else(|_| client_id.clone(), |c| c.name);
    ok_json(json!({
        "user_code": row.read::<String>("user_code").unwrap_or_default(),
        "client_id": client_id,
        "client_name": client_name,
        "scope": row.read::<String>("scope").unwrap_or_default(),
        "resource": row.read::<String>("resource").unwrap_or_default(),
        "status": row.read::<String>("status").unwrap_or_default(),
        "expires_at": row.read::<String>("expires_at").unwrap_or_default(),
    }))
}

#[derive(Deserialize)]
struct DeviceApproveBody {
    user_code: String,
    #[serde(default = "default_true_b")]
    approve: bool,
    #[serde(default)]
    session_scoped: bool,
    #[serde(default)]
    session_label: String,
    #[serde(default)]
    session_ttl_secs: Option<i64>,
}

const fn default_true_b() -> bool {
    true
}

/// Approves or denies an RFC 8628 device authorization request (`POST /oauth2/device/approve`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn device_approve(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let body: DeviceApproveBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let code_norm = body.user_code.trim().to_ascii_uppercase();
    let (Ok(uc_p), Ok(tid_p)) = (text_param(&code_norm), id_param(scoped.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT client_id, scope, resource, status, expires_at \
         FROM vs_device_code WHERE user_code = ? AND tenant_id = ?",
        &[uc_p.clone(), tid_p.clone()],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "device authorization code not found");
    };

    let status = row.read::<String>("status").unwrap_or_default();
    if status != "pending" {
        return fail(StatusCode::CONFLICT, "device code is no longer pending");
    }
    let now_unix = Timestamp::now_utc().unix_timestamp();
    let exp_unix = row
        .read::<String>("expires_at")
        .ok()
        .and_then(|s| parse_rfc3339_unix(&s))
        .unwrap_or(0);
    if exp_unix <= now_unix {
        return fail(StatusCode::GONE, "device code expired");
    }

    let client_id = row.read::<String>("client_id").unwrap_or_default();
    let scope = row.read::<String>("scope").unwrap_or_default();
    let resource = row.read::<String>("resource").unwrap_or_default();
    let bot_policy = load_bot_policy(&*pool, scoped.tenant_id()).await;
    if body.approve
        && let Err(msg) = enforce_bot_policy_ceilings(&bot_policy, &scope, 900, true)
    {
        return fail(StatusCode::BAD_REQUEST, msg);
    }

    let session_grant_id = if body.approve && body.session_scoped {
        let meta = load_client_meta(&*pool, &client_id)
            .await
            .unwrap_or_else(|| OidcClientMeta::default_for(&client_id, scoped.tenant_id()));
        if meta.suspended || is_dcr_client_expired(&meta, Timestamp::now_utc()) {
            return fail(StatusCode::FORBIDDEN, "client is suspended or expired");
        }
        let max_ttl = meta.max_session_grant_secs.clamp(60, 86_400 * 30);
        let raw_ttl = body.session_ttl_secs.unwrap_or(900).clamp(60, max_ttl);
        let Ok((_, ttl)) = enforce_bot_policy_ceilings(&bot_policy, &scope, raw_ttl, true) else {
            return fail(StatusCode::BAD_REQUEST, "invalid_scope");
        };
        let Ok(grant_exp) = format_unix_rfc3339(now_unix + ttl) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "timestamp failure");
        };
        let grant_id = Id::now_v7();
        let created_at = Timestamp::now_utc().to_string();
        let label = if body.session_label.trim().is_empty() {
            format!("device:{code_norm}")
        } else {
            body.session_label.trim().to_owned()
        };
        let Ok(gp) = (|| -> Result<Vec<neotales_dbapi::Parameter>, neotales_dbapi::DbError> {
            Ok(vec![
                id_param(grant_id)?,
                id_param(scoped.tenant_id())?,
                id_param(user.id)?,
                text_param(&client_id)?,
                text_param(&scope)?,
                text_param(&resource)?,
                text_param(&label)?,
                text_param(&grant_exp)?,
                text_param(&created_at)?,
            ])
        })() else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
        };
        if exec(
            &*pool,
            "INSERT INTO vs_agent_session_grant \
             (id, tenant_id, user_id, client_id, scope, resource, label, expires_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &gp,
        )
        .await
        .is_err()
        {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to persist agent session grant",
            );
        }
        Some(grant_id)
    } else {
        None
    };

    let new_status = if body.approve { "approved" } else { "denied" };
    let Ok(up_params) = (|| -> Result<Vec<neotales_dbapi::Parameter>, neotales_dbapi::DbError> {
        Ok(vec![
            text_param(new_status)?,
            opt_id_param(body.approve.then_some(user.id))?,
            opt_id_param(session_grant_id)?,
            uc_p,
            tid_p,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };

    if exec(
        &*pool,
        "UPDATE vs_device_code SET status = ?, approved_user_id = ?, session_grant_id = ? \
         WHERE user_code = ? AND tenant_id = ? AND status = 'pending'",
        &up_params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update device code",
        );
    }

    ok_json(json!({
        "user_code": code_norm,
        "status": new_status,
        "client_id": client_id,
        "session_grant_id": session_grant_id.map(|id| id.to_string()),
    }))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn exchange_device_code(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    client_id: &str,
    device_code: &str,
    dpop_jkt: Option<String>,
) -> Response {
    let digest = sha256_digest(device_code);
    let (Ok(dig_p), Ok(tid_p)) = (bytes_param(&digest), id_param(tenant_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT client_id, scope, resource, status, approved_user_id, session_grant_id, \
         interval_secs, last_polled_at, expires_at \
         FROM vs_device_code WHERE device_code_digest = ? AND tenant_id = ?",
        &[dig_p.clone(), tid_p.clone()],
    )
    .await
    else {
        return fail(StatusCode::BAD_REQUEST, "invalid_grant");
    };

    let row_cid = row.read::<String>("client_id").unwrap_or_default();
    if row_cid != client_id {
        return fail(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    if let Some(meta) = load_client_meta(pool, client_id).await
        && (meta.suspended || is_dcr_client_expired(&meta, Timestamp::now_utc()))
    {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized_client");
    }

    let now_unix = Timestamp::now_utc().unix_timestamp();
    let exp_unix = row
        .read::<String>("expires_at")
        .ok()
        .and_then(|s| parse_rfc3339_unix(&s))
        .unwrap_or(0);
    if exp_unix <= now_unix {
        return fail(StatusCode::BAD_REQUEST, "expired_token");
    }

    let status = row.read::<String>("status").unwrap_or_default();
    match status.as_str() {
        "denied" => return fail(StatusCode::BAD_REQUEST, "access_denied"),
        "pending" => {
            let interval = row
                .read::<i64>("interval_secs")
                .unwrap_or(DEVICE_POLL_INTERVAL_SECS);
            let last_polled = row.read::<i64>("last_polled_at").unwrap_or(0);
            if last_polled > 0 && now_unix - last_polled < interval {
                let next_interval = interval + 5;
                if let (Ok(ni), Ok(np)) = (i64_param(next_interval), i64_param(now_unix)) {
                    let _ = exec(
                        pool,
                        "UPDATE vs_device_code SET interval_secs = ?, last_polled_at = ? \
                         WHERE device_code_digest = ?",
                        &[ni, np, dig_p],
                    )
                    .await;
                }
                return fail(StatusCode::BAD_REQUEST, "slow_down");
            }
            if let Ok(np) = i64_param(now_unix) {
                let _ = exec(
                    pool,
                    "UPDATE vs_device_code SET last_polled_at = ? WHERE device_code_digest = ?",
                    &[np, dig_p],
                )
                .await;
            }
            return fail(StatusCode::BAD_REQUEST, "authorization_pending");
        }
        "approved" => {}
        _ => return fail(StatusCode::BAD_REQUEST, "invalid_grant"),
    }

    let Ok(approved_uid) = decode_id_cell(&row, "approved_user_id") else {
        return fail(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let consumed = exec(
        pool,
        "UPDATE vs_device_code SET status = 'consumed' \
         WHERE device_code_digest = ? AND tenant_id = ? AND status = 'approved'",
        &[dig_p, tid_p],
    )
    .await
    .unwrap_or(0);
    if consumed == 0 {
        return fail(StatusCode::BAD_REQUEST, "invalid_grant");
    }

    let scope = row
        .read::<String>("scope")
        .unwrap_or_else(|_| "openid".to_owned());
    let resource = row.read::<String>("resource").unwrap_or_default();
    let aud = if resource.is_empty() {
        client_id.to_owned()
    } else {
        resource
    };
    let session_grant_id = decode_id_cell(&row, "session_grant_id")
        .ok()
        .map(|id| id.to_string());

    let user_email = vaelx_laravel_auth::VaelUserModel::find_by_id(pool, approved_uid)
        .await
        .ok()
        .flatten()
        .map(|u| u.email);
    let user_meta = load_user_account_meta(pool, approved_uid).await;
    let client_meta = load_client_meta(pool, client_id).await;
    let account_kind = user_meta.map_or(AccountKind::Human, |m| m.account_kind);
    let bot_policy = load_bot_policy(pool, tenant_id).await;
    let Ok((checked_scope, effective_ttl)) =
        enforce_bot_policy_ceilings(&bot_policy, &scope, 900, true)
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid_scope: scope is forbidden for bot/agent principals",
        );
    };

    let act = ActorClaim {
        sub: format!("agent:{client_id}"),
        client_id: Some(client_id.to_owned()),
        act: None,
    };
    let is_dpop = dpop_jkt.is_some();
    let Ok((token, expires_in)) = mint_agent_jwt(
        state,
        MintAgentJwtInput {
            sub: &approved_uid.to_string(),
            tenant_id,
            email: user_email,
            aud: aud.clone(),
            scope: checked_scope.clone(),
            client_id,
            account_kind,
            is_bot: true,
            act: Some(act),
            agent_session_id: session_grant_id,
            owner_user_id: client_meta
                .and_then(|m| m.owner_user_id)
                .map(|id| id.to_string()),
            cnf_jkt: dpop_jkt,
            ttl_secs: effective_ttl,
        },
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "token signing failure");
    };

    state.metrics.record_agent_token("device_code");
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    maybe_insert_dpop_nonce_header(state, &mut resp_headers, is_dpop);
    Response::from_http(
        (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "access_token": token,
                "token_type": if is_dpop { "DPoP" } else { "Bearer" },
                "expires_in": expires_in,
                "scope": checked_scope,
                "aud": aud,
            })),
        )
            .into_response(),
    )
}

#[derive(Default)]
struct SubjectIdentity {
    sub: String,
    tenant_id: Id,
    email: Option<String>,
    aud: Option<String>,
    scopes: Vec<String>,
    account_kind: AccountKind,
    act: Option<ActorClaim>,
    agent_session_id: Option<String>,
}

async fn resolve_subject_token(
    state: &VaelspireState,
    pool: &dyn Pool,
    subject_token: &str,
) -> Result<SubjectIdentity, OidcError> {
    if let Ok(claims) = verify_agent_jwt_active(state, Some(pool), subject_token).await {
        let tid = claims
            .tenant_id
            .as_deref()
            .and_then(|s| Id::parse_str(s).ok())
            .unwrap_or(Id::nil());
        let account_kind = claims
            .account_kind
            .as_deref()
            .and_then(AccountKind::parse)
            .unwrap_or(AccountKind::Human);
        let scopes = claims
            .scope
            .as_deref()
            .map_or_default(|s| s.split_whitespace().map(ToOwned::to_owned).collect());
        return Ok(SubjectIdentity {
            sub: claims.sub,
            tenant_id: tid,
            email: claims.email,
            aud: Some(claims.aud),
            scopes,
            account_kind,
            act: claims.act,
            agent_session_id: claims.agent_session_id,
        });
    }

    let info = state.oidc.userinfo(subject_token, Timestamp::now_utc())?;
    let tid = info
        .tenant_id
        .as_deref()
        .and_then(|s| Id::parse_str(s).ok())
        .ok_or(OidcError::InvalidToken)?;
    let account_kind = if let Ok(uid) = Id::parse_str(&info.sub) {
        load_user_account_meta(pool, uid)
            .await
            .map_or(AccountKind::Human, |m| m.account_kind)
    } else {
        AccountKind::ServiceAccount
    };
    let scopes = info
        .scope
        .as_deref()
        .map_or_default(|s| s.split_whitespace().map(ToOwned::to_owned).collect());
    Ok(SubjectIdentity {
        sub: info.sub,
        tenant_id: tid,
        email: info.email,
        aud: None,
        scopes,
        account_kind,
        act: None,
        agent_session_id: None,
    })
}

pub(crate) struct TokenExchangeInput<'a> {
    pub tenant_id: Id,
    pub client_id: Option<&'a str>,
    pub client_secret: Option<&'a str>,
    pub client_assertion_type: Option<&'a str>,
    pub client_assertion: Option<&'a str>,
    pub subject_token: Option<&'a str>,
    pub subject_token_type: Option<&'a str>,
    pub requested_scope: Option<&'a str>,
    pub requested_resource: Option<&'a str>,
    pub dpop_jkt: Option<String>,
}

/// RFC 8693 OAuth 2.0 Token Exchange handler (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn exchange_token_rfc8693(
    state: &VaelspireState,
    pool: &dyn Pool,
    input: TokenExchangeInput<'_>,
) -> Response {
    if let Some(tt) = input
        .subject_token_type
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && tt != TOKEN_TYPE_ACCESS
        && tt != "urn:ietf:params:oauth:token-type:jwt"
    {
        return fail(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(subj_tok) = input.subject_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_request");
    };

    let (client, meta) = if let (Some(atype), Some(assertion)) = (
        input.client_assertion_type.filter(|s| !s.trim().is_empty()),
        input.client_assertion.filter(|s| !s.trim().is_empty()),
    ) {
        let token_path = join_route_path(&state.config.routes.oidc_prefix, "/oauth2/token");
        let valid_auds = vec![
            effective_oidc_issuer(&state.config),
            format!(
                "{}{}",
                state.config.issuer_url.trim_end_matches('/'),
                token_path
            ),
        ];
        match authenticate_private_key_jwt(
            state,
            Some(pool),
            input.tenant_id,
            atype,
            assertion,
            input.client_id,
            &valid_auds,
        )
        .await
        {
            Ok(pair) => pair,
            Err(_) => return fail(StatusCode::UNAUTHORIZED, "invalid_client"),
        }
    } else {
        let Some(cid) = input.client_id.filter(|s| !s.trim().is_empty()) else {
            return fail(StatusCode::UNAUTHORIZED, "invalid_client");
        };
        let Ok(client) = state.oidc.authenticate_client(cid, input.client_secret) else {
            return fail(StatusCode::UNAUTHORIZED, "invalid_client");
        };
        if client.tenant_id != input.tenant_id {
            return fail(StatusCode::UNAUTHORIZED, "unauthorized_client");
        }
        let meta = load_client_meta(pool, &client.client_id)
            .await
            .unwrap_or_else(|| OidcClientMeta::default_for(&client.client_id, client.tenant_id));
        if (!meta.jwks_json.trim().is_empty() || !meta.jwks_uri.trim().is_empty())
            && !client.is_confidential()
        {
            return fail(StatusCode::UNAUTHORIZED, "invalid_client");
        }
        (client, meta)
    };

    if meta.suspended
        || !meta.allow_token_exchange
        || is_dcr_client_expired(&meta, Timestamp::now_utc())
    {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized_client");
    }

    let Ok(subject) = resolve_subject_token(state, pool, subj_tok).await else {
        return fail(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    if subject.tenant_id != client.tenant_id {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized_client");
    }

    let subj_set: HashSet<&str> = subject.scopes.iter().map(String::as_str).collect();
    let granted_scopes: Vec<String> = if let Some(req) = input
        .requested_scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut list = Vec::new();
        for s in req.split_whitespace() {
            if !subj_set.contains(s) || !client.allowed_scopes.iter().any(|a| a == s) {
                return fail(StatusCode::BAD_REQUEST, "invalid_scope");
            }
            if !list.iter().any(|x| x == s) {
                list.push(s.to_owned());
            }
        }
        list
    } else {
        let mut list = Vec::new();
        for s in &subject.scopes {
            if client.allowed_scopes.iter().any(|a| a == s) && !list.iter().any(|x| x == s) {
                list.push(s.clone());
            }
        }
        if list.is_empty() && subj_set.contains("openid") {
            list.push("openid".to_owned());
        }
        list
    };
    let raw_scope_str = granted_scopes.join(" ");
    let bot_policy = load_bot_policy(pool, client.tenant_id).await;
    let Ok((scope_str, effective_ttl)) =
        enforce_bot_policy_ceilings(&bot_policy, &raw_scope_str, 600, true)
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid_scope: scope is forbidden for bot/agent principals",
        );
    };

    let aud = if let Some(raw_res) = input
        .requested_resource
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match validate_resource_uri(
            raw_res,
            &meta.allowed_resources,
            state.config.allow_insecure_upstream,
        ) {
            Ok(r) => r,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        subject.aud.unwrap_or_else(|| client.client_id.clone())
    };

    let next_actor_sub = format!("agent:{}", client.client_id);
    let act = match validate_delegation_chain(subject.act.as_ref(), &next_actor_sub) {
        Ok(true) => ActorClaim {
            sub: next_actor_sub,
            client_id: Some(client.client_id.clone()),
            act: subject.act.map(Box::new),
        },
        Ok(false) => match subject.act {
            Some(existing) => existing,
            None => ActorClaim {
                sub: next_actor_sub,
                client_id: Some(client.client_id.clone()),
                act: None,
            },
        },
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let is_dpop = input.dpop_jkt.is_some();
    let Ok((token, expires_in)) = mint_agent_jwt(
        state,
        MintAgentJwtInput {
            sub: &subject.sub,
            tenant_id: client.tenant_id,
            email: subject.email,
            aud: aud.clone(),
            scope: scope_str.clone(),
            client_id: &client.client_id,
            account_kind: subject.account_kind,
            is_bot: true,
            act: Some(act),
            agent_session_id: subject.agent_session_id,
            owner_user_id: meta.owner_user_id.map(|id| id.to_string()),
            cnf_jkt: input.dpop_jkt,
            ttl_secs: effective_ttl,
        },
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "token signing failure");
    };

    state.metrics.record_agent_token("token_exchange");
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    maybe_insert_dpop_nonce_header(state, &mut resp_headers, is_dpop);
    Response::from_http(
        (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "access_token": token,
                "issued_token_type": TOKEN_TYPE_ACCESS,
                "token_type": if is_dpop { "DPoP" } else { "Bearer" },
                "expires_in": expires_in,
                "scope": scope_str,
                "aud": aud,
            })),
        )
            .into_response(),
    )
}

/// Lists ephemeral session-scoped agent grants for the authenticated user (`GET /agent-sessions`).
pub(crate) async fn list_agent_sessions(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(tid_p), Ok(uid_p)) = (id_param(scoped.tenant_id()), id_param(user.id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT id, client_id, scope, resource, label, expires_at, revoked_at, created_at \
         FROM vs_agent_session_grant WHERE tenant_id = ? AND user_id = ? \
         ORDER BY created_at DESC",
        &[tid_p, uid_p],
    )
    .await
    else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to load agent sessions",
        );
    };
    let mut sessions = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(id) = decode_id_cell(&row, "id") else {
            continue;
        };
        sessions.push(json!({
            "id": id.to_string(),
            "client_id": row.read::<String>("client_id").unwrap_or_default(),
            "scope": row.read::<String>("scope").unwrap_or_default(),
            "resource": row.read::<String>("resource").unwrap_or_default(),
            "label": row.read::<String>("label").unwrap_or_default(),
            "expires_at": row.read::<String>("expires_at").unwrap_or_default(),
            "revoked_at": row.read::<String>("revoked_at").ok().filter(|s| !s.is_empty()),
            "created_at": row.read::<String>("created_at").unwrap_or_default(),
        }));
    }
    ok_json(json!({ "sessions": sessions }))
}

#[derive(Deserialize)]
struct CreateAgentSessionBody {
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    label: String,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

/// Creates a short-lived, revocable session-scoped agent grant (`POST /agent-sessions`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn create_agent_session(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let req_path = request.uri().path().to_owned();
    let dpop_jkt = if let Some(dpop_hdr) = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let allowed_htus = endpoint_allowed_htus(&state, &req_path, &headers);
        match verify_dpop_proof(&state, dpop_hdr, "POST", &allowed_htus, None) {
            Ok(jkt) => Some(jkt),
            Err(DpopVerifyError::UseDpopNonce(nonce)) => {
                return dpop_nonce_error_response(&nonce);
            }
            Err(DpopVerifyError::Invalid(msg)) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        None
    };
    let body: CreateAgentSessionBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };

    let (client, meta) = match resolve_active_client(
        &state,
        Some(&*pool),
        scoped.tenant_id(),
        &body.client_id,
    )
    .await
    {
        Ok(v) => v,
        Err((_, msg)) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let bot_policy = load_bot_policy(&*pool, scoped.tenant_id()).await;
    let raw_scope = match attenuate_scopes(body.scope.as_deref(), &client.allowed_scopes) {
        Ok(s) => s,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let max_ttl = meta.max_session_grant_secs.clamp(60, 86_400 * 30);
    let raw_ttl = body.ttl_secs.unwrap_or(900).clamp(60, max_ttl);
    let (scope, ttl_secs) =
        match enforce_bot_policy_ceilings(&bot_policy, &raw_scope, raw_ttl, true) {
            Ok(v) => v,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        };
    let resource = if let Some(raw_res) = body.resource.as_deref().filter(|s| !s.trim().is_empty())
    {
        match validate_resource_uri(
            raw_res,
            &meta.allowed_resources,
            state.config.allow_insecure_upstream,
        ) {
            Ok(r) => r,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        String::new()
    };

    let now = Timestamp::now_utc();
    let Ok(expires_at) = format_unix_rfc3339(now.unix_timestamp() + ttl_secs) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "timestamp failure");
    };
    let created_at = now.to_string();
    let grant_id = Id::now_v7();
    let label = body.label.trim().to_owned();

    let Ok(params) = (|| -> Result<Vec<neotales_dbapi::Parameter>, neotales_dbapi::DbError> {
        Ok(vec![
            id_param(grant_id)?,
            id_param(scoped.tenant_id())?,
            id_param(user.id)?,
            text_param(&client.client_id)?,
            text_param(&scope)?,
            text_param(&resource)?,
            text_param(&label)?,
            text_param(&expires_at)?,
            text_param(&created_at)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
    };

    if exec(
        &*pool,
        "INSERT INTO vs_agent_session_grant \
         (id, tenant_id, user_id, client_id, scope, resource, label, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to store agent session grant",
        );
    }

    let user_email = resolve_user_email(&dbapi, user.id).await;
    if let Some(ref em) = user_email {
        let _ = auto_tag_user_if_bot(&*pool, scoped.tenant_id(), user.id, em).await;
    }
    let account_kind = load_user_account_meta(&*pool, user.id)
        .await
        .map_or(AccountKind::Human, |m| m.account_kind);
    let aud = if resource.is_empty() {
        client.client_id.clone()
    } else {
        resource.clone()
    };

    let is_dpop = dpop_jkt.is_some();
    let Ok((token, expires_in)) = mint_agent_jwt(
        &state,
        MintAgentJwtInput {
            sub: &user.id.to_string(),
            tenant_id: scoped.tenant_id(),
            email: user_email,
            aud: aud.clone(),
            scope: scope.clone(),
            client_id: &client.client_id,
            account_kind,
            is_bot: true,
            act: Some(ActorClaim {
                sub: format!("agent:{}", client.client_id),
                client_id: Some(client.client_id.clone()),
                act: None,
            }),
            agent_session_id: Some(grant_id.to_string()),
            owner_user_id: meta.owner_user_id.map(|id| id.to_string()),
            cnf_jkt: dpop_jkt,
            ttl_secs,
        },
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "token signing failure");
    };

    state.metrics.record_agent_token("session_grant");
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    maybe_insert_dpop_nonce_header(&state, &mut resp_headers, is_dpop);
    Response::from_http(
        (
            StatusCode::CREATED,
            resp_headers,
            Json(json!({
                "session_grant": {
                    "id": grant_id.to_string(),
                    "client_id": client.client_id,
                    "scope": scope,
                    "resource": resource,
                    "label": label,
                    "expires_at": expires_at,
                    "created_at": created_at,
                },
                "access_token": token,
                "token_type": if is_dpop { "DPoP" } else { "Bearer" },
                "expires_in": expires_in,
                "aud": aud,
            })),
        )
            .into_response(),
    )
}

/// Immediately revokes an ephemeral agent session grant (`DELETE /agent-sessions/{id}`).
pub(crate) async fn revoke_agent_session(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Some(raw_id) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "missing session grant id");
    };
    let Ok(gid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid session grant id");
    };
    let is_admin = user_is_admin(&scoped, Some(&*pool), &user).await;
    let now = Timestamp::now_utc().to_string();
    let affected = if is_admin {
        let (Ok(now_p), Ok(gid_p), Ok(tid_p)) = (
            text_param(&now),
            id_param(gid),
            id_param(scoped.tenant_id()),
        ) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
        };
        exec(
            &*pool,
            "UPDATE vs_agent_session_grant SET revoked_at = ? \
             WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL",
            &[now_p, gid_p, tid_p],
        )
        .await
    } else {
        let (Ok(now_p), Ok(gid_p), Ok(tid_p), Ok(uid_p)) = (
            text_param(&now),
            id_param(gid),
            id_param(scoped.tenant_id()),
            id_param(user.id),
        ) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter failure");
        };
        exec(
            &*pool,
            "UPDATE vs_agent_session_grant SET revoked_at = ? \
             WHERE id = ? AND tenant_id = ? AND user_id = ? AND revoked_at IS NULL",
            &[now_p, gid_p, tid_p, uid_p],
        )
        .await
    };
    match affected {
        Ok(n) if n > 0 => no_content(),
        Ok(_) => fail(StatusCode::NOT_FOUND, "agent session grant not found"),
        Err(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to revoke agent session grant",
        ),
    }
}

/// Ensures `parse_basic_auth` helper remains cleanly exercised for client auth if callers send Basic auth.
#[allow(dead_code)]
pub(crate) fn extract_client_credentials(
    auth_header: Option<&str>,
    body_cid: Option<String>,
    body_csec: Option<String>,
) -> Option<(String, Option<String>)> {
    if let Some((cid, sec)) = parse_basic_auth(auth_header) {
        return Some((cid, Some(sec)));
    }
    body_cid.map(|cid| (cid, body_csec))
}

pub(crate) async fn parse_client_jwks_fields(
    state: &VaelspireState,
    auth_method: &str,
    jwks: Option<&Value>,
    jwks_uri: Option<&str>,
) -> Result<(String, String), &'static str> {
    let mut jwks_json = String::new();
    let mut uri_out = String::new();

    if let Some(j) = jwks {
        let keys = j
            .get("keys")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or("jwks must be an object with non-empty 'keys' array")?;
        for k in keys {
            validate_public_jwk(k)?;
        }
        jwks_json = serde_json::to_string(j).map_err(|_| "invalid jwks JSON")?;
    }

    if let Some(raw_uri) = jwks_uri.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = url::Url::parse(raw_uri).map_err(|_| "malformed jwks_uri")?;
        let scheme_ok = parsed.scheme() == "https"
            || (state.config.allow_insecure_local_cimd && parsed.scheme() == "http");
        if !scheme_ok {
            return Err("jwks_uri must use https URL");
        }
        validate_outbound_url(
            raw_uri,
            &state.config,
            state.config.allow_insecure_local_cimd,
        )
        .await
        .map_err(|_| "jwks_uri blocked by SSRF guard")?;
        uri_out = raw_uri.to_owned();
    }

    if auth_method == "private_key_jwt" && jwks_json.is_empty() && uri_out.is_empty() {
        return Err("private_key_jwt requires inline jwks or jwks_uri");
    }
    Ok((jwks_json, uri_out))
}

async fn resolve_client_public_jwks(
    state: &VaelspireState,
    meta: &OidcClientMeta,
) -> Result<Vec<Value>, &'static str> {
    if !meta.jwks_json.trim().is_empty() {
        let val: Value =
            serde_json::from_str(&meta.jwks_json).map_err(|_| "corrupt stored client jwks")?;
        let keys = val
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("stored jwks missing keys")?;
        return Ok(keys.clone());
    }
    let raw_uri = meta.jwks_uri.trim();
    if raw_uri.is_empty() {
        return Err("client has no jwks or jwks_uri configured");
    }
    validate_outbound_url(
        raw_uri,
        &state.config,
        state.config.allow_insecure_local_cimd,
    )
    .await
    .map_err(|_| "client jwks_uri blocked by SSRF guard")?;
    let resp = state
        .outpost_client
        .get(raw_uri)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| "failed to fetch client jwks_uri")?;
    if !resp.status().is_success() {
        return Err("client jwks_uri returned non-2xx status");
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|_| "failed reading client jwks_uri")?;
        if buf.len() + chunk.len() > MAX_CIMD_BODY_BYTES {
            return Err("client jwks_uri response too large");
        }
        buf.extend_from_slice(&chunk);
    }
    let val: Value = serde_json::from_slice(&buf).map_err(|_| "invalid client jwks JSON")?;
    let keys = val
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("remote jwks missing keys")?;
    Ok(keys.clone())
}

fn claim_aud_matches(aud_val: &Value, valid_auds: &[String]) -> bool {
    let matches_str = |cand: &str| {
        let c_norm = cand.trim().trim_end_matches('/');
        valid_auds
            .iter()
            .any(|v| v.trim().trim_end_matches('/') == c_norm)
    };
    match aud_val {
        Value::String(s) => matches_str(s),
        Value::Array(arr) => arr.iter().any(|x| x.as_str().is_some_and(matches_str)),
        _ => false,
    }
}

/// Authenticates an RFC 7523 `private_key_jwt` client assertion against registered or CIMD JWKS.
///
/// # Errors
/// Returns [`OidcError`] if assertion format, issuer/subject, audience, expiration, replay, or signature fails.
pub(crate) async fn authenticate_private_key_jwt(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    tenant_id: Id,
    assertion_type: &str,
    assertion: &str,
    expected_client_id: Option<&str>,
    valid_auds: &[String],
) -> Result<(OidcClient, OidcClientMeta), OidcError> {
    if assertion_type.trim() != CLIENT_ASSERTION_JWT_BEARER {
        return Err(OidcError::InvalidClient);
    }
    let mut parts = assertion.trim().split('.');
    let (Some(h_b64), Some(p_b64), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::InvalidClient);
    };
    let h_bytes = URL_SAFE_NO_PAD
        .decode(h_b64.as_bytes())
        .map_err(|_| OidcError::InvalidClient)?;
    let p_bytes = URL_SAFE_NO_PAD
        .decode(p_b64.as_bytes())
        .map_err(|_| OidcError::InvalidClient)?;
    let unverified_hdr: Value =
        serde_json::from_slice(&h_bytes).map_err(|_| OidcError::InvalidClient)?;
    let unverified_pay: Value =
        serde_json::from_slice(&p_bytes).map_err(|_| OidcError::InvalidClient)?;

    let iss = unverified_pay
        .get("iss")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(OidcError::InvalidClient)?;
    let sub = unverified_pay
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or(OidcError::InvalidClient)?;
    if iss != sub {
        return Err(OidcError::InvalidClient);
    }
    if let Some(exp_cid) = expected_client_id.map(str::trim).filter(|s| !s.is_empty())
        && exp_cid != iss
    {
        return Err(OidcError::InvalidClient);
    }

    let now_unix = Timestamp::now_utc().unix_timestamp();
    let exp = unverified_pay
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(OidcError::InvalidClient)?;
    if exp <= now_unix - CLOCK_SKEW_SECS {
        return Err(OidcError::InvalidClient);
    }
    if let Some(iat) = unverified_pay.get("iat").and_then(Value::as_i64)
        && iat > now_unix + CLOCK_SKEW_SECS
    {
        return Err(OidcError::InvalidClient);
    }
    let aud_val = unverified_pay.get("aud").ok_or(OidcError::InvalidClient)?;
    if !claim_aud_matches(aud_val, valid_auds) {
        return Err(OidcError::InvalidClient);
    }
    let jti = unverified_pay
        .get("jti")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(OidcError::InvalidClient)?;

    let (client, meta) = resolve_active_client(state, pool, tenant_id, iss)
        .await
        .map_err(|(e, _)| e)?;
    let keys = resolve_client_public_jwks(state, &meta)
        .await
        .map_err(|_| OidcError::InvalidClient)?;
    let req_kid = unverified_hdr.get("kid").and_then(Value::as_str);

    let mut verified = false;
    for k in &keys {
        if let Some(target_kid) = req_kid
            && k.get("kid").and_then(Value::as_str) != Some(target_kid)
        {
            continue;
        }
        if verify_jws_with_jwk(assertion.trim(), k, &["ES384", "ES256", "EdDSA", "RS256"]).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(OidcError::InvalidClient);
    }

    let ttl_secs = u64::try_from((exp - now_unix).clamp(60, 3600)).unwrap_or(300);
    if !VaelspireState::record_replay_jti(
        &state.client_assertion_jtis,
        &format!("{}|{jti}", client.client_id),
        Duration::from_secs(ttl_secs),
        MAX_REPLAY_JTIS,
    ) {
        return Err(OidcError::InvalidClient);
    }

    Ok((client, meta))
}

#[derive(Deserialize)]
struct DynamicRegisterBody {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    jwks: Option<Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    allowed_resources: Vec<String>,
}

fn is_valid_dcr_redirect_uri(raw: &str) -> bool {
    let Ok(u) = url::Url::parse(raw.trim()) else {
        return false;
    };
    if u.fragment().is_some() || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    match u.scheme() {
        "https" => u.host_str().is_some(),
        "http" => u.host_str().is_some_and(|h| {
            let norm = h.trim_matches(['[', ']']).to_ascii_lowercase();
            matches!(norm.as_str(), "localhost" | "127.0.0.1" | "::1")
        }),
        _ => false,
    }
}

fn parse_dcr_grants(
    raw_list: Option<Vec<String>>,
) -> Result<(Vec<GrantType>, bool, bool), &'static str> {
    let grants = raw_list
        .unwrap_or_else(|| vec!["authorization_code".to_owned(), "refresh_token".to_owned()]);
    if grants.is_empty() {
        return Err("grant_types cannot be empty");
    }
    let mut out = Vec::new();
    let mut allow_device_flow = false;
    let mut allow_token_exchange = false;
    for g in &grants {
        match g.as_str() {
            "authorization_code" => {
                if !out.contains(&GrantType::AuthorizationCode) {
                    out.push(GrantType::AuthorizationCode);
                }
            }
            "refresh_token" => {
                if !out.contains(&GrantType::RefreshToken) {
                    out.push(GrantType::RefreshToken);
                }
            }
            "client_credentials" => {
                if !out.contains(&GrantType::ClientCredentials) {
                    out.push(GrantType::ClientCredentials);
                }
            }
            x if x == GRANT_DEVICE_CODE => {
                allow_device_flow = true;
            }
            x if x == GRANT_TOKEN_EXCHANGE => {
                allow_token_exchange = true;
            }
            _ => return Err("unsupported grant_type requested"),
        }
    }
    Ok((out, allow_device_flow, allow_token_exchange))
}

/// Gated RFC 7591 OAuth 2.0 Dynamic Client Registration (`POST /oauth2/register`).
///
/// Disabled by default (`enable_dcr = false`). When enabled, validates optional Initial Access
/// Token, auto-tags created clients as `client_kind = "bot"`, enforces `bot_forbidden_scopes`,
/// and attaches optional auto-expiration (`dcr_client_ttl_secs`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn oidc_register_client(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    if !state.config.enable_dcr {
        return fail(StatusCode::FORBIDDEN, "registration_disabled");
    }
    if let Some(expected_iat) = state
        .config
        .dcr_initial_access_token
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        let Some(supplied) = extract_bearer_token(request.headers()) else {
            return fail(
                StatusCode::UNAUTHORIZED,
                "invalid_token: initial access token required",
            );
        };
        let exp_dig = sha256_digest(expected_iat);
        let sup_dig = sha256_digest(supplied);
        if !bool::from(exp_dig.ct_eq(&sup_dig)) {
            return fail(StatusCode::UNAUTHORIZED, "invalid_token");
        }
    }

    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(scoped) = resolve_headers_auth(&auth, request.headers()).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        );
    };
    let body: DynamicRegisterBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };

    let auth_method = body
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_basic" | "client_secret_post" | "private_key_jwt"
    ) {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata: unsupported token_endpoint_auth_method",
        );
    }

    let (jwks_json, jwks_uri) = match parse_client_jwks_fields(
        &state,
        &auth_method,
        body.jwks.as_ref(),
        body.jwks_uri.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };

    let (grant_types, allow_device_flow, req_token_exchange) =
        match parse_dcr_grants(body.grant_types) {
            Ok(v) => v,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        };
    let needs_redirect = grant_types.contains(&GrantType::AuthorizationCode);
    if needs_redirect && body.redirect_uris.is_empty() {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri: redirect_uris required for authorization_code grant",
        );
    }
    for uri in &body.redirect_uris {
        if !is_valid_dcr_redirect_uri(uri) {
            return fail(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri: redirect_uri must be https or loopback http without fragment/credentials",
            );
        }
    }

    for r in &body.allowed_resources {
        if let Err(msg) = validate_resource_uri(r, &[], state.config.allow_insecure_upstream) {
            return fail(StatusCode::BAD_REQUEST, msg);
        }
    }

    let raw_scope = body
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openid email profile");
    let privileged_defaults = [
        "admin".to_owned(),
        "scim".to_owned(),
        "superadmin".to_owned(),
    ];
    for s in raw_scope.split_whitespace() {
        if is_scope_forbidden(s, &privileged_defaults) {
            return fail(
                StatusCode::BAD_REQUEST,
                "invalid_scope: privileged scopes cannot be dynamically registered",
            );
        }
    }
    let bot_policy = load_bot_policy(&*pool, scoped.tenant_id()).await;
    if let Err(msg) = enforce_bot_policy_ceilings(&bot_policy, raw_scope, 900, true) {
        return fail(StatusCode::BAD_REQUEST, msg);
    }
    let allowed_scopes: Vec<String> = raw_scope
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect();

    let mut rand_id = [0_u8; 16];
    if getrandom::fill(&mut rand_id).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let client_id = format!("dcr_{}", hex::encode(rand_id));
    let client_name = body
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Dynamic MCP Client".to_owned());
    let confidential = matches!(
        auth_method.as_str(),
        "client_secret_basic" | "client_secret_post"
    );

    let Ok(reg) = state.oidc.register_client(RegisterClientInput {
        client_id: client_id.clone(),
        name: client_name.clone(),
        tenant_id: scoped.tenant_id(),
        redirect_uris: body.redirect_uris.clone(),
        allowed_scopes: allowed_scopes.clone(),
        grant_types,
        confidential,
    }) else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to register dynamic OAuth client",
        );
    };

    let now = Timestamp::now_utc();
    let dcr_expires_at = if state.config.dcr_client_ttl_secs > 0 {
        let ttl = i64::try_from(state.config.dcr_client_ttl_secs).unwrap_or(604_800);
        format_unix_rfc3339(now.unix_timestamp() + ttl).ok()
    } else {
        None
    };

    let mut meta = OidcClientMeta::default_for(&reg.client.client_id, scoped.tenant_id());
    "bot".clone_into(&mut meta.client_kind);
    meta.dcr_registered = true;
    meta.dcr_expires_at = dcr_expires_at;
    meta.allowed_resources = body.allowed_resources;
    meta.allow_device_flow = allow_device_flow;
    meta.allow_token_exchange = req_token_exchange && auth_method != "none";
    meta.jwks_json = jwks_json;
    meta.jwks_uri = jwks_uri;

    if persist_oidc_client(&*pool, &reg.client).await.is_err()
        || save_client_meta(&*pool, &meta).await.is_err()
    {
        let _ = state.oidc.delete_client(&reg.client.client_id);
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to persist dynamic OAuth client",
        );
    }

    let mut resp_json = json!({
        "client_id": reg.client.client_id,
        "client_id_issued_at": now.unix_timestamp(),
        "client_name": client_name,
        "redirect_uris": reg.client.redirect_uris,
        "token_endpoint_auth_method": auth_method,
        "grant_types": reg.client.grant_types,
        "scope": allowed_scopes.join(" "),
        "client_kind": "bot",
        "dcr_registered": true,
    });
    if let Some(obj) = resp_json.as_object_mut() {
        if let Some(ref sec) = reg.client_secret {
            obj.insert("client_secret".to_owned(), json!(sec.as_str()));
            obj.insert("client_secret_expires_at".to_owned(), json!(0));
        }
        if let Some(ref exp) = meta.dcr_expires_at {
            obj.insert("dcr_expires_at".to_owned(), json!(exp));
        }
    }
    created_json(resp_json)
}
