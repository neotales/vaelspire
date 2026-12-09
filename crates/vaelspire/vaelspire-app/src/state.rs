//! Shared Vaelspire runtime state bound into Laravel's `IoC` container.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use neotales_notification_sinks::AlertHandle;
use vaelx_auth_core::Id;
use vaelx_auth_oidc::{OidcError, OidcProvider, OidcProviderConfig};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;
use vaelx_laravel_resilience::{InMemoryRateLimitStore, ResilientHttpClient};

use crate::agent_oauth::{AgentSigningKey, AuthCodeBinding, CachedCimdClient};
use crate::config::{VaelspireBootstrapConfig, normalize_prefix};
use crate::metrics::Metrics;
use crate::saml::{SamlSigningKey, derive_saml_key_for_alg};
use crate::security::AnomalyDetector;

/// Installs the `aws-lc-rs` rustls crypto provider (including hybrid PQ `X25519MLKEM768` TLS key
/// exchange) if no process-wide default provider has been installed yet.
pub fn install_default_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub(crate) const MAX_PENDING_SSO_STATES: usize = 10_000;
pub(crate) const MAX_OIDC_DISCOVERY_CACHE: usize = 256;
pub(crate) const MAX_SAML_REPLAY_IDS: usize = 10_000;
pub(crate) const MAX_REPLAY_JTIS: usize = 50_000;
pub(crate) const OIDC_DISCOVERY_TTL: Duration = Duration::from_secs(300);

/// Ephemeral PKCE/state record stored in memory while an upstream OIDC SSO login is in flight.
#[derive(Debug, Clone)]
pub struct PendingSsoState {
    /// Owning tenant identifier bound when `/start` ran.
    pub tenant_id: Id,
    /// Target `vs_org_idp` ID.
    pub idp_id: Id,
    /// Random `nonce` bound into upstream authorization request & `id_token`.
    pub nonce: String,
    /// PKCE `S256` code verifier.
    pub code_verifier: String,
    /// Configured/discovered upstream issuer URL for `id_token` `iss` verification.
    pub issuer_url: String,
    /// Upstream `token_endpoint` discovered during `/start`.
    pub token_endpoint: String,
    /// Upstream `userinfo_endpoint` discovered during `/start`.
    pub userinfo_endpoint: String,
    /// Optional upstream `jwks_uri` discovered during `/start` for `id_token` signature checks.
    pub jwks_uri: Option<String>,
    /// Creation instant for deterministic oldest-entry eviction under flood.
    pub created_at: Instant,
    /// Expiration instant.
    pub expires_at: Instant,
}

/// Cached upstream OIDC discovery metadata (short TTL to prevent discovery storms).
#[derive(Debug, Clone)]
pub(crate) struct CachedOidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: Option<String>,
    pub fetched_at: Instant,
    pub expires_at: Instant,
}

/// Container-managed singleton holding Vaelspire platform engines.
#[derive(Clone)]
pub struct VaelspireState {
    /// Active bootstrap configuration.
    pub config: VaelspireBootstrapConfig,
    /// Low-cardinality Prometheus metrics collector.
    pub metrics: Arc<Metrics>,
    /// Authentication & session anomaly detector.
    pub anomaly: Arc<AnomalyDetector>,
    /// `OpenID` Connect 1.0 & OAuth 2.0 engine (`ES384` `P-384` default, configurable `EdDSA`).
    pub oidc: Arc<OidcProvider>,
    /// Background alert router handle (optional; enabled when sinks are configured).
    pub alerts: Option<AlertHandle>,
    /// Resilient outbound HTTP client backed by `neotales-retry` & circuit breakers.
    pub http_client: ResilientHttpClient,
    /// Dedicated SSRF-guarded, redirect-disabled streaming HTTP client for `/outpost/{slug}`.
    pub(crate) outpost_client: reqwest::Client,
    /// Deterministic SAML 2.0 signing key (`ECDSA P-384` default, configurable `Ed25519`).
    pub saml_signing_key: SamlSigningKey,
    /// Deterministic agent & MCP JWT signing key published in `/.well-known/jwks.json`.
    pub(crate) agent_signing_key: AgentSigningKey,
    /// In-memory GCRA store for HTTP rate limiting (isolated per application instance).
    pub rate_limit_store: Arc<InMemoryRateLimitStore>,
    /// Bounded in-flight upstream OIDC SSO PKCE state map.
    pub sso_pending: Arc<Mutex<HashMap<String, PendingSsoState>>>,
    /// Bounded short-TTL upstream OIDC discovery cache.
    pub(crate) oidc_discovery_cache: Arc<Mutex<HashMap<String, CachedOidcDiscovery>>>,
    /// Bounded SAML assertion ID replay cache.
    pub(crate) saml_replay_ids: Arc<Mutex<HashMap<String, Instant>>>,
    /// Bounded revoked agent JWT `jti` cache (`POST /oauth2/revoke`).
    pub(crate) revoked_agent_jtis: Arc<Mutex<HashMap<String, Instant>>>,
    /// Bounded RFC 9449 `DPoP` proof `jti` replay cache.
    pub(crate) dpop_replay_jtis: Arc<Mutex<HashMap<String, Instant>>>,
    /// Bounded RFC 7523 `private_key_jwt` assertion `jti` replay cache.
    pub(crate) client_assertion_jtis: Arc<Mutex<HashMap<String, Instant>>>,
    /// Bounded authorization code RFC 8707 `resource` binding cache.
    pub(crate) auth_code_bindings: Arc<Mutex<HashMap<[u8; 32], AuthCodeBinding>>>,
    /// Bounded Client ID Metadata Document (CIMD) cache.
    pub(crate) cimd_cache: Arc<Mutex<HashMap<String, CachedCimdClient>>>,
    /// Lazily populated container handles set during `ServiceProvider::boot`.
    pub(crate) dbapi: Arc<OnceLock<Arc<DbapiManager>>>,
    /// Lazily populated container `VaelAuth` handle set during `ServiceProvider::boot`.
    pub(crate) auth: Arc<OnceLock<Arc<VaelAuth>>>,
}

impl std::fmt::Debug for VaelspireState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaelspireState")
            .field("config", &self.config)
            .field("agent_signing_key", &self.agent_signing_key)
            .finish_non_exhaustive()
    }
}

impl VaelspireState {
    /// Initializes platform runtime components from `config`.
    ///
    /// # Errors
    /// Returns an error string if `OidcProvider`, resilient HTTP client, or alert sink construction fails.
    pub fn initialize(config: VaelspireBootstrapConfig) -> Result<Self, String> {
        install_default_tls_provider();
        let base_issuer = config.issuer_url.trim_end_matches('/');
        let oidc_prefix = normalize_prefix(&config.routes.oidc_prefix);
        let issuer = if oidc_prefix.is_empty() {
            base_issuer.to_owned()
        } else {
            format!("{base_issuer}{oidc_prefix}")
        };
        let oidc = Arc::new(
            OidcProvider::new(
                OidcProviderConfig::new(issuer, *config.digest_key)
                    .with_signing_algorithm(config.oidc_signing_alg),
            )
            .map_err(|e: OidcError| format!("failed to initialize OIDC provider: {e}"))?,
        );
        let metrics = Arc::new(Metrics::new());
        let anomaly = Arc::new(AnomalyDetector::default());
        let saml_signing_key = derive_saml_key_for_alg(&config.digest_key, config.saml_signing_alg);
        let agent_signing_key =
            AgentSigningKey::derive(&config.digest_key, config.oidc_signing_alg);
        let http_client = ResilientHttpClient::new(config.http_retry.clone())
            .map_err(|e| format!("failed to initialize resilient HTTP client: {e}"))?;
        let outpost_client = crate::proxy::build_outpost_http_client(&config)?;

        let alerts = if config.alerts.sinks.is_empty() {
            None
        } else {
            let router = config
                .alerts
                .build_router()
                .map_err(|e| format!("failed to initialize alert router: {e}"))?;
            Some(Arc::new(router).spawn_dispatcher(64))
        };

        Ok(Self {
            config,
            metrics,
            anomaly,
            oidc,
            alerts,
            http_client,
            outpost_client,
            saml_signing_key,
            agent_signing_key,
            rate_limit_store: Arc::new(InMemoryRateLimitStore::new()),
            sso_pending: Arc::new(Mutex::new(HashMap::new())),
            oidc_discovery_cache: Arc::new(Mutex::new(HashMap::new())),
            saml_replay_ids: Arc::new(Mutex::new(HashMap::new())),
            revoked_agent_jtis: Arc::new(Mutex::new(HashMap::new())),
            dpop_replay_jtis: Arc::new(Mutex::new(HashMap::new())),
            client_assertion_jtis: Arc::new(Mutex::new(HashMap::new())),
            auth_code_bindings: Arc::new(Mutex::new(HashMap::new())),
            cimd_cache: Arc::new(Mutex::new(HashMap::new())),
            dbapi: Arc::new(OnceLock::new()),
            auth: Arc::new(OnceLock::new()),
        })
    }

    /// Inserts an in-flight SSO state entry, pruning expired entries and evicting oldest when full.
    pub(crate) fn insert_sso_pending(&self, state_key: String, entry: PendingSsoState) {
        let now = entry.created_at;
        let Ok(mut guard) = self.sso_pending.lock() else {
            return;
        };
        guard.retain(|_, v| v.expires_at > now);
        if guard.len() >= MAX_PENDING_SSO_STATES
            && let Some(oldest_k) = guard
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_k);
        }
        guard.insert(state_key, entry);
        if guard.capacity() > MAX_PENDING_SSO_STATES * 2 && guard.len() < MAX_PENDING_SSO_STATES {
            guard.shrink_to(MAX_PENDING_SSO_STATES);
        }
    }

    /// Records a SAML assertion ID into the bounded replay cache; returns `false` if already seen.
    #[must_use]
    pub fn record_saml_assertion_id(&self, assertion_id: &str, ttl: Duration) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.saml_replay_ids.lock() else {
            return false;
        };
        guard.retain(|_, exp| *exp > now);
        if guard.contains_key(assertion_id) {
            return false;
        }
        if guard.len() >= MAX_SAML_REPLAY_IDS
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(assertion_id.to_owned(), now + ttl);
        true
    }

    /// Records a single-use `jti` into a bounded replay map; returns `false` if already seen.
    #[must_use]
    pub(crate) fn record_replay_jti(
        map: &Mutex<HashMap<String, Instant>>,
        jti: &str,
        ttl: Duration,
        max_entries: usize,
    ) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = map.lock() else {
            return false;
        };
        guard.retain(|_, exp| *exp > now);
        if guard.contains_key(jti) {
            return false;
        }
        if guard.len() >= max_entries
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(jti.to_owned(), now + ttl);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::install_default_tls_provider;

    #[test]
    fn default_tls_provider_advertises_hybrid_post_quantum_x25519_mlkem768() {
        install_default_tls_provider();
        let provider =
            rustls::crypto::CryptoProvider::get_default().expect("default rustls provider");
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|kx| kx.name() == rustls::NamedGroup::X25519MLKEM768),
            "aws-lc-rs provider should include X25519MLKEM768"
        );
    }
}
