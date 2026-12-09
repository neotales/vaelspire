//! Lock-free, low-cardinality Prometheus text exposition metrics for Vaelspire.
//!
//! Labels are restricted to bounded enums (`class`, `outcome`, `method`, `grant_type`) so
//! user emails, IDs, or IPs never leak into metrics scrapers.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::security::AnomalyKind;

/// Authentication credential type observed on `/forward-auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardAuthMethod {
    /// Session cookie.
    Session,
    /// `Authorization: Bearer` or `X-Api-Key`.
    ApiKey,
    /// No credential presented.
    None,
}

/// Atomic counters rendered at `GET /metrics`.
#[derive(Debug)]
pub struct Metrics {
    started_at: Instant,
    http_requests_total: AtomicU64,
    http_2xx_total: AtomicU64,
    http_4xx_total: AtomicU64,
    http_5xx_total: AtomicU64,
    forward_auth_allow_session: AtomicU64,
    forward_auth_allow_api_key: AtomicU64,
    forward_auth_deny_session: AtomicU64,
    forward_auth_deny_api_key: AtomicU64,
    forward_auth_deny_none: AtomicU64,
    oidc_token_auth_code: AtomicU64,
    oidc_token_refresh: AtomicU64,
    oidc_token_client_credentials: AtomicU64,
    oidc_token_denied: AtomicU64,
    anomaly_password_spray: AtomicU64,
    anomaly_new_device: AtomicU64,
    anomaly_refresh_reuse: AtomicU64,
    anomaly_bot_registered: AtomicU64,
    anomaly_blocked_email: AtomicU64,
    anomaly_bot_owner_offboard: AtomicU64,
    gdpr_exports_total: AtomicU64,
    gdpr_erasures_total: AtomicU64,
    scim_ops_total: AtomicU64,
    rate_limit_denied_total: AtomicU64,
    bot_registrations_total: AtomicU64,
    email_policy_blocked_total: AtomicU64,
    agent_token_device_code: AtomicU64,
    agent_token_exchange: AtomicU64,
    agent_token_session_grant: AtomicU64,
    agent_token_resource_bound: AtomicU64,
    sign_in_success_total: AtomicU64,
    sign_in_failure_total: AtomicU64,
    sign_in_mfa_required_total: AtomicU64,
    alert_dispatch_failures_total: AtomicU64,
    forward_auth_duration_micros_sum: AtomicU64,
    forward_auth_duration_count: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Creates a fresh zeroed collector anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            http_requests_total: AtomicU64::new(0),
            http_2xx_total: AtomicU64::new(0),
            http_4xx_total: AtomicU64::new(0),
            http_5xx_total: AtomicU64::new(0),
            forward_auth_allow_session: AtomicU64::new(0),
            forward_auth_allow_api_key: AtomicU64::new(0),
            forward_auth_deny_session: AtomicU64::new(0),
            forward_auth_deny_api_key: AtomicU64::new(0),
            forward_auth_deny_none: AtomicU64::new(0),
            oidc_token_auth_code: AtomicU64::new(0),
            oidc_token_refresh: AtomicU64::new(0),
            oidc_token_client_credentials: AtomicU64::new(0),
            oidc_token_denied: AtomicU64::new(0),
            anomaly_password_spray: AtomicU64::new(0),
            anomaly_new_device: AtomicU64::new(0),
            anomaly_refresh_reuse: AtomicU64::new(0),
            anomaly_bot_registered: AtomicU64::new(0),
            anomaly_blocked_email: AtomicU64::new(0),
            anomaly_bot_owner_offboard: AtomicU64::new(0),
            gdpr_exports_total: AtomicU64::new(0),
            gdpr_erasures_total: AtomicU64::new(0),
            scim_ops_total: AtomicU64::new(0),
            rate_limit_denied_total: AtomicU64::new(0),
            bot_registrations_total: AtomicU64::new(0),
            email_policy_blocked_total: AtomicU64::new(0),
            agent_token_device_code: AtomicU64::new(0),
            agent_token_exchange: AtomicU64::new(0),
            agent_token_session_grant: AtomicU64::new(0),
            agent_token_resource_bound: AtomicU64::new(0),
            sign_in_success_total: AtomicU64::new(0),
            sign_in_failure_total: AtomicU64::new(0),
            sign_in_mfa_required_total: AtomicU64::new(0),
            alert_dispatch_failures_total: AtomicU64::new(0),
            forward_auth_duration_micros_sum: AtomicU64::new(0),
            forward_auth_duration_count: AtomicU64::new(0),
        }
    }

    /// Records one completed HTTP response status code.
    pub fn record_http_status(&self, status_code: u16) {
        self.http_requests_total.fetch_add(1, Ordering::Relaxed);
        match status_code {
            200..=299 => {
                self.http_2xx_total.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.http_4xx_total.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.http_5xx_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Records a `/forward-auth` policy decision.
    pub fn record_forward_auth(&self, allowed: bool, method: ForwardAuthMethod) {
        match (allowed, method) {
            (true, ForwardAuthMethod::Session) => {
                self.forward_auth_allow_session
                    .fetch_add(1, Ordering::Relaxed);
            }
            (true, ForwardAuthMethod::ApiKey) => {
                self.forward_auth_allow_api_key
                    .fetch_add(1, Ordering::Relaxed);
            }
            (false, ForwardAuthMethod::Session) => {
                self.forward_auth_deny_session
                    .fetch_add(1, Ordering::Relaxed);
            }
            (false, ForwardAuthMethod::ApiKey) => {
                self.forward_auth_deny_api_key
                    .fetch_add(1, Ordering::Relaxed);
            }
            (_, ForwardAuthMethod::None) => {
                self.forward_auth_deny_none.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records an OAuth2/OIDC token grant outcome.
    pub fn record_oidc_token(&self, grant_type: &str, ok: bool) {
        if !ok {
            self.oidc_token_denied.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match grant_type {
            "authorization_code" => {
                self.oidc_token_auth_code.fetch_add(1, Ordering::Relaxed);
            }
            "refresh_token" => {
                self.oidc_token_refresh.fetch_add(1, Ordering::Relaxed);
            }
            "client_credentials" => {
                self.oidc_token_client_credentials
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Increments the GDPR Article 20 export counter.
    pub fn record_gdpr_export(&self) {
        self.gdpr_exports_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a detected security anomaly by kind.
    pub fn record_anomaly(&self, kind: AnomalyKind) {
        match kind {
            AnomalyKind::PasswordSpray => {
                self.anomaly_password_spray.fetch_add(1, Ordering::Relaxed);
            }
            AnomalyKind::NewDeviceOrIp => {
                self.anomaly_new_device.fetch_add(1, Ordering::Relaxed);
            }
            AnomalyKind::RefreshTokenReuse => {
                self.anomaly_refresh_reuse.fetch_add(1, Ordering::Relaxed);
            }
            AnomalyKind::BotAccountRegistered => {
                self.anomaly_bot_registered.fetch_add(1, Ordering::Relaxed);
            }
            AnomalyKind::BlockedEmailAttempt => {
                self.anomaly_blocked_email.fetch_add(1, Ordering::Relaxed);
            }
            AnomalyKind::BotSuspendedOwnerOffboard => {
                self.anomaly_bot_owner_offboard
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Increments the bot registration classification counter.
    pub fn record_bot_registration(&self) {
        self.bot_registrations_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the email/domain policy block counter.
    pub fn record_email_policy_blocked(&self) {
        self.email_policy_blocked_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a bot/agent token issuance (`device_code`, `token_exchange`, `session_grant`, `resource_bound`).
    pub fn record_agent_token(&self, kind: &str) {
        match kind {
            "device_code" => {
                self.agent_token_device_code.fetch_add(1, Ordering::Relaxed);
            }
            "token_exchange" => {
                self.agent_token_exchange.fetch_add(1, Ordering::Relaxed);
            }
            "session_grant" => {
                self.agent_token_session_grant
                    .fetch_add(1, Ordering::Relaxed);
            }
            "resource_bound" => {
                self.agent_token_resource_bound
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Increments the GDPR Article 17 erasure counter.
    pub fn record_gdpr_erasure(&self) {
        self.gdpr_erasures_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the SCIM 2.0 directory operation counter.
    pub fn record_scim_op(&self) {
        self.scim_ops_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the rate-limiter `429` denial counter.
    pub fn record_rate_limit_denied(&self) {
        self.rate_limit_denied_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a sign-in outcome (`"ok"`, `"failed"`, or `"mfa_required"`).
    pub fn record_sign_in(&self, outcome: &str) {
        match outcome {
            "ok" => {
                self.sign_in_success_total.fetch_add(1, Ordering::Relaxed);
            }
            "mfa_required" => {
                self.sign_in_mfa_required_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.sign_in_failure_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Increments the alert-sink dispatch failure counter.
    pub fn record_alert_dispatch_failure(&self) {
        self.alert_dispatch_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records the latency of one `/forward-auth` evaluation.
    pub fn record_forward_auth_duration(&self, elapsed: std::time::Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.forward_auth_duration_micros_sum
            .fetch_add(micros, Ordering::Relaxed);
        self.forward_auth_duration_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Renders metrics in Prometheus 0.0.4 text exposition format.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1536);
        let uptime_secs = self.started_at.elapsed().as_secs();

        let _ = writeln!(out, "# HELP vaelspire_up Server availability (1 = up).");
        let _ = writeln!(out, "# TYPE vaelspire_up gauge");
        let _ = writeln!(out, "vaelspire_up 1");

        let _ = writeln!(
            out,
            "# HELP vaelspire_uptime_seconds Seconds since server startup."
        );
        let _ = writeln!(out, "# TYPE vaelspire_uptime_seconds gauge");
        let _ = writeln!(out, "vaelspire_uptime_seconds {uptime_secs}");

        let _ = writeln!(
            out,
            "# HELP vaelspire_http_requests_total Total HTTP requests observed."
        );
        let _ = writeln!(out, "# TYPE vaelspire_http_requests_total counter");
        let _ = writeln!(
            out,
            "vaelspire_http_requests_total {}",
            self.http_requests_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_http_responses_total{{class=\"2xx\"}} {}",
            self.http_2xx_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_http_responses_total{{class=\"4xx\"}} {}",
            self.http_4xx_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_http_responses_total{{class=\"5xx\"}} {}",
            self.http_5xx_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_forward_auth_total Total forward-auth decisions."
        );
        let _ = writeln!(out, "# TYPE vaelspire_forward_auth_total counter");
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_total{{outcome=\"allow\",method=\"session\"}} {}",
            self.forward_auth_allow_session.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_total{{outcome=\"allow\",method=\"api_key\"}} {}",
            self.forward_auth_allow_api_key.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_total{{outcome=\"deny\",method=\"session\"}} {}",
            self.forward_auth_deny_session.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_total{{outcome=\"deny\",method=\"api_key\"}} {}",
            self.forward_auth_deny_api_key.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_total{{outcome=\"deny\",method=\"none\"}} {}",
            self.forward_auth_deny_none.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_oidc_tokens_total OIDC token endpoint outcomes."
        );
        let _ = writeln!(out, "# TYPE vaelspire_oidc_tokens_total counter");
        let _ = writeln!(
            out,
            "vaelspire_oidc_tokens_total{{grant_type=\"authorization_code\",outcome=\"ok\"}} {}",
            self.oidc_token_auth_code.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_oidc_tokens_total{{grant_type=\"refresh_token\",outcome=\"ok\"}} {}",
            self.oidc_token_refresh.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_oidc_tokens_total{{grant_type=\"client_credentials\",outcome=\"ok\"}} {}",
            self.oidc_token_client_credentials.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_oidc_tokens_total{{grant_type=\"any\",outcome=\"denied\"}} {}",
            self.oidc_token_denied.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_anomalies_total Detected security anomalies by kind."
        );
        let _ = writeln!(out, "# TYPE vaelspire_anomalies_total counter");
        let _ = writeln!(
            out,
            "vaelspire_anomalies_total{{kind=\"password_spray\"}} {}",
            self.anomaly_password_spray.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_anomalies_total{{kind=\"new_device_or_ip\"}} {}",
            self.anomaly_new_device.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_anomalies_total{{kind=\"refresh_token_reuse\"}} {}",
            self.anomaly_refresh_reuse.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_anomalies_total{{kind=\"bot_account_registered\"}} {}",
            self.anomaly_bot_registered.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_anomalies_total{{kind=\"blocked_email_attempt\"}} {}",
            self.anomaly_blocked_email.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_anomalies_total{{kind=\"bot_suspended_owner_offboard\"}} {}",
            self.anomaly_bot_owner_offboard.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_bot_registrations_total Accounts auto-tagged as bots."
        );
        let _ = writeln!(out, "# TYPE vaelspire_bot_registrations_total counter");
        let _ = writeln!(
            out,
            "vaelspire_bot_registrations_total {}",
            self.bot_registrations_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_email_policy_blocked_total Attempts rejected by email or domain rules."
        );
        let _ = writeln!(out, "# TYPE vaelspire_email_policy_blocked_total counter");
        let _ = writeln!(
            out,
            "vaelspire_email_policy_blocked_total {}",
            self.email_policy_blocked_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_agent_tokens_total Agent and MCP OAuth tokens issued by mechanism."
        );
        let _ = writeln!(out, "# TYPE vaelspire_agent_tokens_total counter");
        let _ = writeln!(
            out,
            "vaelspire_agent_tokens_total{{kind=\"device_code\"}} {}",
            self.agent_token_device_code.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_agent_tokens_total{{kind=\"token_exchange\"}} {}",
            self.agent_token_exchange.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_agent_tokens_total{{kind=\"session_grant\"}} {}",
            self.agent_token_session_grant.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_agent_tokens_total{{kind=\"resource_bound\"}} {}",
            self.agent_token_resource_bound.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_gdpr_actions_total GDPR exports and erasures."
        );
        let _ = writeln!(out, "# TYPE vaelspire_gdpr_actions_total counter");
        let _ = writeln!(
            out,
            "vaelspire_gdpr_actions_total{{action=\"export\"}} {}",
            self.gdpr_exports_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_gdpr_actions_total{{action=\"erasure\"}} {}",
            self.gdpr_erasures_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_scim_operations_total SCIM 2.0 directory operations."
        );
        let _ = writeln!(out, "# TYPE vaelspire_scim_operations_total counter");
        let _ = writeln!(
            out,
            "vaelspire_scim_operations_total {}",
            self.scim_ops_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_rate_limit_denied_total Requests rejected by HTTP rate limiting."
        );
        let _ = writeln!(out, "# TYPE vaelspire_rate_limit_denied_total counter");
        let _ = writeln!(
            out,
            "vaelspire_rate_limit_denied_total {}",
            self.rate_limit_denied_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_sign_in_total Authentication sign-in outcomes."
        );
        let _ = writeln!(out, "# TYPE vaelspire_sign_in_total counter");
        let _ = writeln!(
            out,
            "vaelspire_sign_in_total{{outcome=\"ok\"}} {}",
            self.sign_in_success_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_sign_in_total{{outcome=\"failed\"}} {}",
            self.sign_in_failure_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "vaelspire_sign_in_total{{outcome=\"mfa_required\"}} {}",
            self.sign_in_mfa_required_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP vaelspire_alert_dispatch_failures_total Failed outbound alert dispatches."
        );
        let _ = writeln!(
            out,
            "# TYPE vaelspire_alert_dispatch_failures_total counter"
        );
        let _ = writeln!(
            out,
            "vaelspire_alert_dispatch_failures_total {}",
            self.alert_dispatch_failures_total.load(Ordering::Relaxed)
        );

        let micros_sum = self
            .forward_auth_duration_micros_sum
            .load(Ordering::Relaxed);
        let whole_secs = micros_sum / 1_000_000;
        let rem_micros = micros_sum % 1_000_000;
        let _ = writeln!(
            out,
            "# HELP vaelspire_forward_auth_duration_seconds Total forward-auth latency summary."
        );
        let _ = writeln!(
            out,
            "# TYPE vaelspire_forward_auth_duration_seconds summary"
        );
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_duration_seconds_sum {whole_secs}.{rem_micros:06}"
        );
        let _ = writeln!(
            out,
            "vaelspire_forward_auth_duration_seconds_count {}",
            self.forward_auth_duration_count.load(Ordering::Relaxed)
        );

        out
    }
}
