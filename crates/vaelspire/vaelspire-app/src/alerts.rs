//! PII-safe alerting helpers over `neotales-notification-sinks`.

use neotales_notification_sinks::{AlertEvent, AlertHandle, Severity};
use vaelx_auth_core::Id;
use vaelx_auth_core::privacy::{
    AuditIpMode, PiiLogMode, format_email_for_log, format_ip_for_audit,
};

use crate::metrics::Metrics;
use crate::security::AnomalyKind;

/// Dispatches a masked security-anomaly alert to any configured alert sinks.
#[allow(clippy::too_many_arguments)]
pub fn notify_anomaly(
    alerts: Option<&AlertHandle>,
    kind: AnomalyKind,
    user_id: Option<Id>,
    email: Option<&str>,
    client_ip: Option<&str>,
    pii_mode: PiiLogMode,
    audit_ip_mode: AuditIpMode,
) {
    notify_anomaly_with_metrics(
        alerts,
        None,
        kind,
        user_id,
        email,
        client_ip,
        pii_mode,
        audit_ip_mode,
    );
}

/// Dispatches a masked security-anomaly alert and increments failure metrics if delivery queues drop.
#[allow(clippy::too_many_arguments)]
pub fn notify_anomaly_with_metrics(
    alerts: Option<&AlertHandle>,
    metrics: Option<&Metrics>,
    kind: AnomalyKind,
    user_id: Option<Id>,
    email: Option<&str>,
    client_ip: Option<&str>,
    pii_mode: PiiLogMode,
    audit_ip_mode: AuditIpMode,
) {
    let Some(handle) = alerts else {
        return;
    };
    let (severity, title, summary) = match kind {
        AnomalyKind::PasswordSpray => (
            Severity::Critical,
            "Password spray detected",
            "Repeated authentication failures observed from a single source.",
        ),
        AnomalyKind::NewDeviceOrIp => (
            Severity::Warn,
            "New device or network observed",
            "An authenticated session appeared from a previously unseen IP subnet or User-Agent.",
        ),
        AnomalyKind::RefreshTokenReuse => (
            Severity::Critical,
            "OIDC refresh token reuse detected",
            "A rotated refresh token was replayed; the token family was invalidated.",
        ),
        AnomalyKind::BotAccountRegistered => (
            Severity::Info,
            "Bot-domain account registered",
            "An account was created using a known bot email domain and tagged automatically.",
        ),
        AnomalyKind::BlockedEmailAttempt => (
            Severity::Warn,
            "Blocked email or domain attempt",
            "An enrollment or login attempt matched a configured email or domain block rule.",
        ),
        AnomalyKind::BotSuspendedOwnerOffboard => (
            Severity::Warn,
            "Owned bot clients suspended",
            "One or more bot OAuth clients were suspended after owner deactivation or erasure.",
        ),
    };

    let mut event = AlertEvent::new(severity, "security.anomaly", title, summary)
        .with_source("vaelspire")
        .with_field("anomaly", kind.as_str());

    if let Some(uid) = user_id {
        event = event.with_field("user_id", uid.to_string());
    }
    if let Some(raw_email) = email {
        event = event.with_field("email", format_email_for_log(raw_email, pii_mode));
    }
    if let Some(ip) = format_ip_for_audit(client_ip, audit_ip_mode) {
        event = event.with_field("client_ip", ip);
    }

    let dedupe_subject = user_id
        .map(|id| id.to_string())
        .or_else(|| client_ip.map(ToOwned::to_owned))
        .unwrap_or_else(|| "global".to_owned());
    event = event.with_dedupe_key(format!("{}:{dedupe_subject}", kind.as_str()));

    if !handle.try_notify(event)
        && let Some(m) = metrics
    {
        m.record_alert_dispatch_failure();
    }
}

/// Emits a pseudonymous GDPR erasure alert carrying user ID only (zero raw PII).
pub fn notify_gdpr_erasure(alerts: Option<&AlertHandle>, user_id: Id, trigger: &str) {
    let Some(handle) = alerts else {
        return;
    };
    let event = AlertEvent::new(
        Severity::Info,
        "gdpr.erasure",
        "GDPR account erasure completed",
        "User PII was anonymized and active credentials were revoked.",
    )
    .with_source("vaelspire")
    .with_field("user_id", user_id.to_string())
    .with_field("trigger", trigger)
    .with_dedupe_key(format!("gdpr_erase:{user_id}"));
    let _ = handle.try_notify(event);
}
