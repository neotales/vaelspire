//! Trusted client IP extraction (CIDR-guarded), open-redirect protection, and
//! lightweight authentication anomaly detection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use laravel::axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use vaelx_auth_core::Id;
use vaelx_auth_core::privacy::truncate_ip;

/// Header source used to determine the real client IP behind a reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpSource {
    /// Always use direct TCP peer address; ignore forwarding headers.
    #[default]
    Direct,
    /// Use the first IP in `X-Forwarded-For` when the peer is a trusted proxy.
    XForwardedFor,
    /// Use `CF-Connecting-IP` (Cloudflare) when the peer is a trusted proxy.
    CfConnectingIp,
    /// Use RFC 7239 `Forwarded: for=...` when the peer is a trusted proxy.
    Forwarded,
}

impl IpSource {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::XForwardedFor => "x-forwarded-for",
            Self::CfConnectingIp => "cf-connecting-ip",
            Self::Forwarded => "forwarded",
        }
    }

    /// Parses a lowercase string identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct" => Some(Self::Direct),
            "x-forwarded-for" | "xforwardedfor" | "xff" => Some(Self::XForwardedFor),
            "cf-connecting-ip" | "cfconnectingip" => Some(Self::CfConnectingIp),
            "forwarded" => Some(Self::Forwarded),
            _ => None,
        }
    }
}

/// IPv4 or IPv6 CIDR network block verifying whether a TCP peer is a trusted proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    /// IPv4 prefix (`0..=32`).
    V4 {
        /// Masked network integer.
        network: u32,
        /// Bitmask (`u32::MAX << (32 - prefix)`).
        mask: u32,
    },
    /// IPv6 prefix (`0..=128`).
    V6 {
        /// Masked network integer.
        network: u128,
        /// Bitmask.
        mask: u128,
    },
}

impl IpCidr {
    /// Parses a CIDR string (`10.0.0.0/8`, `::1/128`) or bare IP address.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().ok()?;
            let prefix: u32 = prefix_part.trim().parse().ok()?;
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
                    };
                    Some(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX.checked_shl(128 - prefix).unwrap_or(0)
                    };
                    Some(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            let ip: IpAddr = trimmed.parse().ok()?;
            match ip {
                IpAddr::V4(v4) => Some(Self::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    /// Returns whether `ip` falls inside this CIDR block.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }

    /// Formats this CIDR block as `addr/prefix` (for example `127.0.0.1/32` or `::1/128`).
    #[must_use]
    pub fn to_cidr_string(&self) -> String {
        match *self {
            Self::V4 { network, mask } => {
                format!(
                    "{}/{}",
                    std::net::Ipv4Addr::from(network),
                    mask.count_ones()
                )
            }
            Self::V6 { network, mask } => {
                format!(
                    "{}/{}",
                    std::net::Ipv6Addr::from(network),
                    mask.count_ones()
                )
            }
        }
    }
}

/// Extracts the effective client IP according to [`IpSource`] and `trusted_proxies`.
#[must_use]
pub fn extract_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    source: IpSource,
    trusted_proxies: &[IpCidr],
) -> Option<IpAddr> {
    if source == IpSource::Direct || trusted_proxies.is_empty() {
        return peer_ip;
    }
    let peer = peer_ip?;
    if !trusted_proxies.iter().any(|cidr| cidr.contains(peer)) {
        return Some(peer);
    }

    let forwarded = match source {
        IpSource::Direct => None,
        IpSource::XForwardedFor => parse_xff_right_to_left(headers, trusted_proxies),
        IpSource::CfConnectingIp => headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok()),
        IpSource::Forwarded => parse_rfc7239_forwarded(headers, trusted_proxies),
    };

    forwarded.or(peer_ip)
}

fn parse_xff_right_to_left(headers: &HeaderMap, trusted_proxies: &[IpCidr]) -> Option<IpAddr> {
    let mut parsed_ips = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        let Ok(s) = val.to_str() else { continue };
        for raw in s.split(',') {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                parsed_ips.push(ip);
            }
        }
    }
    parsed_ips
        .into_iter()
        .rev()
        .find(|ip| !trusted_proxies.iter().any(|cidr| cidr.contains(*ip)))
}

fn parse_rfc7239_forwarded(headers: &HeaderMap, trusted_proxies: &[IpCidr]) -> Option<IpAddr> {
    let mut parsed_ips = Vec::new();
    for header in headers.get_all("forwarded") {
        let Ok(raw) = header.to_str() else { continue };
        for entry in raw.split(',') {
            for pair in entry.split(';') {
                let trimmed = pair.trim();
                if let Some(val) = trimmed
                    .strip_prefix("for=")
                    .or_else(|| trimmed.strip_prefix("FOR="))
                {
                    let unquoted = val.trim().trim_matches('"');
                    let host = if let Some(inner) = unquoted.strip_prefix('[') {
                        inner.split(']').next().unwrap_or(unquoted)
                    } else if unquoted.matches(':').count() == 1 {
                        unquoted.split(':').next().unwrap_or(unquoted)
                    } else {
                        unquoted
                    };
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        parsed_ips.push(ip);
                    }
                }
            }
        }
    }
    parsed_ips
        .into_iter()
        .rev()
        .find(|ip| !trusted_proxies.iter().any(|cidr| cidr.contains(*ip)))
}

/// Classification of an observed authentication or session anomaly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyKind {
    /// Repeated authentication failures across distinct accounts from one IP.
    PasswordSpray,
    /// Authenticated session observed from a previously unseen subnet + User-Agent pair.
    NewDeviceOrIp,
    /// Replay of an already-rotated OIDC refresh token.
    RefreshTokenReuse,
    /// New account registered from a known bot email domain.
    BotAccountRegistered,
    /// Registration, provisioning, or login rejected by email/domain blocklist.
    BlockedEmailAttempt,
    /// Owned bot clients suspended automatically due to owner offboarding.
    BotSuspendedOwnerOffboard,
}

impl AnomalyKind {
    /// Low-cardinality Prometheus / log label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordSpray => "password_spray",
            Self::NewDeviceOrIp => "new_device_or_ip",
            Self::RefreshTokenReuse => "refresh_token_reuse",
            Self::BotAccountRegistered => "bot_account_registered",
            Self::BlockedEmailAttempt => "blocked_email_attempt",
            Self::BotSuspendedOwnerOffboard => "bot_suspended_owner_offboard",
        }
    }
}

const ANOMALY_SHARDS: usize = 16;
const MAX_FAILURE_IPS_PER_SHARD: usize = 10_000 / ANOMALY_SHARDS;
const MAX_FAILURE_ENTRIES_PER_IP: usize = 64;
const MAX_TRACKED_USERS_PER_SHARD: usize = 50_000 / ANOMALY_SHARDS;
const MAX_DEVICES_PER_USER: usize = 32;

/// Bounded, sharded in-memory authentication anomaly detector.
#[derive(Debug)]
pub struct AnomalyDetector {
    spray_window: Duration,
    spray_distinct_threshold: usize,
    shards: [Mutex<DetectorState>; ANOMALY_SHARDS],
}

#[derive(Debug, Default)]
struct DetectorState {
    failures_by_ip: HashMap<String, VecDeque<(Instant, u64)>>,
    failure_lru: VecDeque<String>,
    known_devices: HashMap<Id, VecDeque<(String, u64)>>,
    user_lru: VecDeque<Id>,
}

impl Default for AnomalyDetector {
    fn default() -> Self {
        Self::new(Duration::from_secs(300), 5)
    }
}

impl AnomalyDetector {
    /// Creates an anomaly detector with configurable password-spray window & threshold.
    #[must_use]
    pub fn new(spray_window: Duration, spray_distinct_threshold: usize) -> Self {
        Self {
            spray_window,
            spray_distinct_threshold: spray_distinct_threshold.max(2),
            shards: std::array::from_fn(|_| Mutex::new(DetectorState::default())),
        }
    }

    /// Records a failed auth attempt and returns [`AnomalyKind::PasswordSpray`] above threshold.
    #[must_use]
    pub fn record_failure(&self, ip: Option<&str>, account_key: &str) -> Option<AnomalyKind> {
        let ip_key = ip.unwrap_or("unknown");
        let now = Instant::now();
        let fp = fnv1a_64(account_key.as_bytes());
        let shard_idx =
            usize::try_from(fnv1a_64(ip_key.as_bytes()) % (ANOMALY_SHARDS as u64)).unwrap_or(0);
        let mut guard = self.shards[shard_idx].lock().ok()?;
        let state = &mut *guard;
        if !state.failures_by_ip.contains_key(ip_key) {
            while state.failures_by_ip.len() >= MAX_FAILURE_IPS_PER_SHARD {
                if let Some(evicted) = state.failure_lru.pop_front() {
                    state.failures_by_ip.remove(&evicted);
                } else {
                    break;
                }
            }
            let owned = ip_key.to_owned();
            state.failure_lru.push_back(owned.clone());
            state.failures_by_ip.insert(owned, VecDeque::new());
        }
        let entries = state.failures_by_ip.get_mut(ip_key)?;
        while let Some((ts, _)) = entries.front() {
            if now.saturating_duration_since(*ts) > self.spray_window {
                entries.pop_front();
            } else {
                break;
            }
        }
        while entries.len() >= MAX_FAILURE_ENTRIES_PER_IP {
            entries.pop_front();
        }
        entries.push_back((now, fp));
        let mut distinct: HashSet<u64> = HashSet::with_capacity(entries.len());
        for (_, f) in entries.iter() {
            distinct.insert(*f);
            if distinct.len() >= self.spray_distinct_threshold {
                return Some(AnomalyKind::PasswordSpray);
            }
        }
        None
    }

    /// Records a valid session usage and detects new subnet + User-Agent fingerprints.
    #[must_use]
    pub fn record_success(
        &self,
        user_id: Id,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Option<AnomalyKind> {
        let subnet = ip.map_or_else(|| "unknown".to_owned(), truncate_ip);
        let ua_hash = fnv1a_64(user_agent.unwrap_or("").as_bytes());
        let shard_idx =
            usize::try_from(fnv1a_64(user_id.as_bytes()) % (ANOMALY_SHARDS as u64)).unwrap_or(0);
        let mut guard = self.shards[shard_idx].lock().ok()?;
        let state = &mut *guard;
        if !state.known_devices.contains_key(&user_id) {
            while state.known_devices.len() >= MAX_TRACKED_USERS_PER_SHARD {
                if let Some(evicted) = state.user_lru.pop_front() {
                    state.known_devices.remove(&evicted);
                } else {
                    break;
                }
            }
            state.user_lru.push_back(user_id);
            state.known_devices.insert(user_id, VecDeque::new());
        }
        let known = state.known_devices.get_mut(&user_id)?;
        let had_history = !known.is_empty();
        let fingerprint = (subnet, ua_hash);
        if known.contains(&fingerprint) {
            return None;
        }
        while known.len() >= MAX_DEVICES_PER_USER {
            known.pop_front();
        }
        known.push_back(fingerprint);
        had_history.then_some(AnomalyKind::NewDeviceOrIp)
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Returns default IPv4/IPv6 loopback CIDR blocks.
#[must_use]
pub fn default_loopback_cidrs() -> Vec<IpCidr> {
    vec![
        IpCidr::V4 {
            network: u32::from(Ipv4Addr::new(127, 0, 0, 0)),
            mask: 0xff00_0000,
        },
        IpCidr::V6 {
            network: u128::from(Ipv6Addr::LOCALHOST),
            mask: u128::MAX,
        },
    ]
}

/// Validates a post-login `?next=` redirect URL against open-redirect attacks.
///
/// Permits:
/// - Same-origin relative paths (`/...` and not `//...`).
/// - Absolute `http://` or `https://` URLs whose host matches `issuer_url`, any `allowed_origins`
///   host, or any registered `ProxyApp::external_host`.
#[must_use]
pub fn validate_return_url(
    next: &str,
    issuer_url: &str,
    allowed_origins: &[String],
    proxy_hosts: &[String],
) -> Option<String> {
    let trimmed = next.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") && !trimmed.starts_with("/\\") {
        return Some(trimmed.to_owned());
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let target_host = parsed.host_str()?.to_ascii_lowercase();

    if let Ok(iss) = url::Url::parse(issuer_url)
        && iss
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(&target_host))
    {
        return Some(parsed.to_string());
    }

    for origin in allowed_origins {
        if let Ok(parsed_orig) = url::Url::parse(origin)
            && parsed_orig
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(&target_host))
        {
            return Some(parsed.to_string());
        }
    }

    for allowed_host in proxy_hosts {
        let host_only = allowed_host
            .split(':')
            .next()
            .unwrap_or(allowed_host)
            .trim()
            .to_ascii_lowercase();
        if !host_only.is_empty() && host_only == target_host {
            return Some(parsed.to_string());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use laravel::axum::http::HeaderValue;

    use super::*;

    #[test]
    fn cidr_guards_proxy_header_trust() {
        let trusted = vec![IpCidr::parse("10.0.0.0/8").expect("cidr")];
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));

        let ok = extract_client_ip(
            Some("10.1.2.3".parse().unwrap()),
            &headers,
            IpSource::CfConnectingIp,
            &trusted,
        );
        assert_eq!(ok, Some("198.51.100.7".parse().unwrap()));

        let spoof = extract_client_ip(
            Some("203.0.113.99".parse().unwrap()),
            &headers,
            IpSource::CfConnectingIp,
            &trusted,
        );
        assert_eq!(spoof, Some("203.0.113.99".parse().unwrap()));

        let empty_trust = extract_client_ip(
            Some("203.0.113.99".parse().unwrap()),
            &headers,
            IpSource::CfConnectingIp,
            &[],
        );
        assert_eq!(empty_trust, Some("203.0.113.99".parse().unwrap()));

        let mut xff_headers = HeaderMap::new();
        xff_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.99, 198.51.100.7, 10.2.3.4"),
        );
        let xff_ok = extract_client_ip(
            Some("10.1.2.3".parse().unwrap()),
            &xff_headers,
            IpSource::XForwardedFor,
            &trusted,
        );
        assert_eq!(xff_ok, Some("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn anomaly_detector_flags_spray_and_new_device() {
        let detector = AnomalyDetector::new(Duration::from_secs(60), 3);
        assert_eq!(
            detector.record_failure(Some("192.0.2.1"), "a@acme.test"),
            None
        );
        assert_eq!(
            detector.record_failure(Some("192.0.2.1"), "b@acme.test"),
            None
        );
        assert_eq!(
            detector.record_failure(Some("192.0.2.1"), "c@acme.test"),
            Some(AnomalyKind::PasswordSpray)
        );

        let uid = Id::now_v7();
        assert_eq!(
            detector.record_success(uid, Some("198.51.100.10"), Some("Firefox")),
            None
        );
        assert_eq!(
            detector.record_success(uid, Some("198.51.100.11"), Some("Firefox")),
            None
        );
        assert_eq!(
            detector.record_success(uid, Some("203.0.113.50"), Some("curl/8.0")),
            Some(AnomalyKind::NewDeviceOrIp)
        );
    }

    #[test]
    fn return_url_validation_allows_registered_hosts_and_blocks_open_redirects() {
        let proxy_hosts = vec![
            "grafana.acme.test:8443".to_owned(),
            "wiki.acme.test".to_owned(),
        ];
        let origins = vec!["http://localhost:3000".to_owned()];
        assert_eq!(
            validate_return_url(
                "/ui/admin",
                "https://auth.acme.test",
                &origins,
                &proxy_hosts
            )
            .as_deref(),
            Some("/ui/admin")
        );
        assert_eq!(
            validate_return_url(
                "https://grafana.acme.test/d/abc",
                "https://auth.acme.test",
                &origins,
                &proxy_hosts
            )
            .as_deref(),
            Some("https://grafana.acme.test/d/abc")
        );
        assert!(
            validate_return_url(
                "https://evil.attacker.test/phish",
                "https://auth.acme.test",
                &origins,
                &proxy_hosts
            )
            .is_none()
        );
        assert!(
            validate_return_url(
                "//evil.attacker.test",
                "https://auth.acme.test",
                &origins,
                &proxy_hosts
            )
            .is_none()
        );
    }
}
