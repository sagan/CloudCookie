use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{header, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const WINDOW_SECS: u64 = 60;

/// Extracted client IP address after applying trusted reverse-proxy rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// An IPv4 or IPv6 address or CIDR range used for trusted proxy matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    /// Returns `true` if `ip` falls within this CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpCidr::V4 { network, mask }, IpAddr::V4(v4)) => {
                (u32::from(v4) & mask) == network
            }
            (IpCidr::V6 { network, mask }, IpAddr::V6(v6)) => {
                (u128::from(v6) & mask) == network
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if let Some((addr_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = addr_str
                .parse()
                .map_err(|_| format!("invalid IP in CIDR '{s}'"))?;
            let prefix: u8 = prefix_str
                .parse()
                .map_err(|_| format!("invalid prefix length in CIDR '{s}'"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 prefix length > 32 in '{s}'"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Ok(IpCidr::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 prefix length > 128 in '{s}'"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Ok(IpCidr::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = s.parse().map_err(|_| format!("invalid IP '{s}'"))?;
            match ip {
                IpAddr::V4(v4) => Ok(IpCidr::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Ok(IpCidr::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }
}

/// Parses a list of IP/CIDR strings, ignoring empty entries.
pub fn parse_trusted_proxies(raw: &[String]) -> Result<Vec<IpCidr>, String> {
    raw.iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<IpCidr>())
        .collect()
}

#[derive(Clone)]
struct FixedWindowLimiter<K> {
    limit_per_min: u32,
    buckets: Arc<Mutex<HashMap<K, (u32, Instant)>>>,
}

impl<K: Eq + Hash> FixedWindowLimiter<K> {
    fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn retry_after_secs(start: Instant, now: Instant) -> u64 {
        let window = Duration::from_secs(WINDOW_SECS);
        let remaining = window.saturating_sub(now.duration_since(start));
        remaining.as_secs().max(1)
    }

    async fn check(&self, key: K) -> Result<(), u64> {
        if self.limit_per_min == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let window = Duration::from_secs(WINDOW_SECS);
        let mut map = self.buckets.lock().await;

        // Opportunistic cleanup if map grows large
        if map.len() > 10_000 {
            map.retain(|_, (_, start)| now.duration_since(*start) < window);
        }

        let entry = map.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= window {
            *entry = (1, now);
            return Ok(());
        }
        if entry.0 >= self.limit_per_min {
            return Err(Self::retry_after_secs(entry.1, now));
        }
        entry.0 += 1;
        Ok(())
    }

    async fn is_limited(&self, key: &K) -> Option<u64> {
        if self.limit_per_min == 0 {
            return None;
        }
        let now = Instant::now();
        let window = Duration::from_secs(WINDOW_SECS);
        let map = self.buckets.lock().await;
        let (count, start) = map.get(key)?;
        if now.duration_since(*start) < window && *count >= self.limit_per_min {
            Some(Self::retry_after_secs(*start, now))
        } else {
            None
        }
    }
}

/// Dual rate limiter enforcing per-IP limits (admin/unauthenticated) and
/// per-client_id limits (authenticated sync requests).
#[derive(Clone)]
pub struct RateLimiter {
    ip_limiter: FixedWindowLimiter<IpAddr>,
    client_limiter: FixedWindowLimiter<String>,
    trusted_proxies: Arc<Vec<IpCidr>>,
}

impl RateLimiter {
    /// Creates a new `RateLimiter` with the given per-minute limit and trusted proxy CIDRs.
    pub fn new(limit_per_min: u32, trusted_proxies: Vec<IpCidr>) -> Self {
        Self {
            ip_limiter: FixedWindowLimiter::new(limit_per_min),
            client_limiter: FixedWindowLimiter::new(limit_per_min),
            trusted_proxies: Arc::new(trusted_proxies),
        }
    }

    /// Checks and increments the rate-limit bucket for `ip`.
    pub async fn check_ip(&self, ip: IpAddr) -> Result<(), u64> {
        self.ip_limiter.check(ip).await
    }

    /// Returns `Some(retry_after_secs)` if `ip` is already over its limit without incrementing.
    pub async fn is_ip_limited(&self, ip: IpAddr) -> Option<u64> {
        self.ip_limiter.is_limited(&ip).await
    }

    /// Checks and increments the rate-limit bucket for an authenticated `client_id`.
    pub async fn check_client(&self, client_id: &str) -> Result<(), u64> {
        self.client_limiter.check(client_id.to_string()).await
    }

    /// Extracts the client IP, honoring `CF-Connecting-IP` and `X-Forwarded-For`
    /// only when the direct peer IP matches `trusted_proxies`.
    pub fn extract_client_ip(&self, req: &Request<Body>) -> IpAddr {
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        if !self.is_trusted_proxy(peer_ip) {
            return peer_ip;
        }

        if let Some(cf_ip) = req
            .headers()
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return cf_ip;
        }

        if let Some(xff) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        {
            let mut parsed: Vec<IpAddr> = xff
                .split(',')
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .collect();
            if !parsed.is_empty() {
                // Walk right-to-left to skip trusted proxies appended at the edge.
                for ip in parsed.iter().rev() {
                    if !self.is_trusted_proxy(*ip) {
                        return *ip;
                    }
                }
                return parsed.remove(0);
            }
        }

        peer_ip
    }

    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(Ipv6Addr::from(u128::from(v6))),
            },
            v4 => v4,
        };
        self.trusted_proxies
            .iter()
            .any(|cidr| cidr.contains(normalized) || cidr.contains(ip))
    }
}

/// Builds a `429 Too Many Requests` JSON response with a `Retry-After` header.
pub fn rate_limited_response(retry_after_secs: u64) -> Response {
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "ok": false,
            "error": "rate_limited",
            "message": "Too many requests, please try again later"
        })),
    )
        .into_response();
    if let Ok(val) = header::HeaderValue::from_str(&retry_after_secs.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, val);
    }
    res
}

/// Axum middleware that exempts `/health`, defers authenticated `POST /` sync
/// limiting to `client_id` after signature verification, and enforces per-IP
/// rate limiting on all other routes.
pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }

    let client_ip = limiter.extract_client_ip(&req);

    if req.method() == Method::POST && req.uri().path() == "/" {
        if let Some(retry_after) = limiter.is_ip_limited(client_ip).await {
            return rate_limited_response(retry_after);
        }
        req.extensions_mut().insert(limiter.clone());
        req.extensions_mut().insert(ClientIp(client_ip));
        return next.run(req).await;
    }

    if let Err(retry_after) = limiter.check_ip(client_ip).await {
        return rate_limited_response(retry_after);
    }

    next.run(req).await
}
