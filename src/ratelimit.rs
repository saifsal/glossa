//! Per-client fixed-window rate limiting for routes that call upstream APIs.
//!
//! The app listens on loopback behind Caddy, which replaces any incoming
//! `X-Forwarded-For` with the peer address (no `trusted_proxies` are set), so
//! the last entry of that header is the client. Requests without the header
//! (local development, tests) share one bucket.

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Entries kept before expired windows are swept.
const SWEEP_AT: usize = 4_096;

/// Counts requests per client in fixed windows. Clones share the counts.
///
/// ```
/// use glossa::ratelimit::RateLimiter;
/// use std::time::Duration;
///
/// let limiter = RateLimiter::new(2, Duration::from_secs(60));
/// assert!(limiter.allow("203.0.113.1"));
/// assert!(limiter.clone().allow("203.0.113.1"));
/// assert!(!limiter.allow("203.0.113.1"));
/// assert!(limiter.allow("203.0.113.2"));
/// ```
#[derive(Clone)]
pub struct RateLimiter {
    limit: u32,
    window: Duration,
    clients: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit: limit.max(1),
            window,
            clients: Arc::default(),
        }
    }

    /// Count one request for `client`; `false` when it is over the limit.
    pub fn allow(&self, client: &str) -> bool {
        let now = Instant::now();
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if clients.len() >= SWEEP_AT {
            let window = self.window;
            clients.retain(|_, (start, _)| now.duration_since(*start) < window);
        }
        let entry = clients.entry(client.to_string()).or_insert((now, 0));
        let expired = now.duration_since(entry.0) >= self.window;
        if expired {
            entry.0 = now;
        }
        let (count, allowed) = window_step(entry.1, expired, self.limit);
        entry.1 = count;
        invariant!(now.duration_since(entry.0) < self.window || self.window.is_zero());
        allowed
    }
}

/// One request in a fixed window: the new count and whether it is admitted.
/// An expired window restarts the count. Proved by Kani to admit at most
/// `limit` requests per window.
fn window_step(count: u32, expired: bool, limit: u32) -> (u32, bool) {
    requires!(limit >= 1);
    let count = if expired { 0 } else { count }.saturating_add(1);
    let allowed = count <= limit;
    ensures!(!allowed || count <= limit);
    (count, allowed)
}

/// The client address Caddy forwarded, or `"local"` when there is none.
///
/// ```
/// use glossa::ratelimit::client_key;
/// use axum::http::{HeaderMap, HeaderValue};
///
/// let mut headers = HeaderMap::new();
/// assert_eq!(client_key(&headers), "local");
/// headers.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1, 203.0.113.7"));
/// assert_eq!(client_key(&headers), "203.0.113.7");
/// ```
pub fn client_key(headers: &HeaderMap) -> String {
    let forwarded = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    last_forwarded(forwarded).to_string()
}

/// The last non-empty `X-Forwarded-For` entry, or `"local"`.
///
/// Header values reaching here passed `HeaderValue::to_str` (visible ASCII),
/// so byte scanning and ASCII trimming match `rsplit(',')` and `trim`; plain
/// byte loops also keep the Kani proof tractable.
fn last_forwarded(header: Option<&str>) -> &str {
    let last = header.map(|v| {
        let bytes = v.as_bytes();
        let mut start = bytes.len();
        while start > 0 && bytes[start - 1] != b',' {
            start -= 1;
        }
        v[start..].trim_ascii()
    });
    let key = last.filter(|v| !v.is_empty()).unwrap_or("local");
    ensures!(!key.is_empty() && !key.contains(','));
    key
}

/// Middleware: answer 429 once a client exceeds the limiter's budget.
pub async fn limit(
    State(limiter): State<RateLimiter>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if limiter.allow(&client_key(request.headers())) {
        return next.run(request).await;
    }
    let retry = limiter.window.as_secs().max(1).to_string();
    let mut response = (StatusCode::TOO_MANY_REQUESTS, "Too many requests.").into_response();
    if let Ok(value) = HeaderValue::from_str(&retry) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_limit_per_client() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.allow("a"));
        assert!(limiter.allow("a"));
        assert!(!limiter.allow("a"));
        assert!(limiter.allow("b"));
    }

    #[test]
    fn sweeps_expired_clients_when_large() {
        let limiter = RateLimiter::new(1, Duration::ZERO);
        for i in 0..=SWEEP_AT {
            limiter.allow(&i.to_string());
        }
        let len = limiter.clients.lock().unwrap().len();
        assert!(len < SWEEP_AT, "expired clients were not swept: {len}");
    }

    #[test]
    fn zero_limit_is_promoted_to_one() {
        let limiter = RateLimiter::new(0, Duration::from_secs(60));
        assert!(limiter.allow("a"));
        assert!(!limiter.allow("a"));
    }

    #[test]
    fn window_resets() {
        let limiter = RateLimiter::new(1, Duration::ZERO);
        assert!(limiter.allow("a"));
        assert!(limiter.allow("a"));
    }

    #[test]
    fn client_key_uses_last_forwarded_address() {
        let mut headers = HeaderMap::new();
        assert_eq!(client_key(&headers), "local");
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.9"),
        );
        assert_eq!(client_key(&headers), "203.0.113.9");
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For any limit and any sequence of up to 6 requests with arbitrary
    /// window expiries, no window admits more than `limit` requests.
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(7)]
    fn window_never_admits_more_than_limit() {
        let limit: u32 = kani::any_where(|&l| l >= 1);
        let mut count = 0;
        let mut admitted_in_window = 0u32;
        for _ in 0..6 {
            let expired: bool = kani::any();
            if expired {
                admitted_in_window = 0;
            }
            let (next, allowed) = window_step(count, expired, limit);
            count = next;
            if allowed {
                admitted_in_window += 1;
            }
            assert!(admitted_in_window <= limit);
        }
    }

    /// For any header up to 4 characters, the client key is non-empty, holds
    /// no comma (one address), and is a sub-slice of the header unless it is
    /// "local" (checked by address, which is stronger than `contains`).
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(7)]
    fn last_forwarded_is_one_entry_of_the_header() {
        let text = crate::contract::any::text::<4>();
        let header = text.as_str();
        let present: bool = kani::any();
        let key = last_forwarded(present.then_some(header));
        assert!(!key.is_empty());
        assert!(key.bytes().all(|b| b != b','));
        let start = key.as_ptr() as usize;
        let base = header.as_ptr() as usize;
        let inside = start >= base && start + key.len() <= base + header.len();
        assert!(inside || key == "local");
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn each_client_gets_at_most_limit_per_window(
            limit in 1..10u32,
            requests in proptest::collection::vec(0..4u8, 0..60)) {
            let limiter = RateLimiter::new(limit, Duration::from_secs(3600));
            let mut admitted = [0u32; 4];
            for client in requests {
                if limiter.allow(&client.to_string()) {
                    admitted[client as usize] += 1;
                }
            }
            prop_assert!(admitted.iter().all(|&n| n <= limit));
        }

        #[test]
        fn last_forwarded_matches_str_reference(header in "[ -~\t]{0,30}") {
            let reference = header
                .rsplit(',')
                .next()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("local");
            prop_assert_eq!(last_forwarded(Some(&header)), reference);
        }

        #[test]
        fn client_key_is_one_entry(header in "[0-9a-f.:, ]{0,30}") {
            let key = last_forwarded(Some(&header));
            prop_assert!(!key.is_empty() && !key.contains(','));
            prop_assert!(key == "local" || header.contains(key));
        }
    }
}
