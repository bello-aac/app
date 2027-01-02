// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Operator configuration and rate limiting.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;

use crate::rules::KeyLimits;

/// Operator settings. Every limit has a default suited to a small hosted
/// service; self-hosters may tighten or loosen them.
#[derive(Clone, Debug)]
pub struct Config {
    /// The server's canonical origin (wire format section 2.4), for
    /// example `https://sync.example.org`. Connection signatures cover it.
    pub origin: String,
    /// If not empty, `CreateSpace` needs one of these operator-issued
    /// tokens in field 5.
    pub creation_tokens: Vec<Vec<u8>>,
    /// Space creations per IP address per hour.
    pub creations_per_ip_per_hour: Option<u32>,
    /// Mailbox and nameplate requests per IP address per minute.
    pub mailbox_requests_per_ip_per_minute: Option<u32>,
    /// Envelope uploads per space per minute.
    pub envelopes_per_space_per_minute: Option<u32>,
    /// Log appends per space per minute.
    pub appends_per_space_per_minute: Option<u32>,
    /// Bytes stored per space (log, envelopes and media). Log appends are
    /// never refused for quota, so a lost device can always be removed.
    pub space_quota_bytes: u64,
    /// Largest media blob.
    pub max_media_bytes: u64,
    /// Distinct document ids per space.
    pub max_documents: u64,
    /// Access list limits.
    pub key_limits: KeyLimits,
    /// Seconds between executing `delete-space` and deleting the data.
    pub deletion_grace_seconds: u64,
    /// Seconds after which an incomplete media upload is discarded.
    pub stale_upload_seconds: u64,
    /// Seconds a connection may stay silent before it is closed.
    pub idle_timeout_seconds: u64,
}

impl Config {
    /// Defaults for a server at `origin`.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            creation_tokens: Vec::new(),
            creations_per_ip_per_hour: Some(10),
            mailbox_requests_per_ip_per_minute: Some(300),
            envelopes_per_space_per_minute: Some(1200),
            appends_per_space_per_minute: Some(120),
            space_quota_bytes: 2 << 30,
            max_media_bytes: 300 << 20,
            max_documents: 1000,
            key_limits: KeyLimits::default(),
            deletion_grace_seconds: 30 * 24 * 3600,
            stale_upload_seconds: 24 * 3600,
            idle_timeout_seconds: 600,
        }
    }
}

/// Whether `s` is an origin in the form of wire format section 2.4:
/// `https://` and a lowercase host (A-labels, or a bracketed IPv6
/// literal), then `:port` only if the port is not 443, with no path,
/// query, fragment, userinfo or trailing slash, at most 255 bytes.
pub fn is_valid_origin(s: &str) -> bool {
    if s.len() > 255 {
        return false;
    }
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let Some(end) = v6.find(']') else {
            return false;
        };
        let (addr, after) = (&v6[..end], &v6[end + 1..]);
        if addr.parse::<std::net::Ipv6Addr>().is_err()
            || addr.bytes().any(|b| b.is_ascii_uppercase())
        {
            return false;
        }
        match after.strip_prefix(':') {
            Some(p) => ("v6", Some(p)),
            None if after.is_empty() => ("v6", None),
            None => return false,
        }
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        }
    };
    if host != "v6" {
        let label_ok = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if host.is_empty() || !host.split('.').all(label_ok) {
            return false;
        }
    }
    match port {
        None => true,
        Some(p) => {
            !p.is_empty()
                && !p.starts_with('0')
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n != 443)
        }
    }
}

/// A fixed-window rate limiter.
pub struct RateLimiter<K> {
    window: u64,
    limit: Option<u32>,
    counts: Mutex<HashMap<K, (u64, u32)>>,
}

impl<K: Hash + Eq> RateLimiter<K> {
    /// At most `limit` events per key in each `window` seconds; `None`
    /// means no limit.
    pub fn new(limit: Option<u32>, window: u64) -> Self {
        Self {
            window,
            limit,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Records an event at `now` and says whether it is within the limit.
    pub fn allow(&self, key: K, now: u64) -> bool {
        let Some(limit) = self.limit else {
            return true;
        };
        let Ok(mut counts) = self.counts.lock() else {
            return false;
        };
        if counts.len() > 100_000 {
            let window = self.window;
            counts.retain(|_, (start, _)| now < start.saturating_add(window));
        }
        let e = counts.entry(key).or_insert((now, 0));
        if now >= e.0.saturating_add(self.window) {
            *e = (now, 0);
        }
        if e.1 >= limit {
            return false;
        }
        e.1 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        for ok in [
            "https://sync.example.org",
            "https://localhost:8443",
            "https://127.0.0.1:8443",
            "https://[::1]:8443",
            "https://xn--bcher-kva.example",
        ] {
            assert!(is_valid_origin(ok), "{ok}");
        }
        for bad in [
            "http://sync.example.org",
            "https://sync.example.org/",
            "https://sync.example.org:443",
            "https://Sync.example.org",
            "https://sync.example.org:08443",
            "https://user@sync.example.org",
            "https://sync.example.org?x",
            "https://",
            "https://[::1",
            "https://[::G]",
        ] {
            assert!(!is_valid_origin(bad), "{bad}");
        }
    }

    #[test]
    fn rate_limiter_windows() {
        let r = RateLimiter::new(Some(2), 60);
        assert!(r.allow(1, 0));
        assert!(r.allow(1, 10));
        assert!(!r.allow(1, 59));
        assert!(r.allow(2, 59));
        assert!(r.allow(1, 60));
        let unlimited = RateLimiter::new(None, 60);
        assert!((0..1000).all(|_| unlimited.allow(1, 0)));
    }
}
