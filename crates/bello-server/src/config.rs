// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Operator configuration and rate limiting.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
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
    /// Bytes stored per space (log, envelopes and media). Log entries count
    /// only against this quota plus `log_margin_bytes`.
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
    /// Seconds a space connection has to authenticate after `ServerHello`.
    pub auth_timeout_seconds: u64,
    /// Open connections in total.
    pub max_connections: usize,
    /// Open connections per IP address (IPv6 grouped by /64).
    pub max_connections_per_ip: usize,
    /// Bytes of log entries a space may store beyond its quota. Past quota
    /// plus this margin, only bounded kinds are accepted (wire format 11.5):
    /// the recovery key's entry if no recovery proposal arrived in the last
    /// 72 hours, and entries with no top-level add or propose that remove a
    /// key, cancel or execute a proposal, or are the new epoch a self-removal
    /// requires.
    pub log_margin_bytes: u64,
    /// Open mailboxes in total.
    pub max_mailboxes: u64,
    /// Bytes stored in mailbox slots in total.
    pub max_mailbox_bytes: u64,
    /// Open mailboxes created from one IP address (IPv6 grouped by /64).
    pub max_mailboxes_per_ip: usize,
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
            space_quota_bytes: 1 << 30,
            max_media_bytes: 300 << 20,
            max_documents: 1000,
            key_limits: KeyLimits::default(),
            deletion_grace_seconds: 30 * 24 * 3600,
            stale_upload_seconds: 24 * 3600,
            idle_timeout_seconds: 600,
            auth_timeout_seconds: 20,
            max_connections: 10_000,
            max_connections_per_ip: 64,
            log_margin_bytes: 16 << 20,
            max_mailboxes: 100_000,
            max_mailbox_bytes: 256 << 20,
            max_mailboxes_per_ip: 64,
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

/// The address limits are counted against: an IPv4 address, or the /64
/// an IPv6 address is in (an IPv4-mapped IPv6 address counts as IPv4), so
/// one host can't escape per-IP limits by rotating through its /64.
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// A fixed-window rate limiter.
pub struct RateLimiter<K> {
    window: u64,
    limit: Option<u32>,
    counts: Mutex<Counts<K>>,
}

struct Counts<K> {
    map: HashMap<K, (u64, u32)>,
    last_sweep: u64,
}

impl<K: Hash + Eq> RateLimiter<K> {
    /// At most `limit` events per key in each `window` seconds; `None`
    /// means no limit.
    pub fn new(limit: Option<u32>, window: u64) -> Self {
        Self {
            window,
            limit,
            counts: Mutex::new(Counts {
                map: HashMap::new(),
                last_sweep: 0,
            }),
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
        // Drop finished windows at most once per window, so the sweep
        // costs O(1) per call amortised.
        let window = self.window;
        if now >= counts.last_sweep.saturating_add(window) {
            counts
                .map
                .retain(|_, (start, _)| now < start.saturating_add(window));
            counts.last_sweep = now;
        }
        let e = counts.map.entry(key).or_insert((now, 0));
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
    fn ip_keys_group_ipv6_by_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(ip_key(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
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
