//! IOC matcher: file hashes, domains (with subdomain matching) and IPs.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::event::Event;

/// IOC lists as shipped in the rule bundle.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct IocLists {
    pub sha256: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
}

/// Bound on total indicators to keep memory predictable.
pub const MAX_INDICATORS: usize = 2_000_000;

#[derive(Debug, Default)]
pub struct IocSet {
    sha256: HashSet<[u8; 32]>,
    domains: HashSet<String>,
    ips: HashSet<IpAddr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IocHit {
    pub kind: &'static str,
    pub field: &'static str,
    pub value: String,
}

impl IocSet {
    pub fn from_lists(l: &IocLists) -> Self {
        let mut s = IocSet::default();
        let mut budget = MAX_INDICATORS;
        for h in &l.sha256 {
            if budget == 0 {
                break;
            }
            let mut b = [0u8; 32];
            if hex::decode_to_slice(h.trim(), &mut b).is_ok() {
                s.sha256.insert(b);
                budget -= 1;
            }
        }
        for d in &l.domains {
            if budget == 0 {
                break;
            }
            let d = normalize_domain(d);
            if !d.is_empty() {
                s.domains.insert(d);
                budget -= 1;
            }
        }
        for ip in &l.ips {
            if budget == 0 {
                break;
            }
            if let Ok(a) = ip.trim().parse::<IpAddr>() {
                s.ips.insert(a);
                budget -= 1;
            }
        }
        s
    }

    /// Domain IOCs, sorted (for pushing to OS-level network filters).
    pub fn domains(&self) -> Vec<String> {
        let mut v: Vec<String> = self.domains.iter().cloned().collect();
        v.sort();
        v
    }

    /// IP IOCs as strings, sorted.
    pub fn ips(&self) -> Vec<String> {
        let mut v: Vec<String> = self.ips.iter().map(|i| i.to_string()).collect();
        v.sort();
        v
    }

    pub fn len(&self) -> usize {
        self.sha256.len() + self.domains.len() + self.ips.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn hash_hit(&self, hex_hash: &str) -> bool {
        let mut b = [0u8; 32];
        !hex_hash.is_empty() && hex::decode_to_slice(hex_hash, &mut b).is_ok() && self.sha256.contains(&b)
    }

    /// Exact domain or any parent domain listed ("evil.com" matches "a.evil.com").
    pub fn domain_hit(&self, domain: &str) -> bool {
        if self.domains.is_empty() || domain.is_empty() {
            return false;
        }
        let d = normalize_domain(domain);
        let mut rest = d.as_str();
        loop {
            if self.domains.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, tail)) if tail.contains('.') || !tail.is_empty() => rest = tail,
                _ => return false,
            }
        }
    }

    pub fn ip_hit(&self, ip: &str) -> bool {
        !self.ips.is_empty() && ip.parse::<IpAddr>().is_ok_and(|a| self.ips.contains(&a))
    }

    /// All IOC hits for an event.
    pub fn check(&self, ev: &Event) -> Vec<IocHit> {
        let mut hits = Vec::new();
        if self.is_empty() {
            return hits;
        }
        let mut hash = |field: &'static str, v: &str| {
            if self.hash_hit(v) {
                hits.push(IocHit { kind: "sha256", field, value: v.to_ascii_lowercase() });
            }
        };
        if let Some(p) = &ev.process {
            hash("process.sha256", &p.sha256);
            if let Some(s) = &p.script {
                hash("process.script.content_sha256", &s.content_sha256);
            }
        }
        if let Some(f) = &ev.file {
            hash("file.sha256", &f.sha256);
        }
        if let Some(m) = &ev.module {
            hash("module.sha256", &m.sha256);
        }
        if let Some(n) = &ev.network {
            if self.ip_hit(&n.dst_ip) {
                hits.push(IocHit { kind: "ip", field: "network.dst_ip", value: n.dst_ip.clone() });
            }
            if self.domain_hit(&n.hostname) {
                hits.push(IocHit { kind: "domain", field: "network.hostname", value: n.hostname.clone() });
            }
        }
        if let Some(d) = &ev.dns {
            if self.domain_hit(&d.query) {
                hits.push(IocHit { kind: "domain", field: "dns.query", value: d.query.clone() });
            }
            for a in &d.answers {
                if self.ip_hit(a) {
                    hits.push(IocHit { kind: "ip", field: "dns.answers", value: a.clone() });
                }
            }
        }
        if let Some(b) = &ev.browser {
            if self.domain_hit(&b.domain) {
                hits.push(IocHit { kind: "domain", field: "browser.domain", value: b.domain.clone() });
            }
        }
        hits
    }
}

fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Activity, Dns, EventClass, Network, Process};

    #[test]
    fn matches_hashes_domains_ips() {
        let set = IocSet::from_lists(&IocLists {
            sha256: vec!["AA".repeat(32), "not-hex".into()],
            domains: vec!["Evil.example.".into()],
            ips: vec!["203.0.113.7".into(), "2001:db8::1".into(), "bogus".into()],
        });
        assert_eq!(set.len(), 4);
        assert!(set.hash_hit(&"aa".repeat(32)));
        assert!(set.domain_hit("evil.example"));
        assert!(set.domain_hit("cdn.EVIL.example"));
        assert!(!set.domain_hit("notevil.example"));
        assert!(!set.domain_hit("example"));
        assert!(set.ip_hit("2001:0db8:0000::1"));

        let mut e = Event::new(EventClass::NetworkActivity, Activity::Connect);
        e.process = Some(Process { sha256: "aa".repeat(32), ..Default::default() });
        e.network = Some(Network { dst_ip: "203.0.113.7".into(), ..Default::default() });
        assert_eq!(set.check(&e).len(), 2);

        let mut d = Event::new(EventClass::DnsActivity, Activity::Query);
        d.dns = Some(Dns { query: "x.evil.example".into(), rtype: "A".into(), answers: vec!["203.0.113.7".into()] });
        assert_eq!(set.check(&d).len(), 2);
    }
}
