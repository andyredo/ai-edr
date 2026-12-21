//! In-memory verdict data for AUTH_EXEC. Lookups must be allocation-light and never touch the disk:
//! they run inside the ES handler under a per-message deadline.

use std::collections::{HashMap, HashSet};

pub type CdHash = [u8; 20];

/// What the handler knows about the exec target without doing I/O.
pub struct ExecTarget<'a> {
    pub path: &'a str,
    pub cdhash: &'a CdHash,
    pub signing_id: &'a str,
    pub team_id: &'a str,
    pub is_platform_binary: bool,
}

#[derive(Default)]
pub struct BlockLists {
    pub cdhash: HashSet<CdHash>,
    pub sha256: HashSet<String>,
    pub path_exact: HashSet<String>,
    pub path_prefix: Vec<String>,
    pub signing_id: HashSet<String>,
    pub team_id: HashSet<String>,
    /// path -> sha256 learned by the NOTIFY path (never computed inside the AUTH handler).
    sha_cache: HashMap<String, String>,
}

impl BlockLists {
    /// Never deny anything under these prefixes regardless of rules (agent safety net).
    pub const NEVER_DENY_PREFIXES: &'static [&'static str] =
        &["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Sentinel/", "/Library/Application Support/Sentinel/"];

    /// Returns the reason string when the exec must be denied.
    pub fn verdict(&self, t: &ExecTarget) -> Option<&'static str> {
        // Exact image identity matches are always honoured, even for platform binaries.
        if self.cdhash.contains(t.cdhash) {
            return Some("cdhash blocklist");
        }
        if t.is_platform_binary {
            return None;
        }
        if Self::NEVER_DENY_PREFIXES.iter().any(|p| t.path.starts_with(p)) {
            return None;
        }
        if self.path_exact.contains(t.path) {
            return Some("path rule");
        }
        if self.path_prefix.iter().any(|p| t.path.starts_with(p.as_str())) {
            return Some("path prefix rule");
        }
        if !t.signing_id.is_empty() && self.signing_id.contains(t.signing_id) {
            return Some("signing id blocklist");
        }
        if !t.team_id.is_empty() && self.team_id.contains(t.team_id) {
            return Some("team id blocklist");
        }
        if let Some(sha) = self.sha_cache.get(t.path) {
            if self.sha256.contains(sha) {
                return Some("sha256 blocklist");
            }
        }
        None
    }

    /// Called from the notify worker after hashing an image.
    pub fn learn_sha256(&mut self, path: &str, sha256: &str) {
        if self.sha_cache.len() > 50_000 {
            self.sha_cache.clear();
        }
        self.sha_cache.insert(path.to_string(), sha256.to_string());
    }

    pub fn is_sha256_blocked(&self, sha256: &str) -> bool {
        self.sha256.contains(sha256)
    }

    pub fn add_cdhash_hex(&mut self, hex_str: &str) -> bool {
        match hex::decode(hex_str) {
            Ok(b) if b.len() == 20 => {
                let mut a = [0u8; 20];
                a.copy_from_slice(&b);
                self.cdhash.insert(a);
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target<'a>(path: &'a str, cd: &'a CdHash, platform: bool) -> ExecTarget<'a> {
        ExecTarget { path, cdhash: cd, signing_id: "com.evil.app", team_id: "EVIL123456", is_platform_binary: platform }
    }

    #[test]
    fn rules() {
        let mut b = BlockLists::default();
        let cd = [1u8; 20];
        let other = [2u8; 20];
        assert_eq!(b.verdict(&target("/tmp/a", &cd, false)), None);
        b.cdhash.insert(cd);
        assert_eq!(b.verdict(&target("/tmp/a", &cd, false)), Some("cdhash blocklist"));
        b.path_prefix.push("/private/tmp/".into());
        assert_eq!(b.verdict(&target("/private/tmp/x", &other, false)), Some("path prefix rule"));
        assert_eq!(b.verdict(&target("/private/tmp/x", &other, true)), None, "platform binaries are exempt");
        b.signing_id.insert("com.evil.app".into());
        assert_eq!(b.verdict(&target("/Users/a/x", &other, false)), Some("signing id blocklist"));
        assert_eq!(b.verdict(&target("/System/Library/x", &other, false)), None);
    }

    #[test]
    fn sha_cache() {
        let mut b = BlockLists::default();
        b.sha256.insert("abc".into());
        let cd = [0u8; 20];
        let t = ExecTarget { path: "/Users/a/p", cdhash: &cd, signing_id: "", team_id: "", is_platform_binary: false };
        assert_eq!(b.verdict(&t), None);
        b.learn_sha256("/Users/a/p", "abc");
        assert_eq!(b.verdict(&t), Some("sha256 blocklist"));
    }

    #[test]
    fn hex_add() {
        let mut b = BlockLists::default();
        assert!(b.add_cdhash_hex(&"ab".repeat(20)));
        assert!(!b.add_cdhash_hex("abcd"));
    }
}
