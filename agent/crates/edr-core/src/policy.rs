//! Agent policy (docs/CONTRACTS.md section 3, Policy object) and exclusions.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Detect,
    Prevent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    /// Opaque; the server may send a number or a string.
    pub version: serde_json::Value,
    pub mode: Mode,
    pub upload_interval_s: u64,
    pub max_queue_mb: u64,
    pub script_capture: bool,
    pub excerpt_bytes: usize,
    pub exclusions: Exclusions,
    pub isolation_allowlist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Exclusions {
    /// Path patterns: `*` wildcard, otherwise a prefix match ("/opt/backup/").
    pub paths: Vec<String>,
    /// Exact process image names, case-insensitive ("backupd", "MsMpEng.exe").
    pub process_names: Vec<String>,
}

/// Hard ceilings so a bad policy cannot make the agent unbounded.
pub const MAX_EXCERPT_BYTES: usize = 64 * 1024;
pub const MAX_QUEUE_MB: u64 = 4096;

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: serde_json::Value::from(0),
            mode: Mode::Detect,
            upload_interval_s: 5,
            max_queue_mb: 256,
            script_capture: true,
            excerpt_bytes: 4096,
            exclusions: Exclusions::default(),
            isolation_allowlist: Vec::new(),
        }
    }
}

impl Policy {
    /// Clamp values into sane ranges.
    pub fn sanitized(mut self) -> Self {
        self.upload_interval_s = self.upload_interval_s.clamp(1, 3600);
        self.max_queue_mb = self.max_queue_mb.clamp(1, MAX_QUEUE_MB);
        self.excerpt_bytes = self.excerpt_bytes.min(MAX_EXCERPT_BYTES);
        self
    }

    pub fn version_string(&self) -> String {
        match &self.version {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => String::new(),
            v => v.to_string(),
        }
    }
}

impl Exclusions {
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.process_names.is_empty()
    }

    pub fn path_excluded(&self, path: &str) -> bool {
        !path.is_empty() && self.paths.iter().any(|p| path_pattern_matches(p, path))
    }

    pub fn name_excluded(&self, name: &str) -> bool {
        !name.is_empty() && self.process_names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// True if the event's acting process (image path or name) or its file
    /// target is excluded.
    pub fn event_excluded(&self, ev: &crate::event::Event) -> bool {
        if self.is_empty() {
            return false;
        }
        if let Some(p) = &ev.process {
            if self.name_excluded(&p.name) || self.path_excluded(&p.path) {
                return true;
            }
        }
        if let Some(f) = &ev.file {
            if self.path_excluded(&f.path) {
                return true;
            }
        }
        false
    }
}

/// Case-sensitive on unix-looking patterns, case-insensitive on Windows-looking
/// ones (drive letter or backslash). `*` matches any run of characters.
fn path_pattern_matches(pattern: &str, path: &str) -> bool {
    let windows = pattern.contains('\\') || pattern.as_bytes().get(1) == Some(&b':');
    let (pat, p) = if windows {
        (pattern.to_ascii_lowercase(), path.to_ascii_lowercase())
    } else {
        (pattern.to_string(), path.to_string())
    };
    if !pat.contains('*') {
        return p.starts_with(&pat);
    }
    glob_match(pat.as_bytes(), p.as_bytes())
}

/// Iterative `*` glob (no `?`), linear-ish with backtracking to last star.
fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while si < s.len() {
        if pi < pat.len() && pat[pi] != b'*' && pat[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = si;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_match() {
        let ex = Exclusions {
            paths: vec!["/opt/backup/".into(), "/home/*/.cache/*".into(), "C:\\Program Files\\Backup\\*".into()],
            process_names: vec!["MsMpEng.exe".into()],
        };
        assert!(ex.path_excluded("/opt/backup/run"));
        assert!(!ex.path_excluded("/opt/backupx"));
        assert!(ex.path_excluded("/home/alice/.cache/x/y"));
        assert!(!ex.path_excluded("/home/alice/.config/x"));
        assert!(ex.path_excluded("c:\\program files\\backup\\agent.exe"));
        assert!(ex.name_excluded("msmpeng.exe"));
    }

    #[test]
    fn policy_parses_contract_shape_and_clamps() {
        let p: Policy = serde_json::from_str(
            r#"{"version":3,"mode":"prevent","upload_interval_s":0,"max_queue_mb":999999,"script_capture":true,"excerpt_bytes":10000000,"exclusions":{"paths":[],"process_names":[]},"isolation_allowlist":["edr.example:8443"]}"#,
        )
        .unwrap();
        let p = p.sanitized();
        assert_eq!(p.mode, Mode::Prevent);
        assert_eq!(p.upload_interval_s, 1);
        assert_eq!(p.max_queue_mb, MAX_QUEUE_MB);
        assert_eq!(p.excerpt_bytes, MAX_EXCERPT_BYTES);
        assert_eq!(p.version_string(), "3");
    }
}
