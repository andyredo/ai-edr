//! Agent configuration file and platform default paths.

use std::path::{Path, PathBuf};

use anyhow::Context;
use edr_core::policy::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// `https://edr.example.com:8443`. Empty = run offline (local detections only).
    pub server_url: String,
    pub agent_id: String,
    /// Dev-only shared secret (`X-Agent-Key`) when the server issues one.
    pub agent_key: String,
    /// Extra CA bundle (PEM) trusted for the server besides the
    /// enrollment-provided CA.
    pub ca_file: String,
    /// Pinned Ed25519 public key for rule bundles (contract section 6).
    pub rules_pubkey: String,
    pub data_dir: String,
    pub log_file: String,
    pub log_level: String,
    pub log_max_bytes: u64,
    pub log_keep: usize,
    /// Optional directory of local Sigma rules merged with the bundle.
    pub local_rules_dir: String,
    /// Allow `http://` server URLs (development only).
    pub allow_http: bool,
    /// Local IPC endpoint for the browser native-messaging host (unix
    /// socket path; on Windows a spool directory).
    pub browser_socket: String,
    /// Policy used until the server sends one (then cached in data_dir).
    pub policy: Policy,
    pub linux: LinuxOptions,
    pub macos: MacOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LinuxOptions {
    pub force_poll: bool,
    pub network: bool,
    pub files: bool,
    /// Empty = built-in default watch list.
    pub file_watch_paths: Vec<String>,
}

impl Default for LinuxOptions {
    fn default() -> Self {
        LinuxOptions { force_poll: false, network: true, files: true, file_watch_paths: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MacOptions {
    /// Standard mode: plant hidden ransomware decoy files in every user's Documents and Desktop.
    pub decoys: bool,
}

impl Default for MacOptions {
    fn default() -> Self {
        MacOptions { decoys: true }
    }
}

#[cfg(target_os = "macos")]
mod paths {
    pub const CONFIG: &str = "/Library/Application Support/Sentinel/config.json";
    pub const PUBKEY: &str = "/Library/Application Support/Sentinel/rules.pub";
    pub const DATA: &str = "/Library/Application Support/Sentinel/data";
    pub const LOG: &str = "/Library/Logs/Sentinel/sentinel.log";
    pub const SOCKET: &str = "/var/run/sentinel/browser.sock";
}

#[cfg(windows)]
mod paths {
    // Relative to %ProgramData%.
    pub const CONFIG: &str = r"Sentinel\config.json";
    pub const PUBKEY: &str = r"Sentinel\rules.pub";
    pub const DATA: &str = r"Sentinel\data";
    pub const LOG: &str = r"Sentinel\logs\sentinel.log";
    pub const SOCKET: &str = r"Sentinel\spool\browser";
}

#[cfg(not(any(target_os = "macos", windows)))]
mod paths {
    pub const CONFIG: &str = "/etc/sentinel/config.json";
    pub const PUBKEY: &str = "/etc/sentinel/rules.pub";
    pub const DATA: &str = "/var/lib/sentinel";
    pub const LOG: &str = "/var/log/sentinel/sentinel.log";
    pub const SOCKET: &str = "/run/sentinel/browser.sock";
}

#[cfg(windows)]
fn platform_path(p: &str) -> String {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    format!(r"{base}\{p}")
}

#[cfg(not(windows))]
fn platform_path(p: &str) -> String {
    p.to_string()
}

pub fn default_config_path() -> PathBuf {
    PathBuf::from(platform_path(paths::CONFIG))
}

pub fn default_browser_endpoint() -> String {
    platform_path(paths::SOCKET)
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server_url: String::new(),
            agent_id: String::new(),
            agent_key: String::new(),
            ca_file: String::new(),
            rules_pubkey: platform_path(paths::PUBKEY),
            data_dir: platform_path(paths::DATA),
            log_file: platform_path(paths::LOG),
            log_level: "info".into(),
            log_max_bytes: 10 * 1024 * 1024,
            log_keep: 5,
            local_rules_dir: String::new(),
            allow_http: false,
            browser_socket: platform_path(paths::SOCKET),
            policy: Policy::default(),
            linux: LinuxOptions::default(),
            macos: MacOptions::default(),
        }
    }
}

impl Config {
    /// Load; a missing file yields defaults (offline mode).
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        match std::fs::read(path) {
            Ok(data) => serde_json::from_slice(&data).with_context(|| format!("parse {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("json.tmp");
        crate::write_private(&tmp, &serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn data(&self) -> PathBuf {
        PathBuf::from(&self.data_dir)
    }

    pub fn identity_dir(&self) -> PathBuf {
        self.data().join("identity")
    }

    pub fn policy_cache(&self) -> PathBuf {
        self.data().join("policy.json")
    }

    /// Effective policy: cached server policy, else the config's.
    pub fn effective_policy(&self) -> Policy {
        std::fs::read(self.policy_cache())
            .ok()
            .and_then(|d| serde_json::from_slice::<Policy>(&d).ok())
            .unwrap_or_else(|| self.policy.clone())
            .sanitized()
    }

    pub fn enrolled(&self) -> bool {
        !self.server_url.is_empty() && !self.agent_id.is_empty()
    }

    /// `host:port` of the server for the isolation allow-list.
    pub fn server_endpoint(&self) -> String {
        let u = self.server_url.trim();
        let (default_port, rest) = if let Some(r) = u.strip_prefix("https://") {
            (443, r)
        } else if let Some(r) = u.strip_prefix("http://") {
            (80, r)
        } else {
            return String::new();
        };
        let hostport = rest.split('/').next().unwrap_or_default();
        if hostport.is_empty() {
            return String::new();
        }
        let has_port = if let Some(stripped) = hostport.strip_prefix('[') {
            stripped.contains("]:")
        } else {
            hostport.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        };
        if has_port {
            hostport.to_string()
        } else {
            format!("{hostport}:{default_port}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_endpoint_parsing() {
        let mut c = Config { server_url: "https://edr.example.com:8443/".into(), ..Default::default() };
        assert_eq!(c.server_endpoint(), "edr.example.com:8443");
        c.server_url = "https://edr.example.com".into();
        assert_eq!(c.server_endpoint(), "edr.example.com:443");
        c.server_url = "http://10.0.0.1/api".into();
        assert_eq!(c.server_endpoint(), "10.0.0.1:80");
        c.server_url = "https://[2001:db8::1]:9443".into();
        assert_eq!(c.server_endpoint(), "[2001:db8::1]:9443");
        c.server_url = "ftp://x".into();
        assert_eq!(c.server_endpoint(), "");
    }

    #[test]
    fn missing_config_is_default_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("sentinel-cfg-{}-{}", std::process::id(), edr_core::util::now_ns()));
        let p = dir.join("config.json");
        let c = Config::load(&p).unwrap();
        assert!(!c.enrolled());
        let c2 = Config { server_url: "https://x".into(), agent_id: "a".into(), ..c };
        c2.save(&p).unwrap();
        assert!(Config::load(&p).unwrap().enrolled());
        std::fs::remove_dir_all(&dir).ok();
    }
}
