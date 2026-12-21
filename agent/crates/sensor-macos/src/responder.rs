//! macOS response actions: kill, quarantine (move + chmod 000 + xattr), isolation via a pf anchor.
//!
//! Isolation loads rules into the `com.apple/sentinel` anchor. The stock `/etc/pf.conf` contains
//! `anchor "com.apple/*"`, so rules in that namespace are evaluated without editing system files.
//! `pfctl -E` returns a reference token that is stored and released on `release_host`, so other
//! software's use of pf is not disturbed.

use std::ffi::CString;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use edr_core::sensor::Responder;

use crate::filter::{pf_isolation_rules, split_host_port};

const ANCHOR: &str = "com.apple/sentinel";
const XATTR_ORIGIN: &str = "com.sentinel.quarantine.origin";

pub struct MacResponder {
    state_dir: PathBuf,
}

impl Default for MacResponder {
    fn default() -> Self {
        Self { state_dir: PathBuf::from("/Library/Application Support/Sentinel") }
    }
}

impl MacResponder {
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    pub fn default_vault(&self) -> PathBuf {
        self.state_dir.join("Quarantine")
    }

    fn token_path(&self) -> PathBuf {
        self.state_dir.join("pf.token")
    }
}

fn pfctl(args: &[&str], stdin: Option<&str>) -> Result<(String, String)> {
    let mut cmd = Command::new("/sbin/pfctl");
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().context("spawning pfctl")?;
    if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
        si.write_all(data.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    let (o, e) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
    if !out.status.success() {
        bail!("pfctl {} failed ({}): {}{}", args.join(" "), out.status, o, e);
    }
    Ok((o, e))
}

fn set_xattr(path: &Path, name: &str, value: &[u8]) -> Result<()> {
    let p = CString::new(path.to_string_lossy().as_bytes())?;
    let n = CString::new(name)?;
    // macOS: setxattr(path, name, value, size, position, options); XATTR_NOFOLLOW = 0x0001
    let rc = unsafe { libc::setxattr(p.as_ptr(), n.as_ptr(), value.as_ptr() as *const libc::c_void, value.len(), 0, 0x0001) };
    if rc != 0 {
        bail!("setxattr {name}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

impl Responder for MacResponder {
    fn kill_process(&self, pid: u32) -> Result<()> {
        if pid <= 1 || pid == std::process::id() {
            bail!("refusing to kill protected pid {pid}");
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                return Ok(()); // already gone
            }
            return Err(e).with_context(|| format!("kill({pid})"));
        }
        Ok(())
    }

    fn quarantine_file(&self, path: &Path, vault: &Path) -> Result<PathBuf> {
        let meta = std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        if !vault.exists() {
            std::fs::create_dir_all(vault).context("creating vault")?;
        }
        std::fs::set_permissions(vault, std::fs::Permissions::from_mode(0o700)).context("chmod vault")?;
        let sha = crate::common::sha256_reader(std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?)?;
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let dest = vault.join(format!("{stamp}_{}.quarantine", &sha[..16]));
        if std::fs::rename(path, &dest).is_err() {
            std::fs::copy(path, &dest).context("copy into vault")?;
            std::fs::remove_file(path).context("removing original")?;
        }
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o000)).context("chmod 000")?;
        // Best effort: origin metadata as an xattr (needs the file to be root-owned; we are root).
        let _ = set_xattr(&dest, XATTR_ORIGIN, path.to_string_lossy().as_bytes());
        let sidecar = serde_json::json!({
            "original_path": path.to_string_lossy(),
            "sha256": sha,
            "size": meta.len(),
            "quarantined_at": chrono::Utc::now().to_rfc3339(),
        });
        let sc = dest.with_extension("json");
        std::fs::write(&sc, serde_json::to_vec_pretty(&sidecar)?)?;
        std::fs::set_permissions(&sc, std::fs::Permissions::from_mode(0o600))?;
        Ok(dest)
    }

    fn isolate_host(&self, allow: &[String]) -> Result<()> {
        std::fs::create_dir_all(&self.state_dir)?;
        // Resolve before blocking: DNS stops working afterwards.
        let mut targets: Vec<(IpAddr, u16)> = Vec::new();
        for entry in allow {
            let (host, port) = split_host_port(entry).with_context(|| format!("bad allow-list entry '{entry}' (expected host:port)"))?;
            let addrs = (host.as_str(), port).to_socket_addrs().with_context(|| format!("resolving {host}"))?;
            targets.extend(addrs.map(|a| (a.ip(), port)));
        }
        if targets.is_empty() {
            bail!("refusing to isolate with an empty allow-list: the host would lose the control channel");
        }
        targets.sort();
        targets.dedup();

        let rules = pf_isolation_rules(&targets);
        pfctl(&["-a", ANCHOR, "-f", "-"], Some(&rules))?;
        // Enable pf (reference counted). Parse "Token : 123456" from stderr.
        if !self.token_path().exists() {
            let (o, e) = pfctl(&["-E"], None)?;
            let text = format!("{o}\n{e}");
            if let Some(tok) = text.lines().find_map(|l| l.split_once("Token :").map(|(_, t)| t.trim().to_string())) {
                std::fs::write(self.token_path(), tok)?;
            }
        }
        // Drop existing states so established flows to non-allowed hosts end immediately.
        pfctl(&["-F", "states"], None)?;
        Ok(())
    }

    fn release_host(&self) -> Result<()> {
        let flush = pfctl(&["-a", ANCHOR, "-F", "all"], None);
        if let Ok(tok) = std::fs::read_to_string(self.token_path()) {
            let tok = tok.trim();
            if !tok.is_empty() {
                let _ = pfctl(&["-X", tok], None);
            }
            let _ = std::fs::remove_file(self.token_path());
        }
        flush.map(|_| ())
    }
}
