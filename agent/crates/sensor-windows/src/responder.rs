//! Windows response actions.
//!
//! * kill: `TerminateProcess`.
//! * quarantine: move into the vault (default `%ProgramData%\Sentinel\Quarantine`) whose ACL is
//!   restricted to SYSTEM and Administrators with `icacls` (locale independent SIDs).
//! * isolate: first version uses `netsh advfirewall` (default-deny both directions plus allow
//!   rules for the control plane). Upgrade path to Windows Filtering Platform is documented in
//!   docs/windows-sensor.md.

use std::net::{IpAddr, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use edr_core::sensor::Responder;
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

use crate::filter::split_host_port;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const RULE_PREFIX: &str = "Sentinel Isolation";

pub struct WindowsResponder {
    state_dir: PathBuf,
}

impl Default for WindowsResponder {
    fn default() -> Self {
        let pd = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Self { state_dir: pd.join("Sentinel") }
    }
}

impl WindowsResponder {
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    /// Default quarantine vault: `%ProgramData%\Sentinel\Quarantine`.
    pub fn default_vault(&self) -> PathBuf {
        self.state_dir.join("Quarantine")
    }

    fn backup_path(&self) -> PathBuf {
        self.state_dir.join("firewall-pre-isolation.wfw")
    }
}

fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("spawning {program}"))?;
    if !out.status.success() {
        bail!(
            "{program} {} failed ({}): {}{}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn netsh(args: &[&str]) -> Result<String> {
    let mut v = vec!["advfirewall"];
    v.extend_from_slice(args);
    run("netsh", &v)
}

/// Restrict a directory to SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544), no inheritance from parent.
fn lock_down(dir: &Path) -> Result<()> {
    let d = dir.to_string_lossy();
    run(
        "icacls",
        &[&d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
    )
    .map(|_| ())
}

impl Responder for WindowsResponder {
    fn kill_process(&self, pid: u32) -> Result<()> {
        if pid <= 4 || pid == std::process::id() {
            bail!("refusing to terminate protected pid {pid}");
        }
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, false, pid).with_context(|| format!("OpenProcess({pid})"))?;
            let res = TerminateProcess(h, 1);
            let _ = CloseHandle(h);
            res.with_context(|| format!("TerminateProcess({pid})"))?;
        }
        Ok(())
    }

    fn quarantine_file(&self, path: &Path, vault: &Path) -> Result<PathBuf> {
        let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        if !vault.exists() {
            std::fs::create_dir_all(vault).context("creating vault")?;
            lock_down(vault).context("restricting vault ACL")?;
        }
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let sha = hex::encode(Sha256::digest(&bytes));
        drop(bytes);
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let dest = vault.join(format!("{stamp}_{}.quarantine", &sha[..16]));

        // Same-volume rename is atomic; otherwise copy then delete.
        if std::fs::rename(path, &dest).is_err() {
            std::fs::copy(path, &dest).context("copy into vault")?;
            std::fs::remove_file(path).context("removing original (file may be in use; kill the owner first)")?;
        }
        let sidecar = serde_json::json!({
            "original_path": path.to_string_lossy(),
            "sha256": sha,
            "size": meta.len(),
            "quarantined_at": chrono::Utc::now().to_rfc3339(),
        });
        std::fs::write(dest.with_extension("json"), serde_json::to_vec_pretty(&sidecar)?)?;
        Ok(dest)
    }

    fn isolate_host(&self, allow: &[String]) -> Result<()> {
        std::fs::create_dir_all(&self.state_dir)?;

        // Resolve first: after the default policy flips, name resolution may no longer work.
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

        // 1. Back up current policy (used by release_host).
        let backup = self.backup_path();
        if !backup.exists() {
            netsh(&["export", &backup.to_string_lossy()])?;
        }
        // 2. Remove stale rules from an earlier isolation, then add allow rules BEFORE blocking.
        let _ = remove_rules();
        for (i, (ip, port)) in targets.iter().enumerate() {
            let name = format!("name={RULE_PREFIX} Allow {i}");
            let remote = format!("remoteip={ip}");
            let rport = format!("remoteport={port}");
            for dir in ["out", "in"] {
                let d = format!("dir={dir}");
                let (rip, rp) = if dir == "out" { (remote.as_str(), rport.as_str()) } else { (remote.as_str(), "") };
                let mut args = vec!["firewall", "add", "rule", &name, &d, "action=allow", "protocol=tcp", rip, "enable=yes", "profile=any"];
                if !rp.is_empty() {
                    args.push(rp);
                }
                netsh(&args)?;
            }
        }
        // DHCP so the host keeps its address; loopback is not filtered by Windows Firewall.
        netsh(&["firewall", "add", "rule", &format!("name={RULE_PREFIX} DHCP"), "dir=out", "action=allow", "protocol=udp", "localport=68", "remoteport=67", "profile=any"])?;
        // 3. Flip the default policy and make sure the firewall is on for all profiles.
        netsh(&["set", "allprofiles", "state", "on"])?;
        netsh(&["set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"])?;
        Ok(())
    }

    fn release_host(&self) -> Result<()> {
        let _ = remove_rules();
        let backup = self.backup_path();
        if backup.exists() {
            netsh(&["import", &backup.to_string_lossy()])?;
            let _ = std::fs::remove_file(&backup);
        } else {
            // Windows default: block inbound, allow outbound.
            netsh(&["set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])?;
        }
        Ok(())
    }
}

/// Delete the isolation rules by their exact names (`netsh` cannot delete by prefix, and parsing
/// `show rule` output is locale dependent). Allow rules are numbered; stop at the first gap.
fn remove_rules() -> Result<()> {
    let _ = netsh(&["firewall", "delete", "rule", &format!("name={RULE_PREFIX} DHCP")]);
    for i in 0..1024 {
        if netsh(&["firewall", "delete", "rule", &format!("name={RULE_PREFIX} Allow {i}")]).is_err() {
            break;
        }
    }
    Ok(())
}
