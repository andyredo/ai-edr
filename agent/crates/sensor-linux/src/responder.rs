//! Linux response actions: SIGKILL, quarantine vault, nftables isolation.
//! Isolation state persistence/re-apply at boot is handled generically by
//! `edr_core::response::ResponseExecutor` (nftables rules are not persistent).

use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context};
use edr_core::sensor::Responder;
use edr_core::util;

const NFT_TABLE: &str = "sentinel_isolation";
const QUARANTINE_MAX_HASH: u64 = 512 * 1024 * 1024;

#[derive(Default)]
pub struct LinuxResponder;

impl LinuxResponder {
    pub fn new() -> Self {
        LinuxResponder
    }
}

fn find_nft() -> Option<PathBuf> {
    ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"].iter().map(PathBuf::from).find(|p| p.exists())
}

/// Resolve `host:port` / `host` / `ip` entries. Entries without a port allow
/// every port on that address.
pub fn resolve_allowlist(allow: &[String]) -> Vec<(IpAddr, Option<u16>)> {
    let mut out = Vec::new();
    for entry in allow {
        let e = entry.trim().trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
        if e.is_empty() {
            continue;
        }
        if let Ok(ip) = e.trim_matches(['[', ']']).parse::<IpAddr>() {
            out.push((ip, None));
            continue;
        }
        if let Ok(sa) = e.parse::<SocketAddr>() {
            out.push((sa.ip(), Some(sa.port())));
            continue;
        }
        let has_port = e.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok());
        let lookup = if has_port { e.to_string() } else { format!("{e}:0") };
        if let Ok(addrs) = lookup.to_socket_addrs() {
            for a in addrs {
                out.push((a.ip(), if has_port { Some(a.port()) } else { None }));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// nftables ruleset: drop everything except loopback, DHCP/ND (keep the
/// link up) and the allow-listed endpoints. A drop verdict in any base
/// chain is final, so other tables cannot re-open traffic.
pub fn isolation_ruleset(allow: &[(IpAddr, Option<u16>)]) -> String {
    let mut inp = String::new();
    let mut out = String::new();
    for (ip, port) in allow {
        let fam = if ip.is_ipv4() { "ip" } else { "ip6" };
        match port {
            Some(p) => {
                out.push_str(&format!("    {fam} daddr {ip} tcp dport {p} accept\n"));
                inp.push_str(&format!("    {fam} saddr {ip} tcp sport {p} accept\n"));
            }
            None => {
                out.push_str(&format!("    {fam} daddr {ip} accept\n"));
                inp.push_str(&format!("    {fam} saddr {ip} accept\n"));
            }
        }
    }
    format!(
        "table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n  chain input {{\n    type filter hook input priority -200; policy drop;\n    iif \"lo\" accept\n    udp sport 67 udp dport 68 accept\n    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept\n{inp}  }}\n  chain output {{\n    type filter hook output priority -200; policy drop;\n    oif \"lo\" accept\n    udp sport 68 udp dport 67 accept\n    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept\n{out}  }}\n  chain forward {{\n    type filter hook forward priority -200; policy drop;\n  }}\n}}\n"
    )
}

fn run_nft(script: &str) -> anyhow::Result<()> {
    let nft = find_nft().context("nft binary not found")?;
    let mut child = Command::new(nft).arg("-f").arg("-").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().context("spawn nft")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("nft failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

impl Responder for LinuxResponder {
    fn kill_process(&self, pid: u32) -> anyhow::Result<()> {
        if pid <= 1 || pid > i32::MAX as u32 {
            bail!("refusing to signal pid {pid}");
        }
        // SAFETY: kill(2) with a positive pid only signals that process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            bail!("kill({pid}): {e}");
        }
        Ok(())
    }

    fn quarantine_file(&self, path: &Path, vault: &Path) -> anyhow::Result<PathBuf> {
        let meta = std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if !meta.file_type().is_file() {
            bail!("{} is not a regular file", path.display());
        }
        std::fs::create_dir_all(vault)?;
        std::fs::set_permissions(vault, std::fs::Permissions::from_mode(0o700))?;
        let sha = util::sha256_file(path, QUARANTINE_MAX_HASH).unwrap_or_default();
        let stem = if sha.is_empty() { util::new_id() } else { format!("{sha}-{}", util::unix_secs()) };
        let dest = vault.join(format!("{stem}.quarantine"));

        if std::fs::rename(path, &dest).is_err() {
            // Cross-device: copy, fsync, then remove the original.
            std::fs::copy(path, &dest).with_context(|| format!("copy {} to vault", path.display()))?;
            std::fs::File::open(&dest)?.sync_all()?;
            std::fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
        }
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o000))?;

        let sidecar = serde_json::json!({
            "original_path": path.display().to_string(),
            "vault_path": dest.display().to_string(),
            "sha256": sha,
            "size": meta.len(),
            "mode": format!("{:o}", meta.mode() & 0o7777),
            "uid": meta.uid(),
            "gid": meta.gid(),
            "mtime": meta.mtime(),
            "quarantined_at": util::now_rfc3339(),
        });
        let mut side = dest.clone().into_os_string();
        side.push(".json");
        write_private(Path::new(&side), sidecar.to_string().as_bytes())?;
        Ok(dest)
    }

    // TODO(phase 2): replace nftables with a cgroup-v2 + eBPF
    // (cgroup_skb / cgroup/connect4,6) program that `nft flush ruleset`
    // cannot remove and that also covers container network namespaces.
    fn isolate_host(&self, allow: &[String]) -> anyhow::Result<()> {
        let resolved = resolve_allowlist(allow);
        if resolved.is_empty() {
            bail!("refusing to isolate: no allow-listed server endpoint resolved (host would be unmanageable)");
        }
        run_nft(&isolation_ruleset(&resolved))
    }

    fn release_host(&self) -> anyhow::Result<()> {
        run_nft(&format!("table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_ruleset() {
        let r = resolve_allowlist(&["10.0.0.5:8443".into(), "[2001:db8::1]:443".into(), "192.0.2.1".into(), "".into(), "https://127.0.0.1:9000/".into()]);
        assert!(r.contains(&("10.0.0.5".parse().unwrap(), Some(8443))));
        assert!(r.contains(&("2001:db8::1".parse().unwrap(), Some(443))));
        assert!(r.contains(&("192.0.2.1".parse().unwrap(), None)));
        assert!(r.contains(&("127.0.0.1".parse().unwrap(), Some(9000))));
        let rs = isolation_ruleset(&r);
        assert!(rs.contains("ip daddr 10.0.0.5 tcp dport 8443 accept"));
        assert!(rs.contains("ip6 saddr 2001:db8::1 tcp sport 443 accept"));
        assert!(rs.contains("policy drop"));
    }

    #[test]
    fn quarantine_moves_locks_and_writes_sidecar() {
        let base = std::env::temp_dir().join(format!("edr-quar-{}-{}", std::process::id(), util::now_ns()));
        std::fs::create_dir_all(&base).unwrap();
        let f = base.join("evil.bin");
        std::fs::write(&f, b"MZ evil").unwrap();
        let vault = base.join("vault");
        let r = LinuxResponder::new();
        let dest = r.quarantine_file(&f, &vault).unwrap();
        assert!(!f.exists());
        assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0);
        assert_eq!(std::fs::metadata(&vault).unwrap().permissions().mode() & 0o777, 0o700);
        let side: serde_json::Value = serde_json::from_slice(&std::fs::read(format!("{}.json", dest.display())).unwrap()).unwrap();
        assert_eq!(side["original_path"], f.display().to_string());
        assert_eq!(side["sha256"], util::sha256_hex(b"MZ evil"));
        assert!(r.quarantine_file(&base, &vault).is_err());
        assert!(r.kill_process(1).is_err());
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).ok();
        std::fs::remove_dir_all(&base).ok();
    }
}
