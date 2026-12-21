//! Network telemetry by polling /proc/net/tcp{,6} for new established
//! connections, attributed to processes through /proc/*/fd socket inodes.
//! Best effort: short-lived connections between polls are missed (the eBPF
//! sensor in phase 2 closes that gap).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::Sender;
use edr_core::event::{Activity, Event, EventClass, Network, Process};

const POLL: Duration = Duration::from_secs(2);
const MAX_TRACKED: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Conn {
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub inode: u64,
}

pub struct TcpTable {
    pub established: Vec<Conn>,
    pub listening_ports: HashSet<u16>,
}

fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(u32::from_str_radix(ip, 16).ok()?.to_ne_bytes())),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok()?;
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
            }
            let v6 = Ipv6Addr::from(b);
            match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            }
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Parse the text of /proc/net/tcp or tcp6 into `out`.
pub fn parse_tcp(text: &str, out: &mut TcpTable) {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Some(local), Some(remote)) = (parse_addr(f[1]), parse_addr(f[2])) else { continue };
        match f[3] {
            "0A" => {
                out.listening_ports.insert(local.1);
            }
            "01" => {
                let inode = f[9].parse().unwrap_or(0);
                if inode != 0 {
                    out.established.push(Conn { local, remote, inode });
                }
            }
            _ => {}
        }
    }
}

fn read_tables() -> TcpTable {
    let mut t = TcpTable { established: Vec::new(), listening_ports: HashSet::new() };
    for p in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            parse_tcp(&s, &mut t);
        }
    }
    t
}

/// Map wanted socket inodes to pids by scanning /proc/*/fd; stops early once
/// all are found.
fn inode_owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut found = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return found };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(ino) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')).and_then(|n| n.parse::<u64>().ok()) {
                    if wanted.contains(&ino) {
                        found.entry(ino).or_insert(pid);
                    }
                }
            }
        }
        if found.len() == wanted.len() {
            break;
        }
    }
    found
}

pub fn connection_event(c: &Conn, inbound: bool, pid: Option<u32>) -> Event {
    let mut e = Event::new(EventClass::NetworkActivity, if inbound { Activity::Accept } else { Activity::Connect });
    e.os = "linux".into();
    let (src, dst) = if inbound { (c.remote, c.local) } else { (c.local, c.remote) };
    e.network = Some(Network {
        direction: if inbound { "inbound" } else { "outbound" }.into(),
        protocol: "tcp".into(),
        src_ip: src.0.to_string(),
        src_port: src.1,
        dst_ip: dst.0.to_string(),
        dst_port: dst.1,
        hostname: String::new(),
    });
    if let Some(pid) = pid {
        e.process = Some(Process { pid, ..Default::default() });
    }
    e
}

pub fn start(tx: Sender<Event>, stop: Arc<AtomicBool>, dropped: Arc<AtomicU64>) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("sensor-net".into()).spawn(move || {
        let self_pid = std::process::id();
        // Baseline: connections that exist at start are not reported.
        let mut known: HashSet<Conn> = read_tables().established.into_iter().collect();
        while !stop.load(Ordering::Relaxed) {
            let end = Instant::now() + POLL;
            while Instant::now() < end && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }
            let t = read_tables();
            let current: HashSet<Conn> = t.established.iter().cloned().collect();
            let new: Vec<&Conn> = t
                .established
                .iter()
                .filter(|c| !known.contains(*c) && !(c.local.0.is_loopback() && c.remote.0.is_loopback()))
                .collect();
            if !new.is_empty() {
                let wanted: HashSet<u64> = new.iter().map(|c| c.inode).collect();
                let owners = inode_owners(&wanted);
                for c in new {
                    let pid = owners.get(&c.inode).copied();
                    if pid == Some(self_pid) {
                        continue;
                    }
                    let inbound = t.listening_ports.contains(&c.local.1);
                    if tx.try_send(connection_event(c, inbound, pid)).is_err() {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            known = current;
            if known.len() > MAX_TRACKED {
                known.clear();
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1000 1 0000000000000000 100 0 0 10 0\n\
   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 2000 1 0000000000000000 20 4 30 10 -1\n\
   2: 0A00000A:D6D8 0871A8C0:115C 01 00000000:00000000 00:00000000 00000000  1000        0 3000 1 0000000000000000 20 4 30 10 -1\n\
   3: 0A00000A:0016 0871A8C0:E000 06 00000000:00000000 00:00000000 00000000     0        0 0 1\n";
        let v6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0000000000000000FFFF00000A00000A:0016 0000000000000000FFFF00000871A8C0:E001 01 00000000:00000000 00:00000000 00000000     0        0 4000 1\n\
   1: 00000000000000000000000001000000:0050 B80D0120000000000000000001000000:9000 01 00000000:00000000 00:00000000 00000000     0        0 5000 1\n";
        let mut t = TcpTable { established: Vec::new(), listening_ports: HashSet::new() };
        parse_tcp(v4, &mut t);
        parse_tcp(v6, &mut t);
        assert!(t.listening_ports.contains(&22));
        assert_eq!(t.established.len(), 4);
        let c = &t.established[1];
        assert_eq!(c.local, ("10.0.0.10".parse().unwrap(), 55000));
        assert_eq!(c.remote, ("192.168.113.8".parse().unwrap(), 4444));
        // v4-mapped v6 becomes plain v4.
        assert_eq!(t.established[2].remote.0, "192.168.113.8".parse::<IpAddr>().unwrap());
        assert_eq!(t.established[3].local.0, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(t.established[3].remote.0, "2001:db8::1".parse::<IpAddr>().unwrap());

        let e = connection_event(c, false, Some(7));
        let n = e.network.unwrap();
        assert_eq!((n.dst_ip.as_str(), n.dst_port, n.direction.as_str()), ("192.168.113.8", 4444, "outbound"));
        let e = connection_event(&t.established[2], true, None);
        assert_eq!(e.network.unwrap().src_ip, "192.168.113.8");
        assert_eq!(e.activity, Activity::Accept);
    }
}
