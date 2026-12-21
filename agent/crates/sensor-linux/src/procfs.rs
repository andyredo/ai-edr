//! `/proc` readers used to enrich kernel notifications.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use edr_core::event::{Activity, Event, EventClass, Process};
use edr_core::util;

const MAX_CMDLINE: usize = 32 * 1024;
const MAX_ARGS: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: String,
    pub argv: Vec<String>,
    pub cmd_line: String,
    pub cwd: String,
    pub euid: u32,
    pub start_ns: u64,
}

fn clk_tck() -> u64 {
    static T: OnceLock<u64> = OnceLock::new();
    *T.get_or_init(|| {
        // SAFETY: sysconf has no preconditions.
        let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if v > 0 {
            v as u64
        } else {
            100
        }
    })
}

/// Boot time in ns since the epoch (`btime` from /proc/stat).
pub fn boot_ns() -> u64 {
    static B: OnceLock<u64> = OnceLock::new();
    *B.get_or_init(|| {
        fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse::<u64>().ok())))
            .map_or(0, |secs| secs * 1_000_000_000)
    })
}

/// Parse `/proc/<pid>/stat` -> (comm, ppid, start_ns).
pub fn parse_stat(stat: &str) -> Option<(String, u32, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    // rest[0] = state (field 3), so field N is rest[N - 3].
    let ppid = rest.get(1)?.parse().ok()?;
    let ticks: u64 = rest.get(19)?.parse().ok()?;
    let start_ns = boot_ns() + ((ticks as u128 * 1_000_000_000u128) / clk_tck() as u128) as u64;
    Some((comm, ppid, start_ns))
}

pub fn start_ns(pid: u32) -> Option<u64> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&s).map(|(_, _, ns)| ns)
}

/// Read everything we know about a pid. `None` if it is gone already.
pub fn read_proc(pid: u32) -> Option<ProcInfo> {
    let base = format!("/proc/{pid}");
    let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
    let (comm, ppid, start_ns) = parse_stat(&stat)?;
    let mut info = ProcInfo { pid, ppid, name: comm, start_ns, ..Default::default() };
    if let Ok(exe) = fs::read_link(format!("{base}/exe")) {
        let mut p = exe.to_string_lossy().into_owned();
        if let Some(stripped) = p.strip_suffix(" (deleted)") {
            p = stripped.to_string();
        }
        info.path = p;
    }
    if let Ok(raw) = fs::read(format!("{base}/cmdline")) {
        let raw = &raw[..raw.len().min(MAX_CMDLINE)];
        info.argv = raw
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .take(MAX_ARGS)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        info.cmd_line = info.argv.join(" ");
    }
    if let Ok(cwd) = fs::read_link(format!("{base}/cwd")) {
        info.cwd = cwd.to_string_lossy().into_owned();
    }
    if let Ok(status) = fs::read_to_string(format!("{base}/status")) {
        for l in status.lines() {
            if let Some(v) = l.strip_prefix("Uid:") {
                // real, effective, saved, fs: report the effective uid.
                info.euid = v.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
            }
        }
    }
    if !info.path.is_empty() {
        info.name = util::basename(&info.path).to_string();
    }
    Some(info)
}

/// Kernel threads have no executable and are children of kthreadd (pid 2).
pub fn is_kernel_thread(info: &ProcInfo) -> bool {
    info.pid == 2 || info.ppid == 2 || (info.path.is_empty() && info.argv.is_empty())
}

pub fn list_pids() -> Vec<u32> {
    let Ok(rd) = fs::read_dir("/proc") else { return Vec::new() };
    rd.filter_map(|e| e.ok()).filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok())).collect()
}

/// uid -> user name from /etc/passwd, refreshed on miss at most once a minute.
pub struct UserCache {
    map: HashMap<u32, String>,
    loaded: Option<Instant>,
}

impl Default for UserCache {
    fn default() -> Self {
        Self::new()
    }
}

impl UserCache {
    pub fn new() -> Self {
        UserCache { map: HashMap::new(), loaded: None }
    }

    fn load(&mut self) {
        self.loaded = Some(Instant::now());
        if let Ok(s) = fs::read_to_string("/etc/passwd") {
            self.map.clear();
            for l in s.lines().take(100_000) {
                let mut it = l.split(':');
                if let (Some(name), _, Some(uid)) = (it.next(), it.next(), it.next()) {
                    if let Ok(u) = uid.parse() {
                        self.map.insert(u, name.to_string());
                    }
                }
            }
        }
    }

    pub fn name(&mut self, uid: u32) -> String {
        if let Some(n) = self.map.get(&uid) {
            return n.clone();
        }
        if self.loaded.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            self.load();
            if let Some(n) = self.map.get(&uid) {
                return n.clone();
            }
        }
        uid.to_string()
    }
}

pub fn process_from(info: &ProcInfo, users: &mut UserCache) -> Process {
    Process {
        pid: info.pid,
        ppid: info.ppid,
        name: info.name.clone(),
        path: info.path.clone(),
        cmd_line: info.cmd_line.clone(),
        cwd: info.cwd.clone(),
        user: users.name(info.euid),
        start_ns: info.start_ns,
        start_time: util::ns_to_rfc3339(info.start_ns),
        argv: info.argv.clone(),
        ..Default::default()
    }
}

pub fn launch_event(info: &ProcInfo, users: &mut UserCache) -> Event {
    let mut e = Event::new(EventClass::ProcessActivity, Activity::Launch);
    e.os = "linux".into();
    e.process = Some(process_from(info, users));
    e
}

pub fn exit_event(pid: u32, start_ns: u64) -> Event {
    let mut e = Event::new(EventClass::ProcessActivity, Activity::Terminate);
    e.os = "linux".into();
    e.process = Some(Process { pid, start_ns, start_time: util::ns_to_rfc3339(start_ns), ..Default::default() });
    e
}

pub fn exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_spaces_and_parens_in_comm() {
        let s = "1234 (my (weird) prog) S 99 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 5000 1000 100";
        let (comm, ppid, ns) = parse_stat(s).unwrap();
        assert_eq!(comm, "my (weird) prog");
        assert_eq!(ppid, 99);
        assert_eq!(ns, boot_ns() + 5000 * 1_000_000_000 / clk_tck());
    }

    #[test]
    fn reads_self() {
        let me = read_proc(std::process::id()).unwrap();
        assert!(!me.path.is_empty());
        assert!(!me.argv.is_empty());
        assert!(me.start_ns > boot_ns());
        assert_eq!(start_ns(me.pid), Some(me.start_ns));
        assert!(!is_kernel_thread(&me));
        assert!(list_pids().contains(&me.pid));
        let mut u = UserCache::new();
        let p = process_from(&me, &mut u);
        assert!(!p.user.is_empty());
    }
}
