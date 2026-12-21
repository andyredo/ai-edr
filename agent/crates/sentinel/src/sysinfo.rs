//! Host facts and the agent's own resource usage.

#[cfg(target_os = "linux")]
pub const OS: &str = "linux";
#[cfg(target_os = "macos")]
pub const OS: &str = "macos";
#[cfg(windows)]
pub const OS: &str = "windows";
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub const OS: &str = "unknown";

#[cfg(unix)]
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid for buf.len() bytes; gethostname NUL-terminates
    // or truncates, and we stop at the first NUL.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

#[cfg(not(unix))]
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

pub fn os_version() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/etc/os-release") {
            if let Some(v) = s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")) {
                return v.trim_matches('"').to_string();
            }
        }
        std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// CPU% since the previous sample and current RSS of this process.
pub struct SelfUsage {
    last: Option<(std::time::Instant, f64)>,
}

impl SelfUsage {
    pub fn sampler() -> impl FnMut() -> (f64, u64) + Send {
        let mut s = SelfUsage { last: None };
        move || s.sample()
    }

    fn sample(&mut self) -> (f64, u64) {
        let now = std::time::Instant::now();
        let cpu = cpu_seconds();
        let pct = match self.last {
            Some((t, c)) if now > t => ((cpu - c) / now.duration_since(t).as_secs_f64() * 100.0).max(0.0),
            _ => 0.0,
        };
        self.last = Some((now, cpu));
        ((pct * 10.0).round() / 10.0, rss_bytes())
    }
}

#[cfg(unix)]
fn cpu_seconds() -> f64 {
    // SAFETY: zeroed rusage is valid output storage.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return 0.0;
    }
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

#[cfg(not(unix))]
fn cpu_seconds() -> f64 {
    0.0
}

#[cfg(target_os = "linux")]
fn rss_bytes() -> u64 {
    let pages: u64 = std::fs::read_to_string("/proc/self/statm").ok().and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse().ok())).unwrap_or(0);
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages * page.max(4096) as u64
}

#[cfg(target_os = "macos")]
fn rss_bytes() -> u64 {
    // ru_maxrss is bytes on macOS (peak, good enough for a heartbeat).
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return 0;
    }
    ru.ru_maxrss as u64
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rss_bytes() -> u64 {
    0
}
