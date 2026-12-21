//! Sentinel endpoint agent.
//!
//! ```text
//! sentinel [run] [--config PATH] [--foreground]
//! sentinel enroll --server URL --token TOKEN [--ca CA.pem] [--config PATH]
//! sentinel scan-file PATH [--rules DIR] [--config PATH]
//! sentinel test-rules RULES_DIR EVENTS.ndjson
//! sentinel native-host [--socket PATH]      (started by the browser)
//! sentinel service                          (Windows SCM entry point)
//! sentinel version
//! ```
//!
//! `run` is silent: it logs only to the size-capped rotating log file
//! (`--foreground` mirrors the log to stderr for debugging).

mod agent;
mod browser;
mod config;
mod enroll;
mod offline;
mod platform;
#[cfg(windows)]
mod service_windows;
mod sysinfo;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use config::Config;

pub(crate) static STOP: AtomicBool = AtomicBool::new(false);

const USAGE: &str = "usage:
  sentinel [run] [--config PATH] [--foreground]
  sentinel enroll --server URL --token TOKEN [--ca CA.pem] [--config PATH]
  sentinel scan-file PATH [--rules DIR] [--config PATH]
  sentinel test-rules RULES_DIR EVENTS.ndjson
  sentinel native-host [--socket PATH]
  sentinel version";

/// Write a file readable only by the owner (0600 on unix).
pub(crate) fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

pub(crate) fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

struct Args {
    cmd: String,
    positional: Vec<String>,
    flags: std::collections::HashMap<String, String>,
    switches: Vec<String>,
}

fn parse_args(raw: &[String]) -> Result<Args, String> {
    const WITH_VALUE: &[&str] = &["--config", "--server", "--token", "--ca", "--rules", "--socket"];
    let mut a = Args { cmd: String::new(), positional: Vec::new(), flags: Default::default(), switches: Vec::new() };
    let mut it = raw.iter();
    while let Some(x) = it.next() {
        if WITH_VALUE.contains(&x.as_str()) {
            let v = it.next().ok_or_else(|| format!("{x} needs a value"))?;
            a.flags.insert(x.clone(), v.clone());
        } else if let Some((k, v)) = x.split_once('=').filter(|(k, _)| WITH_VALUE.contains(k)) {
            a.flags.insert(k.to_string(), v.to_string());
        } else if x.starts_with("--") {
            a.switches.push(x.clone());
        } else if a.cmd.is_empty() {
            a.cmd = x.clone();
        } else {
            a.positional.push(x.clone());
        }
    }
    if a.cmd.is_empty() {
        a.cmd = "run".into();
    }
    Ok(a)
}

/// Browsers start the host with the caller origin (Chrome/Edge) or the
/// manifest path + extension id (Firefox) and cannot pass our subcommand.
fn is_browser_invocation(raw: &[String]) -> bool {
    raw.iter().any(|a| a.starts_with("chrome-extension://") || a.starts_with("moz-extension://") || a == "sentinel-browser@sentinel.local")
}

#[cfg(unix)]
fn install_signal_handlers() {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, Ordering::SeqCst);
    }
    // SAFETY: the handler only performs an atomic store (async-signal-safe).
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

/// Bridge the static stop flag into an Arc the worker threads share.
pub(crate) fn stop_flag() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let f = flag.clone();
    let _ = std::thread::Builder::new().name("stop-watch".into()).spawn(move || {
        while !STOP.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        f.store(true, Ordering::SeqCst);
    });
    flag
}

fn config_path(a: &Args) -> PathBuf {
    a.flags.get("--config").map(PathBuf::from).unwrap_or_else(config::default_config_path)
}

/// Service/daemon entry: logger first, then the agent. Silent on console.
pub(crate) fn run_service(cfg_path: &Path, foreground: bool) -> i32 {
    let cfg = match Config::load(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            if foreground {
                eprintln!("config: {e:#}");
            }
            return 78; // EX_CONFIG
        }
    };
    let level = cfg.log_level.parse().unwrap_or(log::LevelFilter::Info);
    if let Err(e) = edr_core::logger::FileLogger::init(Path::new(&cfg.log_file), cfg.log_max_bytes, cfg.log_keep, level, foreground) {
        if foreground {
            eprintln!("log file {}: {e:#}", cfg.log_file);
        }
        return 73; // EX_CANTCREAT
    }
    if let Err(e) = ensure_private_dir(&cfg.data()) {
        log::error!("data dir {}: {e}", cfg.data_dir);
        return 73;
    }
    match agent::run(cfg, stop_flag()) {
        Ok(()) => 0,
        Err(e) => {
            log::error!("fatal: {e:#}");
            1
        }
    }
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    install_signal_handlers();

    if is_browser_invocation(&raw) {
        std::process::exit(browser::run_native_host(&native_endpoint(None)));
    }
    let a = match parse_args(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            std::process::exit(64);
        }
    };
    let code = match a.cmd.as_str() {
        "run" => run_service(&config_path(&a), a.switches.iter().any(|s| s == "--foreground")),
        #[cfg(windows)]
        "service" => service_windows::run(config_path(&a)),
        "enroll" => {
            let (Some(server), Some(token)) = (a.flags.get("--server"), a.flags.get("--token")) else {
                eprintln!("enroll needs --server and --token\n{USAGE}");
                std::process::exit(64);
            };
            match enroll::enroll(&config_path(&a), server, token, a.flags.get("--ca").map(String::as_str)) {
                Ok(id) => {
                    println!("enrolled: agent_id={id}");
                    0
                }
                Err(e) => {
                    eprintln!("enrollment failed: {e:#}");
                    1
                }
            }
        }
        "scan-file" => {
            let Some(p) = a.positional.first() else {
                eprintln!("scan-file needs a PATH\n{USAGE}");
                std::process::exit(64);
            };
            let cfg = Config::load(&config_path(&a)).unwrap_or_default();
            match offline::scan_file(&cfg, Path::new(p), a.flags.get("--rules").map(Path::new)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("scan-file: {e:#}");
                    2
                }
            }
        }
        "test-rules" => {
            let (Some(dir), Some(ev)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("test-rules needs RULES_DIR and EVENTS.ndjson\n{USAGE}");
                std::process::exit(64);
            };
            match offline::test_rules(Path::new(dir), Path::new(ev)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("test-rules: {e:#}");
                    2
                }
            }
        }
        "native-host" => browser::run_native_host(&native_endpoint(a.flags.get("--socket").map(String::as_str))),
        "version" | "--version" => {
            println!("sentinel {}", edr_core::AGENT_VERSION);
            0
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            0
        }
        other => {
            eprintln!("unknown command '{other}'\n{USAGE}");
            64
        }
    };
    std::process::exit(code);
}

/// The host runs as the browser user and usually cannot read the (root
/// owned) config, so it falls back to the platform default endpoint.
fn native_endpoint(flag: Option<&str>) -> String {
    if let Some(f) = flag {
        return f.to_string();
    }
    Config::load(&config::default_config_path())
        .ok()
        .map(|c| c.browser_socket)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(config::default_browser_endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn args() {
        let a = parse_args(&v(&[])).unwrap();
        assert_eq!(a.cmd, "run");
        let a = parse_args(&v(&["enroll", "--server", "https://x", "--token=t"])).unwrap();
        assert_eq!(a.cmd, "enroll");
        assert_eq!(a.flags["--server"], "https://x");
        assert_eq!(a.flags["--token"], "t");
        let a = parse_args(&v(&["test-rules", "dir", "ev.ndjson"])).unwrap();
        assert_eq!(a.positional, v(&["dir", "ev.ndjson"]));
        assert!(parse_args(&v(&["enroll", "--server"])).is_err());
        assert!(is_browser_invocation(&v(&["chrome-extension://abc/"])));
        assert!(is_browser_invocation(&v(&["/path/com.sentinel.browser.json", "sentinel-browser@sentinel.local"])));
        assert!(!is_browser_invocation(&v(&["run"])));
    }
}
