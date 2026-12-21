//! Standard mode: telemetry without the Endpoint Security entitlement. A root launchd daemon
//! combines polling, kqueue, process accounting, FSEvents, libproc socket enumeration, the unified
//! log and periodic scanners. Coverage and latency are weaker than ES (see docs/macos-sensor.md):
//! short-lived processes can be missed, file events have no pid, and nothing can be blocked
//! before execution.

mod fsev;
mod procs;
mod scan;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use serde_json::{json, Value};

use crate::common::rfc3339_from_unix_ns;
use crate::filter;
use crate::out::Out;
use crate::parse::{domain_of, parse_quarantine_xattr};
use crate::sensor::{capture_script_json, shell_quote, MacSensorConfig};

#[derive(Clone, Debug, Default)]
pub(crate) struct Snap {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub start_ns: i128,
    pub path: String,
    pub args: Vec<String>,
    pub cwd: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct QEvent {
    pub data_url: String,
    pub origin_url: String,
    pub agent: String,
}

pub(crate) struct Ctx {
    pub out: Out,
    pub cfg: MacSensorConfig,
    pub stop: Arc<AtomicBool>,
    pub prevent: Arc<AtomicBool>,
    pub netext_connected: Arc<AtomicBool>,
    pub procs: Mutex<HashMap<i32, Snap>>,
    /// (comm truncated to 10, uid, start seconds) of launches seen by polling, to dedupe accounting records.
    pub recent: Mutex<VecDeque<(String, u32, i64)>>,
    pub users: Mutex<HashMap<u32, String>>,
    pub quarantine: RwLock<HashMap<String, QEvent>>,
    pub scan_now: AtomicBool,
    pub decoy_armed_at: AtomicI64,
    pub log_pid: AtomicI32,
}

impl Ctx {
    pub fn user(&self, uid: u32) -> String {
        if let Some(u) = self.users.lock().unwrap().get(&uid) {
            return u.clone();
        }
        let name = unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut buf = vec![0 as libc::c_char; 1024];
            let mut res: *mut libc::passwd = std::ptr::null_mut();
            if libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut res) == 0 && !res.is_null() {
                std::ffi::CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned()
            } else {
                uid.to_string()
            }
        };
        let mut u = self.users.lock().unwrap();
        if u.len() > 1024 {
            u.clear();
        }
        u.insert(uid, name.clone());
        name
    }

    pub fn proc_json(&self, s: &Snap) -> Value {
        let cmd = s.args.iter().map(|a| shell_quote(a)).collect::<Vec<_>>().join(" ");
        json!({
            "pid": s.pid, "ppid": s.ppid,
            "name": s.path.rsplit('/').next().unwrap_or(""),
            "path": s.path,
            "cmd_line": if cmd.is_empty() { s.path.clone() } else { cmd },
            "cwd": s.cwd,
            "user": self.user(s.uid),
            "start_time": rfc3339_from_unix_ns(s.start_ns),
        })
    }

    /// Download origin of `path` via its `com.apple.quarantine` xattr and the LSQuarantine DB cache.
    pub fn origin_of(&self, path: &str) -> Option<QEvent> {
        let c = std::ffi::CString::new(path).ok()?;
        let name = std::ffi::CString::new("com.apple.quarantine").ok()?;
        let mut buf = [0u8; 512];
        let n = unsafe { libc::getxattr(c.as_ptr(), name.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0, 0) };
        if n <= 0 {
            return None;
        }
        let (agent, uuid) = parse_quarantine_xattr(&String::from_utf8_lossy(&buf[..n as usize]))?;
        let cached = self.quarantine.read().unwrap().get(&uuid).cloned().filter(|q| !(q.data_url.is_empty() && q.origin_url.is_empty()));
        // A download newer than the last scan is not cached yet: look it up live.
        let mut q = cached.or_else(|| scan::quarantine_lookup(self, &uuid)).unwrap_or_default();
        if q.agent.is_empty() {
            q.agent = agent;
        }
        Some(q)
    }

    /// Emit a process launch. `best_effort` marks launches reconstructed from accounting.
    pub fn emit_launch(&self, s: &Snap, exec: bool) {
        let mut pj = self.proc_json(s);
        let mut origin_path = s.path.clone();
        if self.cfg.script_capture {
            if let Some(script) = capture_script_json(&s.path, &s.args, Some(&s.cwd).filter(|c| !c.is_empty()).map(|c| c.as_str()), self.cfg.excerpt_bytes) {
                if let Some(p) = script.get("path").and_then(|p| p.as_str()).filter(|p| !p.is_empty()) {
                    origin_path = p.to_string();
                }
                pj["script"] = script;
            }
        }
        // Optional additive field `process.download_origin` (not in the core schema yet).
        let origin = self.origin_of(&origin_path).or_else(|| if origin_path != s.path { self.origin_of(&s.path) } else { None });
        if let Some(o) = &origin {
            pj["download_origin"] = json!({ "url": o.data_url, "origin_url": o.origin_url, "agent": o.agent, "domain": domain_of(&o.data_url) });
        }
        let parent = self.procs.lock().unwrap().get(&s.ppid).map(|p| self.proc_json(p));
        self.out.emit("process_activity", "launch", 0, None, Some(pj.clone()), parent, vec![]);
        if let Some(o) = origin {
            // Supplemental event so rules can match "executed a file downloaded from <url>" today.
            let url = if o.data_url.is_empty() { o.origin_url.clone() } else { o.data_url.clone() };
            self.out.emit(
                "browser_activity",
                "execute",
                0,
                None,
                Some(pj),
                None,
                vec![
                    ("browser", json!({ "browser": o.agent, "url": url, "domain": domain_of(&url), "extension_id": "", "extension_name": "", "permissions": [] })),
                    ("file", json!({ "path": origin_path, "target_path": "", "sha256": "", "size": 0 })),
                ],
            );
        }
        let _ = exec;
    }

    pub fn homes(&self) -> Vec<(String, u32, u32)> {
        use std::os::unix::fs::MetadataExt;
        let mut v = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/Users") {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || name == "Shared" {
                    continue;
                }
                if let Ok(m) = e.metadata() {
                    if m.is_dir() {
                        v.push((e.path().to_string_lossy().into_owned(), m.uid(), m.gid()));
                    }
                }
            }
        }
        v
    }
}

pub(crate) struct StandardSensor {
    ctx: Arc<Ctx>,
    threads: Vec<JoinHandle<()>>,
}

impl StandardSensor {
    pub fn start(out: Out, cfg: MacSensorConfig, stop: Arc<AtomicBool>, prevent: Arc<AtomicBool>, netext_connected: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let ctx = Arc::new(Ctx {
            out,
            cfg,
            stop,
            prevent,
            netext_connected,
            procs: Mutex::new(HashMap::new()),
            recent: Mutex::new(VecDeque::new()),
            users: Mutex::new(HashMap::new()),
            quarantine: RwLock::new(HashMap::new()),
            scan_now: AtomicBool::new(false),
            decoy_armed_at: AtomicI64::new(i64::MAX),
            log_pid: AtomicI32::new(0),
        });
        let mut threads = Vec::new();
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| std::thread::Builder::new().name(name.into()).spawn(f);

        let c = ctx.clone();
        threads.push(spawn("sentinel-std-proc", Box::new(move || procs::run_proc_loop(c)))?);
        let c = ctx.clone();
        threads.push(spawn("sentinel-std-acct", Box::new(move || procs::run_acct_loop(c)))?);
        let c = ctx.clone();
        threads.push(spawn("sentinel-std-net", Box::new(move || procs::run_net_loop(c)))?);
        let c = ctx.clone();
        threads.push(spawn("sentinel-std-ulog", Box::new(move || scan::run_ulog_loop(c)))?);
        let c = ctx.clone();
        threads.push(spawn("sentinel-std-scan", Box::new(move || scan::run_scan_loop(c)))?);
        let c = ctx.clone();
        threads.push(spawn("sentinel-std-fs", Box::new(move || fsev::run_fs(c)))?);
        Ok(Self { ctx, threads })
    }

    pub fn stop(&mut self) {
        self.ctx.stop.store(true, Ordering::Relaxed);
        let pid = self.ctx.log_pid.load(Ordering::Relaxed);
        if pid > 1 {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[allow(unused)]
fn _uses() {
    let _ = filter::file_interesting("");
}
