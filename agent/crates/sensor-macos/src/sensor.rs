use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::io::Read;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use block2::RcBlock;
use crossbeam_channel::{bounded, Receiver, Sender};
use edr_core::event::Event;
use edr_core::sensor::Sensor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::blocklist::{BlockLists, ExecTarget};
use crate::common::{self, file_name, process_uid, rfc3339_from_unix_ns, truncate_utf8, Base};
use crate::ffi::*;
use crate::filter::{self, ScriptSource};
use crate::netext::NetExtHub;
use crate::out::Out;
use crate::proctable::{ProcInfo, ProcTable};
use crate::standard::StandardSensor;

#[derive(Clone, Debug)]
pub struct MacSensorConfig {
    pub agent_id: String,
    pub hostname: String,
    /// Subscribe to AUTH_EXEC and enforce `BlockLists` (policy mode `prevent`). Can be toggled at
    /// runtime with `MacSensor::set_prevent`.
    pub prevent: bool,
    pub excerpt_bytes: usize,
    pub script_capture: bool,
    /// NOTIFY_WRITE (noisy, deduplicated per pid+path); CLOSE(modified) is always on.
    pub write_events: bool,
    /// NOTIFY_MMAP of executable images from user-writable locations.
    pub mmap_events: bool,
    pub hash_images: bool,
    pub hash_max_bytes: u64,
    /// Target path prefixes muted inside ES (file events whose target is under these are not delivered).
    pub mute_target_prefixes: Vec<String>,
    /// Executable path prefixes of processes muted inside ES.
    pub mute_process_prefixes: Vec<String>,
    /// Safety margin before an AUTH deadline at which we answer ALLOW.
    pub deadline_margin: Duration,
    /// Which sensing backend to use (default `Auto`: try Endpoint Security, fall back to standard mode).
    pub mode: ModeRequest,
    /// Standard mode: plant hidden ransomware decoy files in user Documents/Desktop.
    pub decoys: bool,
    /// Unix socket the Network Extension connects to (None disables the hub).
    pub netext_socket: Option<PathBuf>,
    /// Directory for sensor state (decoy bookkeeping, accounting offsets).
    pub state_dir: PathBuf,
}

/// Requested backend. `Auto` tries Endpoint Security and falls back to standard mode when the binary
/// is not entitled (`ERR_NOT_ENTITLED`), lacks Full Disk Access (`ERR_NOT_PERMITTED`) or does not run
/// as root (`ERR_NOT_PRIVILEGED`, checked first by macOS; development runs only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ModeRequest {
    #[default]
    Auto,
    EndpointSecurity,
    Standard,
}

/// The backend actually running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorMode {
    EndpointSecurity,
    Standard,
}

impl SensorMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SensorMode::EndpointSecurity => "full",
            SensorMode::Standard => "standard",
        }
    }
}

impl Default for MacSensorConfig {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            hostname: hostname(),
            prevent: false,
            excerpt_bytes: 4096,
            script_capture: true,
            write_events: false,
            mmap_events: false,
            hash_images: true,
            hash_max_bytes: 64 * 1024 * 1024,
            mute_target_prefixes: vec![
                "/private/var/db/".into(),
                "/private/var/log/".into(),
                "/private/var/vm/".into(),
                "/private/var/protected/".into(),
                "/dev/".into(),
                "/Library/Logs/".into(),
                "/System/Volumes/Data/private/var/db/".into(),
            ],
            mute_process_prefixes: vec![
                "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/".into(),
                "/usr/libexec/diskarbitrationd".into(),
            ],
            deadline_margin: Duration::from_millis(3),
            mode: ModeRequest::Auto,
            decoys: true,
            netext_socket: Some(PathBuf::from("/var/run/sentinel/netext.sock")),
            state_dir: PathBuf::from("/Library/Application Support/Sentinel"),
        }
    }
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    unsafe {
        if libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) == 0 {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
    }
    String::new()
}

// ---------- data copied out of the ES message inside the handler ----------

#[derive(Clone, Debug, Default)]
struct RawProc {
    pid: i32,
    ppid: i32,
    euid: u32,
    path: String,
    signing_id: String,
    team_id: String,
    platform: bool,
    cdhash: [u8; 20],
    start_ns: Option<i128>,
}

enum FileKind {
    Create,
    CloseModified,
    Write,
    Rename { dest: String },
    Unlink,
}

enum Raw {
    Exec { time_ns: i128, target: RawProc, args: Vec<String> },
    Fork { time_ns: i128, parent: RawProc, child: RawProc },
    Exit { time_ns: i128, proc_: RawProc },
    File { time_ns: i128, proc_: RawProc, kind: FileKind, path: String },
    Kext { time_ns: i128, proc_: RawProc, identifier: String },
    Mmap { time_ns: i128, proc_: RawProc, path: String },
    Blocked { time_ns: i128, target: RawProc, actor: RawProc, reason: &'static str },
}

struct Shared {
    cfg: MacSensorConfig,
    raw_tx: Sender<Raw>,
    lists: Arc<RwLock<BlockLists>>,
    prevent: Arc<AtomicBool>,
    self_pid: i32,
    ticks_margin: u64,
    dropped: AtomicU64,
}

unsafe fn token_str(t: &es_string_token_t) -> &str {
    if t.data.is_null() || t.length == 0 {
        return "";
    }
    std::str::from_utf8(std::slice::from_raw_parts(t.data as *const u8, t.length)).unwrap_or("")
}

unsafe fn file_path(f: *const es_file_t) -> String {
    if f.is_null() {
        return String::new();
    }
    (*f).path.to_string_lossy()
}

unsafe fn copy_proc(p: *const es_process_t, version: u32, fallback_ns: i128) -> RawProc {
    if p.is_null() {
        return RawProc::default();
    }
    let p = &*p;
    let start_ns = if version >= 3 && p.start_time.tv_sec > 0 {
        Some(p.start_time.tv_sec as i128 * 1_000_000_000 + p.start_time.tv_usec as i128 * 1_000)
    } else {
        Some(fallback_ns)
    };
    RawProc {
        pid: p.audit_token.pid(),
        ppid: p.ppid,
        euid: p.audit_token.euid(),
        path: file_path(p.executable),
        signing_id: p.signing_id.to_string_lossy(),
        team_id: p.team_id.to_string_lossy(),
        platform: p.is_platform_binary,
        cdhash: p.cdhash,
        start_ns,
    }
}

fn msg_time_ns(m: &es_message_t) -> i128 {
    m.time.tv_sec as i128 * 1_000_000_000 + m.time.tv_nsec as i128
}

unsafe fn new_or_existing(dest_type: u32, d: &es_destination_t) -> String {
    if dest_type == ES_DESTINATION_TYPE_EXISTING_FILE {
        file_path(d.existing_file)
    } else {
        let np = d.new_path;
        let dir = file_path(np.dir);
        let name = np.filename.to_string_lossy();
        if dir.ends_with('/') {
            format!("{dir}{name}")
        } else {
            format!("{dir}/{name}")
        }
    }
}

// ---------- ES handler (runs on ES dispatch queues: must be fast and never block) ----------

fn handle(sh: &Shared, client: *mut es_client_t, msg: *const es_message_t) {
    let m = unsafe { &*msg };
    if m.event_type == ES_EVENT_TYPE_AUTH_EXEC {
        auth_exec(sh, client, msg, m);
        return;
    }
    let time_ns = msg_time_ns(m);
    let actor = unsafe { copy_proc(m.process, m.version, time_ns) };
    if actor.pid == sh.self_pid {
        return;
    }
    let raw = unsafe {
        match m.event_type {
            ES_EVENT_TYPE_NOTIFY_EXEC => {
                let ex = &m.event.exec;
                let target = copy_proc(ex.target, m.version, time_ns);
                let argc = es_exec_arg_count(&**ex as *const es_event_exec_t).min(512);
                let mut args = Vec::with_capacity(argc as usize);
                let mut total = 0usize;
                for i in 0..argc {
                    let a = es_exec_arg(&**ex as *const es_event_exec_t, i).to_string_lossy();
                    total += a.len();
                    args.push(a);
                    if total > 32 * 1024 {
                        break;
                    }
                }
                Raw::Exec { time_ns, target, args }
            }
            ES_EVENT_TYPE_NOTIFY_FORK => {
                let child = copy_proc(m.event.fork.child, m.version, time_ns);
                Raw::Fork { time_ns, parent: actor, child }
            }
            ES_EVENT_TYPE_NOTIFY_EXIT => Raw::Exit { time_ns, proc_: actor },
            ES_EVENT_TYPE_NOTIFY_CREATE => {
                let c = &m.event.create;
                Raw::File { time_ns, proc_: actor, kind: FileKind::Create, path: new_or_existing(c.destination_type, &c.destination) }
            }
            ES_EVENT_TYPE_NOTIFY_CLOSE => {
                let c = &m.event.close;
                if !c.modified {
                    return;
                }
                Raw::File { time_ns, proc_: actor, kind: FileKind::CloseModified, path: file_path(c.target) }
            }
            ES_EVENT_TYPE_NOTIFY_WRITE => {
                Raw::File { time_ns, proc_: actor, kind: FileKind::Write, path: file_path(m.event.write.target) }
            }
            ES_EVENT_TYPE_NOTIFY_RENAME => {
                let r = &m.event.rename;
                let dest = new_or_existing(r.destination_type, &r.destination);
                Raw::File { time_ns, proc_: actor, kind: FileKind::Rename { dest }, path: file_path(r.source) }
            }
            ES_EVENT_TYPE_NOTIFY_UNLINK => {
                Raw::File { time_ns, proc_: actor, kind: FileKind::Unlink, path: file_path(m.event.unlink.target) }
            }
            ES_EVENT_TYPE_NOTIFY_KEXTLOAD => {
                let identifier = m.event.kextload.identifier.to_string_lossy();
                Raw::Kext { time_ns, proc_: actor, identifier }
            }
            ES_EVENT_TYPE_NOTIFY_MMAP => {
                let mm = &m.event.mmap;
                const PROT_EXEC: i32 = 0x4;
                if mm.protection & PROT_EXEC == 0 {
                    return;
                }
                let path = file_path(mm.source);
                if !filter::mmap_interesting(&path) {
                    return;
                }
                Raw::Mmap { time_ns, proc_: actor, path }
            }
            _ => return,
        }
    };
    if sh.raw_tx.try_send(raw).is_err() {
        let n = sh.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_power_of_two() {
            log::warn!("sensor-macos: worker queue full, {n} events dropped so far");
        }
    }
}

/// AUTH_EXEC: in-memory verdict, answered synchronously. Every AUTH message MUST be answered
/// before its deadline or ES terminates the client; on any doubt the answer is ALLOW.
fn auth_exec(sh: &Shared, client: *mut es_client_t, msg: *const es_message_t, m: &es_message_t) {
    let mut deny_reason: Option<&'static str> = None;
    let near_deadline = unsafe { mach_absolute_time() }.saturating_add(sh.ticks_margin) >= m.deadline;
    if !near_deadline && sh.prevent.load(Ordering::Relaxed) {
        unsafe {
            let target = m.event.exec.target;
            if !target.is_null() {
                let t = &*target;
                let path = if t.executable.is_null() { "" } else { token_str(&(*t.executable).path) };
                let et = ExecTarget {
                    path,
                    cdhash: &t.cdhash,
                    signing_id: token_str(&t.signing_id),
                    team_id: token_str(&t.team_id),
                    is_platform_binary: t.is_platform_binary,
                };
                // try_read: never wait on a writer inside the handler.
                if let Ok(lists) = sh.lists.try_read() {
                    deny_reason = lists.verdict(&et);
                }
            }
        }
    }
    let verdict = if deny_reason.is_some() { ES_AUTH_RESULT_DENY } else { ES_AUTH_RESULT_ALLOW };
    unsafe {
        es_respond_auth_result(client, msg, verdict, false);
    }
    if let Some(reason) = deny_reason {
        let time_ns = msg_time_ns(m);
        let (target, actor) = unsafe { (copy_proc(m.event.exec.target, m.version, time_ns), copy_proc(m.process, m.version, time_ns)) };
        let _ = sh.raw_tx.try_send(Raw::Blocked { time_ns, target, actor, reason });
    }
}

// ---------- worker: enrichment and event building ----------

struct Worker {
    base: Base,
    cfg: MacSensorConfig,
    rx: Receiver<Raw>,
    tx: Sender<Event>,
    lists: Arc<RwLock<BlockLists>>,
    procs: ProcTable,
    users: HashMap<u32, String>,
    hashes: HashMap<(String, u64, i64), String>,
    writes_seen: HashSet<(i32, String)>,
    stop: Arc<AtomicBool>,
    self_pid: i32,
}

impl Worker {
    fn run(mut self) {
        while !self.stop.load(Ordering::Relaxed) {
            match self.rx.recv_timeout(Duration::from_millis(250)) {
                Ok(raw) => self.handle(raw),
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(_) => break,
            }
        }
    }

    fn user(&mut self, uid: u32) -> String {
        if let Some(u) = self.users.get(&uid) {
            return u.clone();
        }
        let name = unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut buf = vec![0 as libc::c_char; 1024];
            let mut res: *mut libc::passwd = ptr::null_mut();
            if libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut res) == 0 && !res.is_null() {
                std::ffi::CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned()
            } else {
                uid.to_string()
            }
        };
        if self.users.len() > 1024 {
            self.users.clear();
        }
        self.users.insert(uid, name.clone());
        name
    }

    fn sha256(&mut self, path: &str) -> String {
        if !self.cfg.hash_images || path.is_empty() {
            return String::new();
        }
        let Ok(meta) = std::fs::metadata(path) else { return String::new() };
        if !meta.is_file() || meta.len() > self.cfg.hash_max_bytes {
            return String::new();
        }
        let mtime = std::os::unix::fs::MetadataExt::mtime(&meta);
        let key = (path.to_string(), meta.len(), mtime);
        if let Some(h) = self.hashes.get(&key) {
            return h.clone();
        }
        let Ok(f) = std::fs::File::open(path) else { return String::new() };
        let Ok(hex) = common::sha256_reader(f) else { return String::new() };
        if self.hashes.len() > 8192 {
            self.hashes.clear();
        }
        self.hashes.insert(key, hex.clone());
        hex
    }

    fn signer(p: &RawProc) -> String {
        if p.platform {
            "Apple".into()
        } else if !p.team_id.is_empty() {
            format!("{}:{}", p.team_id, p.signing_id)
        } else {
            p.signing_id.clone()
        }
    }

    fn proc_info(&mut self, raw: &RawProc, cmd_line: String, with_hash: bool) -> ProcInfo {
        let start_ns = raw.start_ns.unwrap_or(0);
        let parent = self.procs.get(raw.ppid as u32).cloned();
        let sha = if with_hash { self.sha256(&raw.path) } else { String::new() };
        ProcInfo {
            pid: raw.pid as u32,
            ppid: raw.ppid as u32,
            start_ns,
            uid: process_uid(&self.base.agent_id, raw.pid as u32, start_ns),
            parent_uid: parent.as_ref().map(|p| p.uid.clone()).unwrap_or_default(),
            lineage: parent.as_ref().map(|p| p.child_lineage()).unwrap_or_default(),
            name: file_name(&raw.path).to_string(),
            path: raw.path.clone(),
            cmd_line,
            user: self.user(raw.euid),
            sha256: sha,
        }
    }

    /// Process JSON for events that only know the acting process.
    fn actor_json(&mut self, raw: &RawProc) -> Value {
        if let Some(p) = self.procs.get(raw.pid as u32) {
            let mut j = p.to_json();
            j["signer"] = json!(Self::signer(raw));
            return j;
        }
        let info = self.proc_info(raw, String::new(), false);
        let mut j = info.to_json();
        j["signer"] = json!(Self::signer(raw));
        if info.start_ns != 0 {
            self.procs.insert(info);
        }
        j
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(&self, class: &str, activity: &str, severity: u8, time_ns: i128, process: Value, actor_proc: Option<Value>, extra: Vec<(&str, Value)>) {
        let mut ev = common::new_event(&self.base, class, activity, severity, rfc3339_from_unix_ns(time_ns));
        // `actor` is stamped by the core ProcessTable; only launch/terminate/block carry one here.
        if let Some(ap) = actor_proc {
            let user = process.get("user").cloned().unwrap_or(json!(""));
            ev.insert("actor".into(), json!({ "process": ap, "user": user }));
        }
        ev.insert("process".into(), process);
        for (k, v) in extra {
            ev.insert(k.into(), v);
        }
        if let Some(e) = common::to_event(ev) {
            let _ = self.tx.try_send(e);
        }
    }

    fn handle(&mut self, raw: Raw) {
        match raw {
            Raw::Exec { time_ns, target, args } => self.on_exec(time_ns, target, args),
            Raw::Fork { child, parent, .. } => {
                // The child is a clone of the parent until it execs.
                let mut info = self.procs.get(parent.pid as u32).cloned().unwrap_or_else(|| self.proc_info(&parent, String::new(), false));
                info.parent_uid = info.uid.clone();
                info.lineage = {
                    let mut l = info.lineage.clone();
                    l.push(info.uid.clone());
                    l.drain(..l.len().saturating_sub(16));
                    l
                };
                info.pid = child.pid as u32;
                info.ppid = parent.pid as u32;
                info.start_ns = child.start_ns.unwrap_or(0);
                info.uid = process_uid(&self.base.agent_id, info.pid, info.start_ns);
                self.procs.insert(info);
            }
            Raw::Exit { time_ns, proc_ } => {
                let pj = self.actor_json(&proc_);
                let parent = self.procs.get(proc_.ppid as u32).map(|p| p.to_json());
                self.procs.remove(proc_.pid as u32);
                self.emit("process_activity", "terminate", 0, time_ns, pj, parent, vec![]);
            }
            Raw::File { time_ns, proc_, kind, path } => self.on_file(time_ns, proc_, kind, path),
            Raw::Kext { time_ns, proc_, identifier } => {
                let pj = self.actor_json(&proc_);
                self.emit(
                    "module_activity",
                    "load",
                    2,
                    time_ns,
                    pj,
                    None,
                    vec![("module", json!({ "path": identifier, "sha256": "", "signer": "" }))],
                );
            }
            Raw::Mmap { time_ns, proc_, path } => {
                let pj = self.actor_json(&proc_);
                let sha = self.sha256(&path);
                self.emit("module_activity", "load", 0, time_ns, pj, None, vec![("module", json!({ "path": path, "sha256": sha, "signer": "" }))]);
            }
            Raw::Blocked { time_ns, target, actor, reason } => {
                let pj = self.actor_json(&target);
                let aj = self.actor_json(&actor);
                self.emit(
                    "response_action",
                    "block",
                    3,
                    time_ns,
                    pj,
                    Some(aj),
                    vec![("response", json!({ "action": "block_exec", "target": target.path, "status": "success", "reason": reason }))],
                );
            }
        }
    }

    fn on_exec(&mut self, time_ns: i128, target: RawProc, args: Vec<String>) {
        if target.pid == self.self_pid {
            return;
        }
        let cmd_line = args.iter().map(|a| shell_quote(a)).collect::<Vec<_>>().join(" ");
        let mut info = self.proc_info(&target, cmd_line, true);
        if info.start_ns == 0 {
            info.start_ns = time_ns;
            info.uid = process_uid(&self.base.agent_id, info.pid, time_ns);
        }
        // Teach the AUTH path the hash so that the next exec of a blocked sha256 is denied.
        if !info.sha256.is_empty() {
            if let Ok(mut l) = self.lists.write() {
                l.learn_sha256(&info.path, &info.sha256);
            }
        }
        let parent_j = self.procs.get(info.ppid).map(|p| p.to_json());

        let mut pj = info.to_json();
        pj["signer"] = json!(Self::signer(&target));
        if let Some(cwd) = cwd_of(target.pid) {
            pj["cwd"] = json!(cwd);
        }

        let script = if self.cfg.script_capture { self.capture_script(&target, &args, pj.get("cwd").and_then(|c| c.as_str())) } else { None };
        if let Some(s) = &script {
            pj["script"] = s.clone();
        }
        self.procs.insert(info);
        // The launch event carries `process.script`; the core's `script` Sigma scope matches process
        // launches with script context, so no separate script_activity event is emitted here.
        self.emit("process_activity", "launch", 0, time_ns, pj, parent_j, vec![]);
    }

    /// For interpreter execs read the script file (or inline `-c`/`-e` code) into `process.script`.
    fn capture_script(&mut self, target: &RawProc, args: &[String], cwd: Option<&str>) -> Option<Value> {
        capture_script_json(&target.path, args, cwd, self.cfg.excerpt_bytes)
    }

    fn on_file(&mut self, time_ns: i128, proc_: RawProc, kind: FileKind, path: String) {
        if path.is_empty() {
            return;
        }
        let (activity, target_path) = match &kind {
            FileKind::Create => ("create", String::new()),
            FileKind::CloseModified => {
                self.writes_seen.remove(&(proc_.pid, path.clone()));
                ("modify", String::new())
            }
            FileKind::Write => {
                if self.writes_seen.len() > 16_384 {
                    self.writes_seen.clear();
                }
                if !self.writes_seen.insert((proc_.pid, path.clone())) {
                    return;
                }
                ("modify", String::new())
            }
            FileKind::Rename { dest } => ("rename", dest.clone()),
            FileKind::Unlink => ("delete", String::new()),
        };
        if !filter::file_interesting(&path) && !(matches!(kind, FileKind::Rename { .. }) && filter::file_interesting(&target_path)) {
            return;
        }
        let pj = self.actor_json(&proc_);
        let size = std::fs::metadata(if target_path.is_empty() { &path } else { &target_path }).map(|m| m.len()).unwrap_or(0);
        self.emit(
            "file_activity",
            activity,
            0,
            time_ns,
            pj,
            None,
            vec![("file", json!({ "path": path, "target_path": target_path, "sha256": "", "size": size }))],
        );
    }
}

/// Script capture shared by ES and standard mode: for an interpreter exec read the script file (or
/// inline `-c`/`-e` code) into the contract's `process.script` object.
pub(crate) fn capture_script_json(exe_path: &str, args: &[String], cwd: Option<&str>, excerpt_bytes: usize) -> Option<Value> {
    let interp = filter::interpreter_for(exe_path)?;
    let src = filter::script_source(interp, args)?;
    let (path, bytes): (String, Vec<u8>) = match src {
        ScriptSource::Inline(code) => (String::new(), code.into_bytes()),
        ScriptSource::File(p) => {
            let abs = if p.starts_with('/') {
                p.clone()
            } else {
                match cwd {
                    Some(c) => format!("{}/{}", c.trim_end_matches('/'), p),
                    None => p.clone(),
                }
            };
            let mut buf = Vec::new();
            let f = std::fs::File::open(&abs).ok()?;
            // Hash and excerpt cover at most the first 4 MiB.
            f.take(4 * 1024 * 1024).read_to_end(&mut buf).ok()?;
            (abs, buf)
        }
    };
    let sha = hex::encode(Sha256::digest(&bytes));
    let text = String::from_utf8_lossy(&bytes);
    let excerpt = truncate_utf8(&text, excerpt_bytes).to_string();
    Some(json!({ "interpreter": interp, "path": path, "content_sha256": sha, "content_excerpt": excerpt }))
}

pub(crate) fn shell_quote(a: &str) -> String {
    if !a.is_empty() && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./=:@%+,".contains(&b)) {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', "'\\''"))
    }
}

/// Current working directory of a live process via `proc_pidinfo(PROC_PIDVNODEPATHINFO)`.
/// `struct proc_vnodepathinfo { vnode_info_path cdir; vnode_info_path rdir; }` where each
/// `vnode_info_path` is `{ struct vnode_info (152 bytes); char path[MAXPATHLEN] }`. Best effort.
pub(crate) fn cwd_of(pid: i32) -> Option<String> {
    extern "C" {
        fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut c_void, buffersize: i32) -> i32;
    }
    const PROC_PIDVNODEPATHINFO: i32 = 9;
    const VNODE_INFO_SIZE: usize = 152;
    const MAXPATHLEN: usize = 1024;
    const TOTAL: usize = 2 * (VNODE_INFO_SIZE + MAXPATHLEN);
    let mut buf = vec![0u8; TOTAL];
    let n = unsafe { proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, buf.as_mut_ptr() as *mut c_void, TOTAL as i32) };
    if n as usize != TOTAL {
        return None;
    }
    let path = &buf[VNODE_INFO_SIZE..VNODE_INFO_SIZE + MAXPATHLEN];
    let end = path.iter().position(|b| *b == 0)?;
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&path[..end]).into_owned())
}

// ---------- public sensor ----------

pub struct MacSensor {
    cfg: MacSensorConfig,
    client: Arc<AtomicPtr<es_client_t>>,
    lists: Arc<RwLock<BlockLists>>,
    prevent: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    mode: Arc<AtomicU8>,
    std_stop: Arc<AtomicBool>,
    hub_stop: Arc<AtomicBool>,
    net: NetControl,
    std_sensor: Option<StandardSensor>,
}

type BlockSet = (Vec<String>, Vec<String>);

/// Handle to push the Network Extension blocklist (domains and IPs the extension drops).
#[derive(Clone, Default)]
pub struct NetControl {
    hub: Arc<Mutex<Option<Arc<NetExtHub>>>>,
    pending: Arc<Mutex<Option<BlockSet>>>,
}

impl NetControl {
    pub fn set_blocklist(&self, domains: Vec<String>, ips: Vec<String>) {
        *self.pending.lock().unwrap() = Some((domains.clone(), ips.clone()));
        if let Some(h) = self.hub.lock().unwrap().as_ref() {
            h.set_blocklist(domains, ips);
        }
    }
}

/// Error from `es_new_client` carrying the raw result code so that `Auto` mode can fall back.
#[derive(Debug)]
struct EsClientError {
    code: u32,
    why: &'static str,
}

impl std::fmt::Display for EsClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "es_new_client failed ({}): {}", self.code, self.why)
    }
}

impl std::error::Error for EsClientError {}

// SAFETY: es_client_t is documented as thread safe; the raw pointer is only used through ES APIs.
unsafe impl Send for MacSensor {}

impl MacSensor {
    pub fn new(cfg: MacSensorConfig) -> Self {
        let prevent = Arc::new(AtomicBool::new(cfg.prevent));
        Self {
            cfg,
            client: Arc::new(AtomicPtr::new(ptr::null_mut())),
            lists: Arc::new(RwLock::new(BlockLists::default())),
            prevent,
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
            mode: Arc::new(AtomicU8::new(0)),
            std_stop: Arc::new(AtomicBool::new(false)),
            hub_stop: Arc::new(AtomicBool::new(false)),
            net: NetControl::default(),
            std_sensor: None,
        }
    }

    /// The backend in use once `start` succeeded (None before). Surface it in heartbeats.
    pub fn mode(&self) -> Option<SensorMode> {
        decode_mode(self.mode.load(Ordering::Relaxed))
    }

    /// Shared handle to the mode so that it can be read after the sensor moved into the runtime.
    pub fn mode_handle(&self) -> Arc<AtomicU8> {
        self.mode.clone()
    }

    /// Handle for pushing the Network Extension blocklist (usable before or after `start`).
    pub fn net_control(&self) -> NetControl {
        self.net.clone()
    }

    pub fn set_net_blocklist(&self, domains: Vec<String>, ips: Vec<String>) {
        self.net.set_blocklist(domains, ips);
    }

    /// Handle to update the AUTH_EXEC deny data at runtime (rule bundle IOC updates).
    pub fn blocklists(&self) -> Arc<RwLock<BlockLists>> {
        self.lists.clone()
    }

    /// Switch prevent mode on or off at runtime (policy change).
    pub fn set_prevent(&self, on: bool) {
        self.prevent.store(on, Ordering::Relaxed);
        let c = self.client.load(Ordering::Acquire);
        if !c.is_null() {
            let ev = [ES_EVENT_TYPE_AUTH_EXEC];
            unsafe {
                if on {
                    es_subscribe(c, ev.as_ptr(), 1);
                } else {
                    es_unsubscribe(c, ev.as_ptr(), 1);
                }
            }
        }
    }
}

impl Default for MacSensor {
    fn default() -> Self {
        Self::new(MacSensorConfig::default())
    }
}

fn mach_ticks(d: Duration) -> u64 {
    let mut tb = mach_timebase_info_data_t::default();
    unsafe { mach_timebase_info(&mut tb) };
    if tb.numer == 0 {
        return d.as_nanos() as u64;
    }
    (d.as_nanos() as u64).saturating_mul(tb.denom as u64) / tb.numer as u64
}

pub fn decode_mode(v: u8) -> Option<SensorMode> {
    match v {
        1 => Some(SensorMode::EndpointSecurity),
        2 => Some(SensorMode::Standard),
        _ => None,
    }
}

impl MacSensor {
    /// Endpoint Security backend. On failure of `es_new_client` returns an `EsClientError`.
    fn start_es(&mut self, tx: Sender<Event>) -> anyhow::Result<()> {
        if !self.client.load(Ordering::Acquire).is_null() {
            anyhow::bail!("sensor already started");
        }
        self.stop.store(false, Ordering::Relaxed);
        let (raw_tx, raw_rx) = bounded::<Raw>(32_768);
        let self_pid = std::process::id() as i32;
        let shared = Arc::new(Shared {
            cfg: self.cfg.clone(),
            raw_tx,
            lists: self.lists.clone(),
            prevent: self.prevent.clone(),
            self_pid,
            ticks_margin: mach_ticks(self.cfg.deadline_margin),
            dropped: AtomicU64::new(0),
        });

        let worker = Worker {
            base: Base { agent_id: self.cfg.agent_id.clone(), hostname: self.cfg.hostname.clone() },
            cfg: self.cfg.clone(),
            rx: raw_rx,
            tx,
            lists: self.lists.clone(),
            procs: ProcTable::new(32_768),
            users: HashMap::new(),
            hashes: HashMap::new(),
            writes_seen: HashSet::new(),
            stop: self.stop.clone(),
            self_pid,
        };
        self.worker = Some(std::thread::Builder::new().name("sentinel-es-worker".into()).spawn(move || worker.run())?);

        let sh = shared.clone();
        let block: RcBlock<dyn Fn(*const c_void, *const c_void)> =
            RcBlock::new(move |client: *const c_void, msg: *const c_void| handle(&sh, client as *mut es_client_t, msg as *const es_message_t));

        let mut client: *mut es_client_t = ptr::null_mut();
        let rc = unsafe { es_new_client(&mut client, &block) };
        if rc != ES_NEW_CLIENT_RESULT_SUCCESS {
            let why = match rc {
                ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED => "binary lacks the com.apple.developer.endpoint-security.client entitlement (or is not signed with it)",
                ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED => "no Full Disk Access (TCC): deploy the PPPC profile (deploy/macos/sentinel-pppc.mobileconfig)",
                ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED => "agent must run as root",
                ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS => "too many Endpoint Security clients on this host",
                ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT => "invalid argument",
                _ => "internal error",
            };
            return Err(anyhow::Error::new(EsClientError { code: rc, why }));
        }
        self.client.store(client, Ordering::Release);

        // Own process and noisy paths. Muting is best effort (older macOS lacks es_mute_path).
        unsafe {
            if let Ok(exe) = std::env::current_exe() {
                if let Ok(c) = CString::new(exe.to_string_lossy().as_bytes()) {
                    es_mute_path(client, c.as_ptr(), ES_MUTE_PATH_TYPE_LITERAL);
                }
            }
            for p in &self.cfg.mute_process_prefixes {
                if let Ok(c) = CString::new(p.as_str()) {
                    es_mute_path(client, c.as_ptr(), ES_MUTE_PATH_TYPE_PREFIX);
                }
            }
            for p in &self.cfg.mute_target_prefixes {
                if let Ok(c) = CString::new(p.as_str()) {
                    es_mute_path(client, c.as_ptr(), ES_MUTE_PATH_TYPE_TARGET_PREFIX);
                }
            }
        }

        let mut events = vec![
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_EXIT,
            ES_EVENT_TYPE_NOTIFY_CREATE,
            ES_EVENT_TYPE_NOTIFY_CLOSE,
            ES_EVENT_TYPE_NOTIFY_RENAME,
            ES_EVENT_TYPE_NOTIFY_UNLINK,
            ES_EVENT_TYPE_NOTIFY_KEXTLOAD,
        ];
        if self.cfg.write_events {
            events.push(ES_EVENT_TYPE_NOTIFY_WRITE);
        }
        if self.cfg.mmap_events {
            events.push(ES_EVENT_TYPE_NOTIFY_MMAP);
        }
        if self.prevent.load(Ordering::Relaxed) {
            events.push(ES_EVENT_TYPE_AUTH_EXEC);
        }
        let r = unsafe { es_subscribe(client, events.as_ptr(), events.len() as u32) };
        if r != ES_RETURN_SUCCESS {
            let c = self.client.swap(ptr::null_mut(), Ordering::AcqRel);
            if !c.is_null() {
                unsafe { es_delete_client(c) };
            }
            self.join_worker();
            anyhow::bail!("es_subscribe failed");
        }
        log::info!("sensor-macos: Endpoint Security client started (prevent={})", self.prevent.load(Ordering::Relaxed));
        Ok(())
    }

    fn join_worker(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl Sensor for MacSensor {
    fn start(&mut self, tx: Sender<Event>) -> anyhow::Result<()> {
        let base = Base { agent_id: self.cfg.agent_id.clone(), hostname: self.cfg.hostname.clone() };
        let out = Out { base, tx: tx.clone() };
        self.hub_stop.store(false, Ordering::Relaxed);
        if let Some(p) = self.cfg.netext_socket.clone() {
            match NetExtHub::start(p, out.clone(), self.hub_stop.clone()) {
                Ok(h) => {
                    if let Some((d, i)) = self.net.pending.lock().unwrap().clone() {
                        h.set_blocklist(d, i);
                    }
                    *self.net.hub.lock().unwrap() = Some(h);
                }
                Err(e) => log::warn!("sensor-macos: network extension hub unavailable: {e:#}"),
            }
        }
        let netext_connected = self.net.hub.lock().unwrap().as_ref().map(|h| h.connected.clone()).unwrap_or_default();

        let mut reason = String::from("requested");
        if self.cfg.mode != ModeRequest::Standard {
            match self.start_es(tx.clone()) {
                Ok(()) => {
                    self.mode.store(1, Ordering::Relaxed);
                    out.finding("sentinel.agent.mode", "Sentinel macOS sensor mode: full (Endpoint Security)", 1, &[], 100, None, vec![("agent_status", json!({ "mode": "full" }))]);
                    return Ok(());
                }
                Err(e) => {
                    let code = e.downcast_ref::<EsClientError>().map(|c| c.code);
                    self.join_worker();
                    let fallback = matches!(
                        code,
                        Some(ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED | ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED | ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED)
                    );
                    if self.cfg.mode == ModeRequest::EndpointSecurity || !fallback {
                        self.hub_stop.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                    log::warn!("sensor-macos: {e:#}; falling back to standard mode");
                    reason = format!("{e}");
                }
            }
        }

        // Standard mode (no Endpoint Security entitlement).
        self.std_stop.store(false, Ordering::Relaxed);
        let std = StandardSensor::start(out.clone(), self.cfg.clone(), self.std_stop.clone(), self.prevent.clone(), netext_connected)?;
        self.std_sensor = Some(std);
        self.mode.store(2, Ordering::Relaxed);
        let title = format!("Sentinel macOS sensor mode: standard (no Endpoint Security): {reason}");
        out.finding("sentinel.agent.mode", &title, 1, &[], 100, None, vec![("agent_status", json!({ "mode": "standard", "reason": reason }))]);
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(mut s) = self.std_sensor.take() {
            s.stop();
        }
        self.hub_stop.store(true, Ordering::Relaxed);
        let c = self.client.swap(ptr::null_mut(), Ordering::AcqRel);
        if !c.is_null() {
            unsafe {
                es_unsubscribe_all(c);
                es_delete_client(c);
            }
        }
        self.join_worker();
        self.mode.store(0, Ordering::Relaxed);
    }

    fn name(&self) -> &'static str {
        "macos-endpoint-security"
    }
}

impl Drop for MacSensor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(unused)]
fn _assert_sync() {
    fn is_sync<T: Sync>() {}
    is_sync::<Shared>();
    let _ = Mutex::new(());
}
