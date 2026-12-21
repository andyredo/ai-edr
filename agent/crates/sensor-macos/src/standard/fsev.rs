//! FSEvents file telemetry and ransomware decoys for standard mode.
//!
//! FSEvents carries no pid, so `file_activity` events from here have no `process`. Decoy hits are
//! attributed on a best effort basis by looking for recently started processes of the file owner
//! that have the decoy directory as cwd or hold files open inside it.

use std::ffi::{c_char, c_void, CStr, CString};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use edr_core::sensor::Responder;
use serde_json::json;

use super::procs::open_vnode_paths;
use super::Ctx;
use crate::filter::file_interesting;
use crate::parse::{fs_activity, is_decoy_path, is_persistence_path, DECOY_NAMES};
use crate::responder::MacResponder;

// ---------- CoreServices / CoreFoundation / libdispatch FFI ----------

#[repr(C)]
struct FSEventStreamContext {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
}

type FSEventCallback = extern "C" fn(stream: *const c_void, info: *mut c_void, n: usize, paths: *mut c_void, flags: *const u32, ids: *const u64);

#[link(name = "CoreServices", kind = "framework")]
extern "C" {
    fn FSEventStreamCreate(
        allocator: *const c_void,
        callback: FSEventCallback,
        context: *const FSEventStreamContext,
        paths: *const c_void,
        since: u64,
        latency: f64,
        flags: u32,
    ) -> *mut c_void;
    fn FSEventStreamSetDispatchQueue(stream: *mut c_void, queue: *mut c_void);
    fn FSEventStreamStart(stream: *mut c_void) -> u8;
    fn FSEventStreamStop(stream: *mut c_void);
    fn FSEventStreamInvalidate(stream: *mut c_void);
    fn FSEventStreamRelease(stream: *mut c_void);
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFTypeArrayCallBacks: c_void;
    fn CFStringCreateWithCString(alloc: *const c_void, s: *const c_char, encoding: u32) -> *const c_void;
    fn CFArrayCreate(alloc: *const c_void, values: *const *const c_void, n: isize, callbacks: *const c_void) -> *const c_void;
    fn CFRelease(o: *const c_void);
}

extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_release(o: *mut c_void);
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const FLAG_NO_DEFER: u32 = 0x02;
const FLAG_FILE_EVENTS: u32 = 0x10;
const SINCE_NOW: u64 = u64::MAX;

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

extern "C" fn on_events(_stream: *const c_void, info: *mut c_void, n: usize, paths: *mut c_void, flags: *const u32, _ids: *const u64) {
    // SAFETY: `info` is the Arc<Ctx> leaked in `run_fs`; it outlives the stream.
    let ctx: &Arc<Ctx> = unsafe { &*(info as *const Arc<Ctx>) };
    let paths = paths as *const *const c_char;
    for i in 0..n {
        let (p, f) = unsafe { (CStr::from_ptr(*paths.add(i)).to_string_lossy().into_owned(), *flags.add(i)) };
        handle_event(ctx, &p, f);
    }
}

fn handle_event(ctx: &Arc<Ctx>, path: &str, flags: u32) {
    if path.starts_with("/Library/Application Support/Sentinel/") || path.starts_with("/private/var/account/") {
        return;
    }
    let Some(act) = fs_activity(flags) else { return };
    if is_persistence_path(path) {
        ctx.scan_now.store(true, Ordering::Relaxed);
    }
    if is_decoy_path(path) {
        if now_secs() >= ctx.decoy_armed_at.load(Ordering::Relaxed) {
            let c = ctx.clone();
            let p = path.to_string();
            let _ = std::thread::Builder::new().name("sentinel-decoy".into()).spawn(move || decoy_hit(&c, &p, act));
        }
        return;
    }
    if !file_interesting(path) {
        return;
    }
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    ctx.out.emit("file_activity", act, 0, None, None, None, vec![("file", json!({ "path": path, "target_path": "", "sha256": "", "size": size }))]);
}

// ---------- decoys ----------

fn decoy_content(name: &str) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(4096);
    if name.ends_with(".csv") {
        v.extend_from_slice(b"id,name,email,phone,balance\n");
        let mut i = 0u32;
        while v.len() < 4000 {
            v.extend_from_slice(format!("{},Customer {},cust{}@example.invalid,555-01{:02},{}.00\n", 1000 + i, i, i, i % 100, 100 + (i * 37) % 9000).as_bytes());
            i += 1;
        }
    } else {
        // Zip local file header magic so that magic-number checks treat it as an Office document.
        v.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x08\x00");
        let mut x: u32 = 0x9e37_79b9;
        while v.len() < 4096 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            v.push((x >> 24) as u8);
        }
    }
    v
}

fn plant_decoys(ctx: &Ctx) {
    for (home, uid, gid) in ctx.homes() {
        for dir in ["Documents", "Desktop"] {
            let d = format!("{home}/{dir}");
            if !std::path::Path::new(&d).is_dir() {
                continue;
            }
            for name in DECOY_NAMES {
                let p = format!("{d}/{name}");
                if std::path::Path::new(&p).exists() {
                    continue;
                }
                if std::fs::write(&p, decoy_content(name)).is_err() {
                    continue; // no Full Disk Access for the folder, or read-only
                }
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644));
                if let Ok(c) = CString::new(p.as_str()) {
                    unsafe {
                        libc::chown(c.as_ptr(), uid, gid);
                        libc::chflags(c.as_ptr(), libc::UF_HIDDEN);
                    }
                }
            }
        }
    }
    // Ignore the FSEvents our own creation produces (coalescing and latency).
    ctx.decoy_armed_at.store(now_secs() + 10, Ordering::Relaxed);
}

fn decoy_hit(ctx: &Arc<Ctx>, path: &str, act: &str) {
    // Rate limit: one alert per decoy path per minute.
    static LAST: std::sync::Mutex<Vec<(String, i64)>> = std::sync::Mutex::new(Vec::new());
    {
        let mut l = LAST.lock().unwrap();
        let now = now_secs();
        l.retain(|(_, t)| now - *t < 60);
        if l.iter().any(|(p, _)| p == path) {
            return;
        }
        l.push((path.to_string(), now));
    }
    let dir = path.rsplit_once('/').map(|x| x.0).unwrap_or("").to_string();
    let owner = std::fs::metadata(&dir).map(|m| std::os::unix::fs::MetadataExt::uid(&m)).ok();

    // Best effort attribution: newest processes of the owner with cwd or an open file in the dir.
    let mut cands: Vec<super::Snap> = ctx.procs.lock().unwrap().values().filter(|s| owner.is_none_or(|u| s.uid == u) && s.pid > 1).cloned().collect();
    cands.sort_by_key(|s| std::cmp::Reverse(s.start_ns));
    let mut culprit: Option<super::Snap> = None;
    for s in cands.into_iter().take(200) {
        if (!s.cwd.is_empty() && s.cwd.starts_with(&dir)) || open_vnode_paths(s.pid).iter().any(|p| p.starts_with(&dir)) {
            culprit = Some(s);
            break;
        }
    }
    let pj = culprit.as_ref().map(|s| ctx.proc_json(s));
    let title = format!("Ransomware decoy file {act}: {path}");
    // Plain file event so that the Sigma rule mac_std_decoy_touched (with its kill response) also fires.
    ctx.out.emit("file_activity", act, 4, None, pj.clone(), None, vec![("file", json!({ "path": path, "target_path": "", "sha256": "", "size": 0 }))]);
    ctx.out.finding(
        "sentinel.decoy.touched",
        &title,
        4,
        &["T1486"],
        if culprit.is_some() { 90 } else { 75 },
        pj,
        vec![("file", json!({ "path": path, "target_path": "", "sha256": "", "size": 0 }))],
    );

    // Response: kill when policy allows (prevent mode), isolation is only requested.
    if let Some(s) = &culprit {
        let target = format!("{} ({})", s.pid, s.path);
        let (status, reason) = if ctx.prevent.load(Ordering::Relaxed) {
            match MacResponder::new(ctx.cfg.state_dir.clone()).kill_process(s.pid as u32) {
                Ok(()) => ("success", "decoy touched".to_string()),
                Err(e) => ("failed", format!("{e:#}")),
            }
        } else {
            ("pending", "decoy touched; detect mode, not killed".to_string())
        };
        ctx.out.emit("response_action", "kill", 3, None, Some(ctx.proc_json(s)), None, vec![("response", json!({ "action": "kill_process", "target": target, "status": status, "reason": reason }))]);
    }
    ctx.out.emit(
        "response_action",
        "isolate",
        3,
        None,
        None,
        None,
        vec![("response", json!({ "action": "isolate_host", "target": "host", "status": "pending", "reason": "ransomware decoy touched; isolation requested" }))],
    );
}

// ---------- stream setup ----------

fn watch_paths(ctx: &Ctx) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if !ctx.homes().is_empty() {
        v.push("/Users".into()); // covers every user's home and ~/Library/LaunchAgents
    }
    for p in [
        "/Applications",
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/Library/Security/SecurityAgentPlugins",
        "/private/tmp",
        "/private/var/tmp",
        "/private/etc/periodic",
        "/private/var/at/tabs",
    ] {
        if std::path::Path::new(p).exists() {
            v.push(p.into());
        }
    }
    v
}

pub(super) fn run_fs(ctx: Arc<Ctx>) {
    if ctx.cfg.decoys {
        plant_decoys(&ctx);
    }
    let paths = watch_paths(&ctx);
    if paths.is_empty() {
        return;
    }
    let boxed: &'static Arc<Ctx> = Box::leak(Box::new(ctx.clone()));
    let stream;
    let queue;
    unsafe {
        let strs: Vec<*const c_void> = paths
            .iter()
            .filter_map(|p| CString::new(p.as_str()).ok())
            .map(|c| CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), K_CF_STRING_ENCODING_UTF8))
            .collect();
        let arr = CFArrayCreate(std::ptr::null(), strs.as_ptr(), strs.len() as isize, &kCFTypeArrayCallBacks as *const c_void);
        let cx = FSEventStreamContext { version: 0, info: boxed as *const Arc<Ctx> as *mut c_void, retain: std::ptr::null(), release: std::ptr::null(), copy_description: std::ptr::null() };
        // Without kFSEventStreamCreateFlagUseCFTypes the callback receives `char **` paths.
        stream = FSEventStreamCreate(std::ptr::null(), on_events, &cx, arr, SINCE_NOW, 1.0, FLAG_FILE_EVENTS | FLAG_NO_DEFER);
        for s in strs {
            CFRelease(s);
        }
        CFRelease(arr);
        if stream.is_null() {
            log::warn!("sensor-macos: FSEventStreamCreate failed");
            return;
        }
        let label = CString::new("com.sentinel.fsevents").unwrap();
        queue = dispatch_queue_create(label.as_ptr(), std::ptr::null());
        FSEventStreamSetDispatchQueue(stream, queue);
        if FSEventStreamStart(stream) == 0 {
            log::warn!("sensor-macos: FSEventStreamStart failed");
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            dispatch_release(queue);
            return;
        }
    }
    let mut tick = 0u32;
    while !ctx.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(500));
        tick += 1;
        if ctx.cfg.decoys && tick % (2 * 3600) == 0 {
            plant_decoys(&ctx); // new users, deleted decoys
        }
    }
    unsafe {
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
        dispatch_release(queue);
    }
}
