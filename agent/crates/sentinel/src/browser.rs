//! Browser extension bridge.
//!
//! `sentinel native-host` is started by the browser (native messaging). It
//! reads Chrome-framed JSON from stdin (u32 native-endian length + UTF-8
//! JSON), keeps only `type: "event"` frames, and forwards them to the
//! running agent over a local IPC endpoint using the same framing:
//! unix socket on Linux/macOS, spool directory on Windows. The agent treats
//! everything it receives as untrusted: frames are size-capped, rate-limited
//! and sanitized into `browser_activity` events; nothing is ever executed.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use edr_core::event::{Activity, Event, EventClass, Process};
use edr_core::util;

/// Max frame accepted from the browser or over IPC.
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_URL: usize = 4096;
const MAX_FIELD: usize = 1024;
const MAX_PERMS: usize = 128;
pub const RATE_PER_SEC: u32 = 200;
const HOST_BUFFER: usize = 500;

/// Read one frame. `Ok(None)` on clean EOF. Oversized frames are consumed
/// and returned as `Some(None)` so the stream stays in sync.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Option<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n > MAX_FRAME {
        io::copy(&mut r.take(n as u64), &mut io::sink())?;
        return Ok(Some(None));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(Some(Some(buf)))
}

#[cfg_attr(windows, allow(dead_code))] // Windows forwards via the spool dir
pub fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    w.write_all(&(data.len() as u32).to_ne_bytes())?;
    w.write_all(data)?;
    w.flush()
}

/// Simple token bucket.
pub struct RateLimiter {
    per_sec: u32,
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    pub fn new(per_sec: u32) -> Self {
        RateLimiter { per_sec, tokens: per_sec as f64, last: Instant::now() }
    }

    pub fn allow(&mut self) -> bool {
        let now = Instant::now();
        let el = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + el * self.per_sec as f64).min(self.per_sec as f64);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn cap(s: &mut String, n: usize) {
    util::truncate_utf8(s, n);
}

/// Turn an untrusted frame into a clean browser_activity event. `peer` is
/// the browser process as determined by the agent (not by the frame).
pub fn sanitize(frame: &[u8], peer: Option<Process>) -> Option<Event> {
    let v: serde_json::Value = serde_json::from_slice(frame).ok()?;
    if v.get("type").and_then(|t| t.as_str()) != Some("event") {
        return None;
    }
    let inner = v.get("event")?;
    let mut raw: Event = serde_json::from_value(inner.clone()).ok()?;
    if raw.class != EventClass::BrowserActivity || !matches!(raw.activity, Activity::Navigate | Activity::Download | Activity::ExtensionInstall) {
        return None;
    }
    let mut ev = Event::new(EventClass::BrowserActivity, raw.activity);
    // Keep the browser's timestamp only if it parses.
    if util::rfc3339_to_ns(&raw.time) != 0 {
        ev.time = raw.time.clone();
    }
    let mut b = raw.browser.take().unwrap_or_default();
    cap(&mut b.url, MAX_URL);
    for f in [&mut b.browser, &mut b.domain, &mut b.extension_id, &mut b.extension_name, &mut b.version, &mut b.install_type, &mut b.change] {
        cap(f, MAX_FIELD);
    }
    b.permissions.truncate(MAX_PERMS);
    for p in &mut b.permissions {
        cap(p, MAX_FIELD);
    }
    if !matches!(b.tab_id, serde_json::Value::Number(_) | serde_json::Value::Null) {
        b.tab_id = serde_json::Value::Null;
    }
    ev.browser = Some(b);
    if let Some(mut f) = raw.file.take() {
        cap(&mut f.path, MAX_URL);
        f.target_path.clear();
        f.sha256.clear(); // computed by the agent, never trusted from the browser
        ev.file = Some(f);
    }
    if let Some(mut d) = raw.download.take() {
        for x in [&mut d.filename, &mut d.mime, &mut d.danger, &mut d.state, &mut d.referrer_domain, &mut d.error] {
            cap(x, MAX_FIELD);
        }
        cap(&mut d.referrer, MAX_URL);
        if !matches!(d.id, serde_json::Value::Number(_) | serde_json::Value::Null) {
            d.id = serde_json::Value::Null;
        }
        ev.download = Some(d);
    }
    if let Some(n) = raw.navigation.take() {
        if n.to_string().len() <= MAX_FIELD {
            ev.navigation = Some(n);
        }
    }
    ev.process = peer;
    Some(ev)
}

/// Lazily hash a completed download (agent side, bounded).
pub fn hash_download(ev: &mut Event) {
    if ev.activity != Activity::Download {
        return;
    }
    if let Some(f) = ev.file.as_mut() {
        if !f.path.is_empty() {
            let p = std::path::Path::new(&f.path);
            if let Ok(m) = std::fs::metadata(p) {
                if m.is_file() {
                    f.size = m.len();
                    f.sha256 = util::sha256_file(p, 256 * 1024 * 1024).unwrap_or_default();
                }
            }
        }
    }
}

// ---------------------------------------------------------------- host side

/// Native messaging host main loop. Never talks to the server.
pub fn run_native_host(endpoint: &str) -> i32 {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut fwd = Forwarder::new(endpoint);
    let mut rl = RateLimiter::new(RATE_PER_SEC);
    loop {
        match read_frame(&mut input) {
            Ok(None) => break,
            Ok(Some(None)) => continue, // oversized: dropped
            Ok(Some(Some(frame))) => {
                let is_event = serde_json::from_slice::<serde_json::Value>(&frame)
                    .ok()
                    .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(|t| t == "event"))
                    .unwrap_or(false);
                if is_event && rl.allow() {
                    fwd.send(frame);
                }
            }
            Err(_) => break,
        }
    }
    fwd.flush();
    0
}

struct Forwarder {
    endpoint: String,
    pending: std::collections::VecDeque<Vec<u8>>,
    #[cfg(unix)]
    conn: Option<std::os::unix::net::UnixStream>,
    last_try: Option<Instant>,
}

impl Forwarder {
    fn new(endpoint: &str) -> Self {
        Forwarder {
            endpoint: endpoint.to_string(),
            pending: Default::default(),
            #[cfg(unix)]
            conn: None,
            last_try: None,
        }
    }

    fn send(&mut self, frame: Vec<u8>) {
        self.pending.push_back(frame);
        while self.pending.len() > HOST_BUFFER {
            self.pending.pop_front();
        }
        self.flush();
    }

    #[cfg(unix)]
    fn flush(&mut self) {
        use std::os::unix::net::UnixStream;
        if self.conn.is_none() {
            if self.last_try.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                return;
            }
            self.last_try = Some(Instant::now());
            match UnixStream::connect(&self.endpoint) {
                Ok(s) => {
                    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                    self.conn = Some(s);
                }
                Err(_) => return,
            }
        }
        while let Some(f) = self.pending.front() {
            let ok = self.conn.as_mut().is_some_and(|c| write_frame(c, f).is_ok());
            if !ok {
                self.conn = None;
                return;
            }
            self.pending.pop_front();
        }
    }

    /// Windows: one file per frame in the spool directory (agent polls it).
    #[cfg(not(unix))]
    fn flush(&mut self) {
        let dir = std::path::Path::new(&self.endpoint);
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        while let Some(f) = self.pending.pop_front() {
            let name = format!("{}.frame", util::new_id());
            let tmp = dir.join(format!("{name}.tmp"));
            if std::fs::write(&tmp, &f).is_err() || std::fs::rename(&tmp, dir.join(&name)).is_err() {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
        }
        let _ = self.last_try;
    }
}

// --------------------------------------------------------------- agent side

/// Spawn the agent-side receiver. Events go into the pipeline channel.
pub fn start_receiver(
    endpoint: String,
    tx: crossbeam_channel::Sender<Event>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<std::thread::JoinHandle<()>> {
    #[cfg(unix)]
    {
        unix_receiver::start(endpoint, tx, stop)
    }
    #[cfg(not(unix))]
    {
        spool_receiver::start(endpoint, tx, stop)
    }
}

#[cfg(unix)]
mod unix_receiver {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    const MAX_CONNS: usize = 16;

    pub fn start(endpoint: String, tx: crossbeam_channel::Sender<Event>, stop: Arc<AtomicBool>) -> io::Result<std::thread::JoinHandle<()>> {
        let path = std::path::Path::new(&endpoint);
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))?;
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        // Any local user's browser must be able to connect; the protocol
        // only accepts telemetry frames.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;
        let active = Arc::new(AtomicUsize::new(0));
        std::thread::Builder::new().name("browser-ipc".into()).spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((s, _)) => {
                        if active.load(Ordering::Relaxed) >= MAX_CONNS {
                            continue; // dropped: too many concurrent hosts
                        }
                        active.fetch_add(1, Ordering::Relaxed);
                        let (tx, stop, active) = (tx.clone(), stop.clone(), active.clone());
                        let _ = std::thread::Builder::new().name("browser-conn".into()).spawn(move || {
                            serve(s, tx, &stop);
                            active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(200)),
                    Err(e) => {
                        log::warn!("browser ipc accept: {e}");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        })
    }

    fn serve(s: UnixStream, tx: crossbeam_channel::Sender<Event>, stop: &AtomicBool) {
        let _ = s.set_nonblocking(false);
        let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
        let peer = peer_browser(&s);
        let mut rl = RateLimiter::new(RATE_PER_SEC);
        let mut r = io::BufReader::new(s);
        while !stop.load(Ordering::Relaxed) {
            match read_frame(&mut r) {
                Ok(None) => return,
                Ok(Some(None)) => continue,
                Ok(Some(Some(frame))) => {
                    if !rl.allow() {
                        continue;
                    }
                    if let Some(mut ev) = sanitize(&frame, peer.clone()) {
                        hash_download(&mut ev);
                        let _ = tx.try_send(ev);
                    }
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                Err(_) => return,
            }
        }
    }

    /// The browser is the parent of the connecting native host. Determined
    /// from kernel peer credentials, not from anything the client sends.
    #[cfg(target_os = "linux")]
    fn peer_browser(s: &UnixStream) -> Option<Process> {
        use std::os::fd::AsRawFd;
        // SAFETY: zeroed ucred is valid output storage of the stated size.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
        if rc != 0 || cred.pid <= 0 {
            return None;
        }
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", cred.pid)).ok()?;
        let after = stat.get(stat.rfind(')')? + 1..)?;
        let ppid: u32 = after.split_whitespace().nth(1)?.parse().ok()?;
        Some(Process { pid: ppid, ..Default::default() })
    }

    #[cfg(not(target_os = "linux"))]
    fn peer_browser(s: &UnixStream) -> Option<Process> {
        use std::os::fd::AsRawFd;
        // macOS: LOCAL_PEERPID (SOL_LOCAL=0, LOCAL_PEERPID=2) gives the host
        // pid; the pipeline's process table resolves it and its parent.
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: pid is valid output storage of the stated size.
        let rc = unsafe { libc::getsockopt(s.as_raw_fd(), 0, 2, &mut pid as *mut _ as *mut libc::c_void, &mut len) };
        if rc != 0 || pid <= 0 {
            return None;
        }
        Some(Process { pid: pid as u32, ..Default::default() })
    }
}

#[cfg(not(unix))]
mod spool_receiver {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const MAX_FILES_PER_POLL: usize = 400;

    pub fn start(endpoint: String, tx: crossbeam_channel::Sender<Event>, stop: Arc<AtomicBool>) -> io::Result<std::thread::JoinHandle<()>> {
        std::fs::create_dir_all(&endpoint)?;
        std::thread::Builder::new().name("browser-spool".into()).spawn(move || {
            let dir = std::path::PathBuf::from(endpoint);
            while !stop.load(Ordering::Relaxed) {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    let mut files: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "frame")).collect();
                    files.sort();
                    for p in files.into_iter().take(MAX_FILES_PER_POLL) {
                        let ok_size = std::fs::metadata(&p).map(|m| m.len() as usize <= MAX_FRAME).unwrap_or(false);
                        if ok_size {
                            if let Ok(frame) = std::fs::read(&p) {
                                if let Some(mut ev) = sanitize(&frame, None) {
                                    hash_download(&mut ev);
                                    let _ = tx.try_send(ev);
                                }
                            }
                        }
                        let _ = std::fs::remove_file(&p);
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip_and_oversize() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"type\":\"ping\"}").unwrap();
        buf.extend_from_slice(&((MAX_FRAME + 1) as u32).to_ne_bytes());
        buf.extend(std::iter::repeat_n(b'x', MAX_FRAME + 1));
        write_frame(&mut buf, b"{}").unwrap();
        let mut r = io::Cursor::new(buf);
        assert_eq!(read_frame(&mut r).unwrap(), Some(Some(b"{\"type\":\"ping\"}".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), Some(None));
        assert_eq!(read_frame(&mut r).unwrap(), Some(Some(b"{}".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), None);
    }

    #[test]
    fn sanitizes_untrusted_events() {
        let long = "a".repeat(10_000);
        let frame = serde_json::json!({"type":"event","v":1,"event":{
            "id":"attacker-id","agent_id":"spoof","time":"2026-12-01T00:00:00.000Z","class":"browser_activity","activity":"extension_install","severity":4,
            "browser":{"browser":"chrome","url": format!("https://x/{long}"),"domain":"x","tab_id":"bad","change":"uninstall","extension_id":"abc","permissions":["tabs"]},
            "file":{"path":"/tmp/a.exe","sha256":"forged"},
            "download":{"id":3,"filename":"a.exe","mime":"application/x-msdownload","danger":"file"},
            "process":{"pid":1,"path":"/forged"},
            "finding":{"rule_id":"x"}
        }});
        let ev = sanitize(frame.to_string().as_bytes(), Some(Process { pid: 77, ..Default::default() })).unwrap();
        assert_ne!(ev.id, "attacker-id");
        assert!(ev.agent_id.is_empty());
        assert_eq!(ev.severity, 0);
        assert_eq!(ev.time, "2026-12-01T00:00:00.000Z");
        let b = ev.browser.as_ref().unwrap();
        assert_eq!(b.change, "uninstall");
        assert!(b.url.len() <= MAX_URL);
        assert!(b.tab_id.is_null());
        assert!(ev.file.as_ref().unwrap().sha256.is_empty());
        assert_eq!(ev.download.as_ref().unwrap().danger, "file");
        assert_eq!(ev.process.as_ref().unwrap().pid, 77);
        assert!(ev.finding.is_none());
        // Wrong class/activity and non-event frames are dropped.
        assert!(sanitize(br#"{"type":"event","event":{"class":"process_activity","activity":"launch"}}"#, None).is_none());
        assert!(sanitize(br#"{"type":"event","event":{"class":"browser_activity","activity":"kill"}}"#, None).is_none());
        assert!(sanitize(br#"{"type":"hello"}"#, None).is_none());
        assert!(sanitize(b"\xff\xfe", None).is_none());
    }

    #[test]
    fn rate_limiter_caps_bursts() {
        let mut rl = RateLimiter::new(10);
        let allowed = (0..100).filter(|_| rl.allow()).count();
        assert!((10..=12).contains(&allowed), "{allowed}");
    }

    #[cfg(unix)]
    #[test]
    fn socket_end_to_end() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        let path = std::env::temp_dir().join(format!("sentinel-br-{}-{}", std::process::id(), util::now_ns())).join("b.sock");
        let (tx, rx) = crossbeam_channel::bounded(16);
        let stop = Arc::new(AtomicBool::new(false));
        let h = start_receiver(path.display().to_string(), tx, stop.clone()).unwrap();
        let mut f = Forwarder::new(&path.display().to_string());
        f.send(br#"{"type":"event","event":{"class":"browser_activity","activity":"navigate","browser":{"browser":"firefox","domain":"example.com"}}}"#.to_vec());
        let ev = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ev.browser.unwrap().domain, "example.com");
        // Peer is this test process; its parent is reported as the browser.
        #[cfg(target_os = "linux")]
        assert!(ev.process.unwrap().pid > 0);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        h.join().unwrap();
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }
}
