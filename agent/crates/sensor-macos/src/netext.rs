//! Local hub for the Network Extension system extension (agent/macos-netext). The extension
//! connects to a root-only unix socket and streams NDJSON flow/DNS records; the agent pushes a
//! blocklist back on the same connection. Works in both ES and standard mode.

use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::out::Out;
use crate::parse::domain_of;

pub(crate) struct NetExtHub {
    clients: Mutex<Vec<UnixStream>>,
    blocklist: Mutex<Value>,
    pub connected: Arc<AtomicBool>,
    out: Out,
    path: PathBuf,
}

impl NetExtHub {
    pub fn start(path: PathBuf, out: Out, stop: Arc<AtomicBool>) -> anyhow::Result<Arc<NetExtHub>> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
        }
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?; // root only
        listener.set_nonblocking(true)?;
        let hub = Arc::new(NetExtHub {
            clients: Mutex::new(Vec::new()),
            blocklist: Mutex::new(json!({"t": "blocklist", "version": 0, "domains": [], "ips": []})),
            connected: Arc::new(AtomicBool::new(false)),
            out,
            path,
        });
        let h = hub.clone();
        std::thread::Builder::new().name("sentinel-netext".into()).spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((s, _)) => h.clone().on_connect(s),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(200)),
                    Err(_) => std::thread::sleep(std::time::Duration::from_secs(1)),
                }
            }
            let _ = std::fs::remove_file(&h.path);
        })?;
        Ok(hub)
    }

    fn on_connect(self: Arc<Self>, s: UnixStream) {
        let _ = s.set_nonblocking(false);
        // Only root (the system extension) may talk to the agent.
        let (mut uid, mut gid) = (u32::MAX, u32::MAX);
        if unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } != 0 || uid != 0 {
            log::warn!("sensor-macos: rejected non-root netext connection (uid {uid})");
            return;
        }
        let Ok(mut w) = s.try_clone() else { return };
        let bl = self.blocklist.lock().unwrap().clone();
        let _ = writeln!(w, "{bl}");
        self.clients.lock().unwrap().push(w);
        self.connected.store(true, Ordering::Relaxed);
        let hub = self.clone();
        let _ = std::thread::Builder::new().name("sentinel-netext-rx".into()).spawn(move || {
            let reader = BufReader::new(s).take_lines();
            for line in reader {
                if line.len() > 64 * 1024 {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    hub.on_record(&v);
                }
            }
            let mut c = hub.clients.lock().unwrap();
            c.retain(|x| x.peer_addr().is_ok());
            hub.connected.store(!c.is_empty(), Ordering::Relaxed);
        });
    }

    fn on_record(&self, v: &Value) {
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let pid = v.get("pid").and_then(|x| x.as_u64()).unwrap_or(0);
        let path = s("path");
        let name = path.rsplit('/').next().unwrap_or("").to_string();
        let process = json!({ "pid": pid, "path": path, "name": name, "signer": s("signing_id") });
        let blocked = s("verdict") == "block";
        match v.get("t").and_then(|x| x.as_str()) {
            Some("flow") => {
                let dir = if s("dir") == "in" { "inbound" } else { "outbound" };
                self.out.emit(
                    "network_activity",
                    if blocked { "block" } else if dir == "inbound" { "accept" } else { "connect" },
                    if blocked { 2 } else { 0 },
                    None,
                    Some(process),
                    None,
                    vec![(
                        "network",
                        json!({ "direction": dir, "protocol": s("proto"), "src_ip": "", "src_port": 0,
                                "dst_ip": s("dst_ip"), "dst_port": v.get("dst_port").and_then(|x| x.as_u64()).unwrap_or(0), "hostname": s("host") }),
                    )],
                );
            }
            Some("dns") => {
                let answers = v.get("answers").cloned().unwrap_or(json!([]));
                self.out.emit(
                    "dns_activity",
                    "query",
                    if blocked { 2 } else { 0 },
                    None,
                    Some(process),
                    None,
                    vec![("dns", json!({ "query": domain_of(&s("q")), "rtype": s("rtype"), "answers": answers }))],
                );
            }
            _ => {}
        }
    }

    /// Replace the blocklist enforced by the extension.
    pub fn set_blocklist(&self, domains: Vec<String>, ips: Vec<String>) {
        let ver = self.blocklist.lock().unwrap().get("version").and_then(|x| x.as_u64()).unwrap_or(0) + 1;
        let msg = json!({"t": "blocklist", "version": ver, "domains": domains, "ips": ips});
        *self.blocklist.lock().unwrap() = msg.clone();
        let mut c = self.clients.lock().unwrap();
        c.retain_mut(|s| writeln!(s, "{msg}").is_ok());
        self.connected.store(!c.is_empty(), Ordering::Relaxed);
    }
}

/// Minimal line iterator that tolerates invalid UTF-8.
trait TakeLines {
    fn take_lines(self) -> Lines<Self>
    where
        Self: Sized;
}
impl<R: BufRead> TakeLines for R {
    fn take_lines(self) -> Lines<R> {
        Lines(self)
    }
}
struct Lines<R>(R);
impl<R: BufRead> Iterator for Lines<R> {
    type Item = String;
    fn next(&mut self) -> Option<String> {
        let mut buf = Vec::new();
        match self.0.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(String::from_utf8_lossy(&buf).trim_end().to_string()),
        }
    }
}
