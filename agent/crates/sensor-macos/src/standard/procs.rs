//! Process, accounting and socket collection for standard mode.
//!
//! * `run_proc_loop`: kqueue `EVFILT_PROC` (EXEC/EXIT/FORK) on known pids plus a `proc_listallpids`
//!   diff every 250 ms. Anything that lives and dies between two polls and is not caught by
//!   accounting is invisible: this is the main coverage gap against Endpoint Security.
//! * `run_acct_loop`: tails BSD process accounting (`accton`). Records are written when a process
//!   exits and carry no pid, so launches found only here are marked best effort.
//! * `run_net_loop`: libproc socket enumeration every 2 s.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use super::{Ctx, Snap};
use crate::common::rfc3339_from_unix_ns;
use crate::parse::{acct_plausible, parse_acct, parse_procargs2, parse_socket_fdinfo, ACCT_RECORD_SIZE, AFORK, TSI_S_ESTABLISHED};
use crate::sensor::cwd_of;

const PROC_PIDFDVNODEPATHINFO: i32 = 2;
const PROC_PIDFDSOCKETINFO: i32 = 3;

fn sleep_interruptible(ctx: &Ctx, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !ctx.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(50).min(d));
    }
}

fn list_pids() -> Vec<i32> {
    unsafe {
        let n = libc::proc_listallpids(std::ptr::null_mut(), 0);
        if n <= 0 {
            return Vec::new();
        }
        let mut v = vec![0i32; n as usize + 64];
        let got = libc::proc_listallpids(v.as_mut_ptr() as *mut c_void, (v.len() * 4) as i32);
        if got <= 0 {
            return Vec::new();
        }
        v.truncate(got as usize);
        v.retain(|p| *p > 0);
        v
    }
}

fn pid_path(pid: i32) -> String {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if n <= 0 {
        return String::new();
    }
    String::from_utf8_lossy(&buf[..n as usize]).into_owned()
}

fn procargs(pid: i32, buf: &mut Vec<u8>) -> Option<(String, Vec<String>)> {
    if buf.len() < 1 << 20 {
        buf.resize(1 << 20, 0);
    }
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut len = buf.len();
    let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr() as *mut c_void, &mut len, std::ptr::null_mut(), 0) };
    if rc != 0 {
        return None;
    }
    parse_procargs2(&buf[..len])
}

/// Snapshot a live process via libproc. None when it already exited or is not readable.
pub(super) fn snapshot(pid: i32, abuf: &mut Vec<u8>) -> Option<Snap> {
    let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let sz = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, &mut bsd as *mut _ as *mut c_void, sz) };
    if n != sz {
        return None;
    }
    let mut path = pid_path(pid);
    let (exe, args) = procargs(pid, abuf).unwrap_or_default();
    if path.is_empty() {
        path = exe;
    }
    let start_ns = bsd.pbi_start_tvsec as i128 * 1_000_000_000 + bsd.pbi_start_tvusec as i128 * 1_000;
    Some(Snap { pid, ppid: bsd.pbi_ppid as i32, uid: bsd.pbi_uid, start_ns, path, args, cwd: cwd_of(pid).unwrap_or_default() })
}

/// Paths of vnode (regular file and directory) fds that `pid` has open.
pub(super) fn open_vnode_paths(pid: i32) -> Vec<String> {
    let mut out = Vec::new();
    for (fd, ty) in list_fds(pid) {
        if ty != libc::PROX_FDTYPE_VNODE as u32 {
            continue;
        }
        // struct vnode_fdinfowithpath { proc_fileinfo pfi (24); vnode_info (152); char path[1024] }
        let mut buf = vec![0u8; 1200];
        let n = unsafe { libc::proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, buf.as_mut_ptr() as *mut c_void, buf.len() as i32) };
        if n < 176 + 2 {
            continue;
        }
        let p = &buf[176..n as usize];
        if let Some(end) = p.iter().position(|b| *b == 0) {
            if end > 0 {
                out.push(String::from_utf8_lossy(&p[..end]).into_owned());
            }
        }
    }
    out
}

fn list_fds(pid: i32) -> Vec<(i32, u32)> {
    unsafe {
        let need = libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
        if need <= 0 {
            return Vec::new();
        }
        let esz = std::mem::size_of::<libc::proc_fdinfo>();
        let cap = need as usize / esz + 16;
        let mut v: Vec<libc::proc_fdinfo> = vec![std::mem::zeroed(); cap];
        let got = libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, v.as_mut_ptr() as *mut c_void, (cap * esz) as i32);
        if got <= 0 {
            return Vec::new();
        }
        v.truncate(got as usize / esz);
        v.into_iter().map(|f| (f.proc_fd, f.proc_fdtype)).collect()
    }
}

fn comm10(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or("");
    name.chars().take(10).collect()
}

fn remember_launch(ctx: &Ctx, s: &Snap) {
    let mut r = ctx.recent.lock().unwrap();
    if r.len() >= 4096 {
        r.pop_front();
    }
    r.push_back((comm10(&s.path), s.uid, (s.start_ns / 1_000_000_000) as i64));
}

fn on_exit(ctx: &Ctx, pid: i32) {
    if let Some(s) = ctx.procs.lock().unwrap().remove(&pid) {
        let pj = ctx.proc_json(&s);
        ctx.out.emit("process_activity", "terminate", 0, None, Some(pj), None, vec![]);
    }
}

pub(super) fn run_proc_loop(ctx: Arc<Ctx>) {
    let self_pid = std::process::id() as i32;
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        log::warn!("sensor-macos: kqueue failed, falling back to polling only");
    }
    let mut abuf: Vec<u8> = Vec::new();
    let mut known: HashSet<i32> = HashSet::new();
    let mut first = true;
    let mut last_diff = Instant::now() - Duration::from_secs(1);

    let register = |pid: i32| {
        if kq < 0 {
            return;
        }
        let ev = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
            fflags: libc::NOTE_EXEC | libc::NOTE_EXIT | libc::NOTE_FORK,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
    };

    while !ctx.stop.load(Ordering::Relaxed) {
        if kq >= 0 {
            let mut evs: [libc::kevent; 64] = unsafe { std::mem::zeroed() };
            let ts = libc::timespec { tv_sec: 0, tv_nsec: 250_000_000 };
            let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, evs.as_mut_ptr(), 64, &ts) };
            for ev in evs.iter().take(n.max(0) as usize) {
                let pid = ev.ident as i32;
                if ev.fflags & libc::NOTE_EXIT != 0 {
                    known.remove(&pid);
                    on_exit(&ctx, pid);
                } else if ev.fflags & libc::NOTE_EXEC != 0 && pid != self_pid {
                    if let Some(s) = snapshot(pid, &mut abuf) {
                        remember_launch(&ctx, &s);
                        ctx.procs.lock().unwrap().insert(pid, s.clone());
                        ctx.emit_launch(&s, true);
                    }
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }
        if last_diff.elapsed() < Duration::from_millis(250) {
            continue;
        }
        last_diff = Instant::now();

        let pids = list_pids();
        let now: HashSet<i32> = pids.iter().copied().collect();
        for pid in &pids {
            if known.contains(pid) {
                continue;
            }
            known.insert(*pid);
            if *pid == self_pid {
                continue;
            }
            register(*pid);
            if let Some(s) = snapshot(*pid, &mut abuf) {
                ctx.procs.lock().unwrap().insert(*pid, s.clone());
                if !first {
                    remember_launch(&ctx, &s);
                    ctx.emit_launch(&s, false);
                }
            }
        }
        let gone: Vec<i32> = known.iter().filter(|p| !now.contains(p)).copied().collect();
        for pid in gone {
            known.remove(&pid);
            on_exit(&ctx, pid);
        }
        first = false;
    }
    if kq >= 0 {
        unsafe { libc::close(kq) };
    }
}

// ---------- process accounting ----------

pub(super) fn run_acct_loop(ctx: Arc<Ctx>) {
    const PATH: &str = "/var/account/acct";
    if unsafe { libc::geteuid() } != 0 {
        log::warn!("sensor-macos: process accounting needs root; disabled");
        return;
    }
    let _ = std::fs::create_dir_all("/var/account");
    if !std::path::Path::new(PATH).exists() {
        let _ = std::fs::File::create(PATH);
    }
    // Enable accounting (idempotent). Needs root.
    match std::process::Command::new("/usr/sbin/accton").arg(PATH).status() {
        Ok(s) if s.success() => {}
        other => {
            log::warn!("sensor-macos: accton {PATH} failed ({other:?}); process accounting disabled");
            return;
        }
    }
    // Start at the current end, on a record boundary: never replay history from before the agent started.
    let sz = ACCT_RECORD_SIZE;
    let mut pos = std::fs::metadata(PATH).map(|m| m.len()).unwrap_or(0) / sz as u64 * sz as u64;
    let mut carry: Vec<u8> = Vec::new();

    while !ctx.stop.load(Ordering::Relaxed) {
        sleep_interruptible(&ctx, Duration::from_secs(1));
        let Ok(meta) = std::fs::metadata(PATH) else { continue };
        let len = meta.len();
        if len < pos {
            pos = 0; // rotated or truncated
            carry.clear();
        }
        if len == pos {
            continue;
        }
        let Ok(mut f) = std::fs::File::open(PATH) else { continue };
        let _ = f.seek(SeekFrom::Start(pos));
        let want = (len - pos).min(4 * 1024 * 1024) as usize;
        let mut buf = vec![0u8; want];
        let Ok(n) = f.read(&mut buf) else { continue };
        pos += n as u64;
        carry.extend_from_slice(&buf[..n]);
        let mut off = 0;
        while carry.len() - off >= sz {
            if let Some(r) = parse_acct(&carry[off..off + sz]) {
                off += sz;
                if !acct_plausible(&r) || r.flag & AFORK != 0 {
                    continue;
                }
                let dup = {
                    let mut rc = ctx.recent.lock().unwrap();
                    if let Some(i) = rc.iter().position(|(c, u, t)| *c == r.comm && *u == r.uid && (*t - r.btime).abs() <= 1) {
                        rc.remove(i);
                        true
                    } else {
                        false
                    }
                };
                if dup {
                    continue;
                }
                let start_ns = r.btime as i128 * 1_000_000_000;
                let pj = json!({
                    "pid": 0, "ppid": 0, "name": r.comm, "path": "",
                    "cmd_line": format!("[acct] {}", r.comm), "cwd": "",
                    "user": ctx.user(r.uid), "start_time": rfc3339_from_unix_ns(start_ns),
                });
                ctx.out.emit("process_activity", "launch", 0, Some(start_ns), Some(pj), None, vec![]);
            } else {
                off += sz;
            }
        }
        carry.drain(..off);
    }
}

// ---------- sockets ----------

fn ignorable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_unspecified(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unspecified(),
    }
}

pub(super) fn run_net_loop(ctx: Arc<Ctx>) {
    let self_pid = std::process::id() as i32;
    type Key = (i32, u16, IpAddr, u16);
    let mut seen: HashSet<Key> = HashSet::new();
    let mut first = true;
    while !ctx.stop.load(Ordering::Relaxed) {
        if ctx.netext_connected.load(Ordering::Relaxed) {
            // The Network Extension reports flows with better fidelity.
            seen.clear();
            first = true;
            sleep_interruptible(&ctx, Duration::from_secs(2));
            continue;
        }
        let mut cur: HashMap<Key, (u16, IpAddr)> = HashMap::new();
        for pid in list_pids() {
            if pid == self_pid {
                continue;
            }
            for (fd, ty) in list_fds(pid) {
                if ty != libc::PROX_FDTYPE_SOCKET as u32 {
                    continue;
                }
                let mut buf = vec![0u8; 1024];
                let n = unsafe { libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr() as *mut c_void, buf.len() as i32) };
                if n <= 0 {
                    continue;
                }
                let Some(s) = parse_socket_fdinfo(&buf[..n as usize]) else { continue };
                if s.state != TSI_S_ESTABLISHED || s.remote_port == 0 || ignorable(&s.remote_ip) {
                    continue;
                }
                cur.insert((pid, s.local_port, s.remote_ip, s.remote_port), (s.local_port, s.local_ip));
            }
        }
        if !first {
            for (k, (lport, lip)) in &cur {
                if seen.contains(k) {
                    continue;
                }
                let pj = match ctx.procs.lock().unwrap().get(&k.0) {
                    Some(s) => ctx.proc_json(s),
                    None => {
                        let p = pid_path(k.0);
                        json!({ "pid": k.0, "path": p, "name": p.rsplit('/').next().unwrap_or("") })
                    }
                };
                ctx.out.emit(
                    "network_activity",
                    "connect",
                    0,
                    None,
                    Some(pj),
                    None,
                    vec![(
                        "network",
                        json!({ "direction": "outbound", "protocol": "tcp", "src_ip": lip.to_string(), "src_port": lport,
                                "dst_ip": k.2.to_string(), "dst_port": k.3, "hostname": "" }),
                    )],
                );
            }
        }
        seen = cur.keys().copied().collect();
        first = false;
        sleep_interruptible(&ctx, Duration::from_secs(2));
    }
}

#[allow(unused)]
fn _cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// The libproc buffers are read at hand-written offsets: check them against this live process.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_socket_offsets() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_srv, _) = l.accept().unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&c);
        let mut buf = vec![0u8; 1024];
        let n = unsafe { libc::proc_pidfdinfo(std::process::id() as i32, fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr() as *mut c_void, buf.len() as i32) };
        assert!(n > 0);
        let s = parse_socket_fdinfo(&buf[..n as usize]).unwrap();
        assert_eq!(s.family, libc::AF_INET);
        assert_eq!(s.state, TSI_S_ESTABLISHED);
        assert_eq!((s.local_ip, s.local_port), (c.local_addr().unwrap().ip(), c.local_addr().unwrap().port()));
        assert_eq!((s.remote_ip, s.remote_port), (l.local_addr().unwrap().ip(), l.local_addr().unwrap().port()));
    }

    #[test]
    fn live_vnode_cwd_and_snapshot() {
        let pid = std::process::id() as i32;
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        let _f = std::fs::File::open(&exe).unwrap();
        let exe = exe.to_string_lossy().into_owned();
        assert!(open_vnode_paths(pid).contains(&exe));
        assert_eq!(cwd_of(pid).unwrap(), std::env::current_dir().unwrap().canonicalize().unwrap().to_string_lossy());
        let s = snapshot(pid, &mut Vec::new()).unwrap();
        assert_eq!((s.path, s.ppid), (exe, unsafe { libc::getppid() }));
        assert_eq!(s.args, std::env::args().collect::<Vec<_>>());
        assert!(list_pids().contains(&pid));
    }
}
