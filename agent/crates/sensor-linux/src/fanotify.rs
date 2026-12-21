//! File telemetry via fanotify (needs CAP_SYS_ADMIN).
//!
//! Preferred mode (Linux >= 5.9): one notification group with
//! `FAN_REPORT_DFID_NAME`, filesystem marks, events `FAN_CREATE |
//! FAN_CLOSE_WRITE`; paths are rebuilt from the parent directory handle via
//! `open_by_handle_at` plus the entry name.
//! Fallback (older kernels): fd-based group with mount marks and
//! `FAN_CLOSE_WRITE` only. If neither works, file telemetry is skipped.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use crossbeam_channel::Sender;
use edr_core::event::{Activity, Event, EventClass, FileInfo, Process};
use edr_core::util;

// Stable kernel ABI values (include/uapi/linux/fanotify.h).
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
const FAN_CREATE: u64 = 0x0000_0100;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
const FAN_ONDIR: u64 = 0x4000_0000;
const FAN_CLOEXEC: u32 = 0x1;
const FAN_CLASS_NOTIF: u32 = 0x0;
const FAN_REPORT_DIR_FID: u32 = 0x400;
const FAN_REPORT_NAME: u32 = 0x800;
const FAN_MARK_ADD: u32 = 0x1;
const FAN_MARK_MOUNT: u32 = 0x10;
const FAN_MARK_FILESYSTEM: u32 = 0x100;
const FANOTIFY_METADATA_VERSION: u8 = 3;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;
const META_LEN: usize = 24;

/// Files larger than this are reported without a hash.
pub const MAX_HASH_BYTES: u64 = 16 * 1024 * 1024;

pub const DEFAULT_WATCH: &[&str] = &[
    "/etc", "/tmp", "/var/tmp", "/dev/shm", "/root", "/home", "/usr/local/bin", "/usr/bin", "/usr/sbin", "/var/spool/cron", "/lib/systemd/system",
    "/usr/lib/systemd/system",
];

enum Mode {
    /// Dir-handle mode; fsid -> directory fd on that filesystem.
    Fid(HashMap<[i32; 2], OwnedFd>),
    Fd,
}

pub struct FileSensor {
    fd: OwnedFd,
    mode: Mode,
    watch: Vec<String>,
}

fn init(flags: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; fd ownership taken below.
    let fd = unsafe { libc::fanotify_init(flags, (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh fd we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn mark(fd: RawFd, flags: u32, mask: u64, path: &str) -> io::Result<()> {
    let c = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: valid fd and NUL-terminated path.
    let rc = unsafe { libc::fanotify_mark(fd, flags, mask, libc::AT_FDCWD, c.as_ptr()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn fsid_of(fd: RawFd) -> Option<[i32; 2]> {
    // SAFETY: zeroed statfs is valid output storage.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and out pointer.
    if unsafe { libc::fstatfs(fd, &mut st) } != 0 {
        return None;
    }
    // fsid_t is `struct { int val[2]; }` with private fields in libc.
    // SAFETY: fsid_t is repr(C) and exactly two c_ints.
    Some(unsafe { std::ptr::read(&st.f_fsid as *const libc::fsid_t as *const [i32; 2]) })
}

impl FileSensor {
    pub fn open(watch: &[String]) -> io::Result<FileSensor> {
        let existing: Vec<String> = watch.iter().filter(|p| std::path::Path::new(p).is_dir()).cloned().collect();
        if existing.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no watch paths exist"));
        }
        // Preferred: FID mode with create + close_write.
        if let Ok(fd) = init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_REPORT_DIR_FID | FAN_REPORT_NAME) {
            let mut dirs = HashMap::new();
            for p in &existing {
                if mark(fd.as_raw_fd(), FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_CREATE | FAN_CLOSE_WRITE, p).is_ok() {
                    if let Ok(f) = File::open(p) {
                        let owned: OwnedFd = f.into();
                        if let Some(id) = fsid_of(owned.as_raw_fd()) {
                            dirs.entry(id).or_insert(owned);
                        }
                    }
                }
            }
            if !dirs.is_empty() {
                return Ok(FileSensor { fd, mode: Mode::Fid(dirs), watch: existing });
            }
        }
        // Fallback: fd mode, close_write on the mounts holding the paths.
        let fd = init(FAN_CLASS_NOTIF | FAN_CLOEXEC)?;
        let mut any = false;
        for p in &existing {
            any |= mark(fd.as_raw_fd(), FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_CLOSE_WRITE, p).is_ok();
        }
        if !any {
            return Err(io::Error::other("fanotify_mark failed for every watch path"));
        }
        Ok(FileSensor { fd, mode: Mode::Fd, watch: existing })
    }

    pub fn mode_name(&self) -> &'static str {
        match self.mode {
            Mode::Fid(_) => "fanotify-fid",
            Mode::Fd => "fanotify-fd",
        }
    }

    fn watched(&self, path: &str) -> bool {
        self.watch.iter().any(|w| path == w || (path.starts_with(w.as_str()) && path.as_bytes().get(w.len()) == Some(&b'/')))
    }

    /// Wait up to 500 ms and read one buffer of events.
    fn read_events(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, 500) };
        if r <= 0 {
            return Ok(0);
        }
        // SAFETY: buf is valid for writes of buf.len() bytes.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(0),
                _ => Err(e),
            };
        }
        Ok(n as usize)
    }

    fn resolve_fid(dirs: &HashMap<[i32; 2], OwnedFd>, info: &[u8]) -> Option<String> {
        // fanotify_event_info_fid: hdr(4) fsid(8) file_handle{u32 bytes, i32 type, f_handle[bytes]} name\0
        let fsid = [i32::from_ne_bytes(info.get(4..8)?.try_into().ok()?), i32::from_ne_bytes(info.get(8..12)?.try_into().ok()?)];
        let hbytes = u32::from_ne_bytes(info.get(12..16)?.try_into().ok()?) as usize;
        if hbytes > 128 {
            return None;
        }
        let handle_end = 20 + hbytes;
        let handle = info.get(12..handle_end)?;
        let name_raw = info.get(handle_end..)?;
        let name_len = name_raw.iter().position(|b| *b == 0)?;
        let name = std::str::from_utf8(&name_raw[..name_len]).ok()?;
        let mount_fd = dirs.get(&fsid)?;
        // struct file_handle must be 4-byte aligned: copy into an aligned buffer.
        let mut aligned = vec![0u32; handle.len().div_ceil(4)];
        // SAFETY: `aligned` has at least handle.len() bytes.
        unsafe { std::ptr::copy_nonoverlapping(handle.as_ptr(), aligned.as_mut_ptr() as *mut u8, handle.len()) };
        // SAFETY: valid mount fd and a properly laid out file_handle.
        let dfd = unsafe { libc::syscall(libc::SYS_open_by_handle_at, mount_fd.as_raw_fd(), aligned.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if dfd < 0 {
            return None;
        }
        // SAFETY: fresh fd we own.
        let dfd = unsafe { OwnedFd::from_raw_fd(dfd as RawFd) };
        let dir = std::fs::read_link(format!("/proc/self/fd/{}", dfd.as_raw_fd())).ok()?;
        Some(if name == "." { dir.display().to_string() } else { dir.join(name).display().to_string() })
    }

    /// Parse a buffer of events into (mask, pid, path, open fd for fd-mode).
    fn parse(&self, b: &[u8], out: &mut Vec<(u64, i32, String, Option<OwnedFd>)>) -> bool {
        let mut overflow = false;
        let mut off = 0;
        while off + META_LEN <= b.len() {
            let ev = &b[off..];
            let len = u32::from_ne_bytes([ev[0], ev[1], ev[2], ev[3]]) as usize;
            if len < META_LEN || off + len > b.len() || ev[4] != FANOTIFY_METADATA_VERSION {
                break;
            }
            let meta_len = u16::from_ne_bytes([ev[6], ev[7]]) as usize;
            let mask = u64::from_ne_bytes(ev[8..16].try_into().unwrap_or([0; 8]));
            let fd = i32::from_ne_bytes(ev[16..20].try_into().unwrap_or([0; 4]));
            let pid = i32::from_ne_bytes(ev[20..24].try_into().unwrap_or([0; 4]));
            // Take ownership of any fd immediately so it is always closed.
            // SAFETY: the kernel handed us this fd in the event.
            let owned = if fd >= 0 { Some(unsafe { OwnedFd::from_raw_fd(fd) }) } else { None };
            if mask & FAN_Q_OVERFLOW != 0 {
                overflow = true;
            } else if mask & FAN_ONDIR == 0 {
                let path = match (&self.mode, &owned) {
                    (Mode::Fd, Some(f)) => std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok().map(|p| p.display().to_string()),
                    (Mode::Fid(dirs), _) => {
                        let mut found = None;
                        let mut io = meta_len.max(META_LEN);
                        while io + 4 <= len {
                            let ty = ev[io];
                            let ilen = u16::from_ne_bytes([ev[io + 2], ev[io + 3]]) as usize;
                            if ilen < 4 || io + ilen > len {
                                break;
                            }
                            if ty == FAN_EVENT_INFO_TYPE_DFID_NAME {
                                found = Self::resolve_fid(dirs, &ev[io..io + ilen]);
                                break;
                            }
                            io += ilen;
                        }
                        found
                    }
                    _ => None,
                };
                if let Some(p) = path {
                    if self.watched(&p) {
                        out.push((mask, pid, p, owned));
                    }
                }
            }
            off += len;
        }
        overflow
    }
}

fn file_event(mask: u64, pid: i32, path: String, fd: Option<OwnedFd>) -> Event {
    let activity = if mask & FAN_CREATE != 0 { Activity::Create } else { Activity::Modify };
    let mut e = Event::new(EventClass::FileActivity, activity);
    e.os = "linux".into();
    let mut info = FileInfo { path, ..Default::default() };
    // Hash from the event fd when we have one (no TOCTOU on the path),
    // otherwise reopen the path. Bounded by MAX_HASH_BYTES.
    let file = match fd {
        Some(f) => Some(File::from(f)),
        None if mask & FAN_CLOSE_WRITE != 0 => File::open(&info.path).ok(),
        None => None,
    };
    if let Some(f) = file {
        if let Ok(m) = f.metadata() {
            if m.is_file() {
                info.size = m.len();
                if m.len() <= MAX_HASH_BYTES && mask & FAN_CLOSE_WRITE != 0 {
                    info.sha256 = util::sha256_reader(&f, MAX_HASH_BYTES).unwrap_or_default();
                }
            }
        }
    }
    e.file = Some(info);
    if pid > 0 {
        e.process = Some(Process { pid: pid as u32, ..Default::default() });
    }
    e
}

pub fn start(sensor: FileSensor, tx: Sender<Event>, stop: Arc<AtomicBool>, dropped: Arc<AtomicU64>) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("sensor-file".into()).spawn(move || {
        let self_pid = std::process::id() as i32;
        let mut buf = vec![0u8; 64 * 1024];
        let mut batch = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let n = match sensor.read_events(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    log::error!("fanotify read failed: {e}; file telemetry stopped");
                    return;
                }
            };
            if n == 0 {
                continue;
            }
            batch.clear();
            if sensor.parse(&buf[..n], &mut batch) {
                log::warn!("fanotify queue overflow; file events lost");
            }
            for (mask, pid, path, fd) in batch.drain(..) {
                if pid == self_pid {
                    continue;
                }
                if tx.try_send(file_event(mask, pid, path, fd)).is_err() {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    })
}
