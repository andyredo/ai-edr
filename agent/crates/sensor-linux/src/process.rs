//! Process telemetry: netlink proc connector with /proc polling fallback.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::Sender;
use edr_core::event::Event;

use crate::netlink::{ProcConnector, ProcEv};
use crate::procfs::{self, UserCache};

const MAX_SYNTHETIC_ANCESTORS: usize = 16;
const RECONCILE_EVERY: Duration = Duration::from_secs(60);

/// Tracks pids we have reported (pid -> start_ns) so exits and pid reuse are
/// reported consistently in both modes.
struct Tracker {
    tx: Sender<Event>,
    seen: HashMap<u32, u64>,
    /// Kernel threads and ourselves: tracked only so polling skips them.
    ignored: HashMap<u32, u64>,
    users: UserCache,
    dropped: Arc<AtomicU64>,
    self_pid: u32,
}

impl Tracker {
    fn send(&self, ev: Event) {
        if self.tx.try_send(ev).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Report a launch for `pid`, first reporting unknown ancestors (fork
    /// without exec, or processes started before us) so lineage is complete.
    fn report_launch(&mut self, pid: u32) {
        let Some(info) = procfs::read_proc(pid) else { return };
        if procfs::is_kernel_thread(&info) || pid == self.self_pid {
            if self.ignored.len() < 65_536 {
                self.ignored.insert(pid, info.start_ns);
            }
            return;
        }
        let mut chain = Vec::new();
        let mut ppid = info.ppid;
        while ppid > 1 && chain.len() < MAX_SYNTHETIC_ANCESTORS {
            if self.seen.get(&ppid).is_some_and(|ns| procfs::start_ns(ppid) == Some(*ns)) {
                break;
            }
            match procfs::read_proc(ppid) {
                Some(pi) if !procfs::is_kernel_thread(&pi) => {
                    ppid = pi.ppid;
                    chain.push(pi);
                }
                _ => break,
            }
        }
        for anc in chain.into_iter().rev() {
            self.emit_launch(&anc);
        }
        self.emit_launch(&info);
    }

    fn emit_launch(&mut self, info: &procfs::ProcInfo) {
        if let Some(old) = self.seen.insert(info.pid, info.start_ns) {
            if old != info.start_ns {
                self.send(procfs::exit_event(info.pid, old));
            }
        }
        let ev = procfs::launch_event(info, &mut self.users);
        self.send(ev);
    }

    fn report_exit(&mut self, pid: u32) {
        self.ignored.remove(&pid);
        if let Some(ns) = self.seen.remove(&pid) {
            self.send(procfs::exit_event(pid, ns));
        }
    }

    fn snapshot(&mut self) {
        let mut pids = procfs::list_pids();
        pids.sort_unstable();
        for pid in pids {
            if !self.seen.contains_key(&pid) && !self.ignored.contains_key(&pid) {
                self.report_launch(pid);
            }
        }
    }

    /// Drop pids whose exit we missed (netlink overflow).
    fn reconcile(&mut self) {
        self.ignored.retain(|pid, ns| procfs::start_ns(*pid) == Some(*ns));
        let gone: Vec<u32> = self.seen.iter().filter(|(pid, ns)| procfs::start_ns(**pid) != Some(**ns)).map(|(p, _)| *p).collect();
        for pid in gone {
            self.report_exit(pid);
        }
    }
}

pub struct ProcessSensorHandle {
    pub mode: &'static str,
    pub thread: std::thread::JoinHandle<()>,
}

pub fn start(tx: Sender<Event>, stop: Arc<AtomicBool>, dropped: Arc<AtomicU64>, force_poll: bool) -> std::io::Result<ProcessSensorHandle> {
    let mut tracker = Tracker { tx, seen: HashMap::new(), ignored: HashMap::new(), users: UserCache::new(), dropped, self_pid: std::process::id() };
    let conn = if force_poll {
        None
    } else {
        match ProcConnector::open() {
            Ok(c) => Some(c),
            Err(e) => {
                log::warn!("netlink proc connector unavailable ({e}); falling back to /proc polling");
                None
            }
        }
    };
    let mode = if conn.is_some() { "netlink" } else { "poll" };
    let thread = std::thread::Builder::new().name("sensor-proc".into()).spawn(move || {
        // Subscribe first, then snapshot, so nothing between is missed
        // (duplicates are suppressed by the `seen` map).
        tracker.snapshot();
        match conn {
            Some(c) => run_netlink(&mut tracker, &c, &stop),
            None => run_poll(&mut tracker, &stop),
        }
    })?;
    Ok(ProcessSensorHandle { mode, thread })
}

fn run_netlink(t: &mut Tracker, c: &ProcConnector, stop: &AtomicBool) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_reconcile = Instant::now();
    let mut overflow_logged = Instant::now() - Duration::from_secs(3600);
    while !stop.load(Ordering::Relaxed) {
        match c.recv(&mut buf) {
            Ok(evs) => {
                for ev in evs {
                    match ev {
                        ProcEv::Exec { pid, tgid } if pid == tgid => t.report_launch(pid),
                        ProcEv::Exit { pid, tgid, .. } if pid == tgid => t.report_exit(pid),
                        // Forks are tracked lazily: an exec'ing child's
                        // unknown parent is reported then (see report_launch).
                        _ => {}
                    }
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                if overflow_logged.elapsed() > Duration::from_secs(60) {
                    log::warn!("netlink proc connector overflow; events lost, reconciling");
                    overflow_logged = Instant::now();
                }
                t.reconcile();
                t.snapshot();
            }
            Err(e) => {
                log::error!("netlink recv failed ({e}); switching to /proc polling");
                run_poll(t, stop);
                return;
            }
        }
        if last_reconcile.elapsed() > RECONCILE_EVERY {
            last_reconcile = Instant::now();
            t.reconcile();
        }
    }
}

fn run_poll(t: &mut Tracker, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        let mut current: HashMap<u32, u64> = HashMap::new();
        for pid in procfs::list_pids() {
            if let Some(ns) = procfs::start_ns(pid) {
                current.insert(pid, ns);
            }
        }
        let gone: Vec<u32> = t.seen.keys().chain(t.ignored.keys()).filter(|p| !current.contains_key(p)).copied().collect();
        for pid in gone {
            t.report_exit(pid);
        }
        let mut new: Vec<u32> =
            current.iter().filter(|(p, ns)| t.seen.get(p) != Some(ns) && t.ignored.get(p) != Some(ns)).map(|(p, _)| *p).collect();
        new.sort_unstable();
        for pid in new {
            t.report_launch(pid);
        }
        let end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < end && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
