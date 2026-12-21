//! Linux sensor and responder for Sentinel.
//!
//! - Processes: netlink proc connector (exec/exit) enriched from /proc,
//!   falling back to 1 s /proc polling when netlink is unavailable
//!   (unprivileged, some containers).
//! - Network: 2 s polling of /proc/net/tcp{,6}, attributed via socket inodes.
//! - Files: fanotify (FAN_CREATE + FAN_CLOSE_WRITE where supported).
//! - Response: SIGKILL, quarantine vault, nftables isolation.
//! - Phase 2: eBPF via aya behind feature `ebpf` (see EBPF.md).
#![cfg(target_os = "linux")]

pub mod fanotify;
pub mod net;
pub mod netlink;
pub mod process;
pub mod procfs;
pub mod responder;

#[cfg(feature = "ebpf")]
pub mod ebpf;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use crossbeam_channel::Sender;
use edr_core::event::Event;
use edr_core::sensor::Sensor;

pub use responder::LinuxResponder;

#[derive(Debug, Clone)]
pub struct LinuxSensorConfig {
    pub network: bool,
    pub files: bool,
    /// Skip netlink and use /proc polling (testing, restricted containers).
    pub force_poll: bool,
    pub file_watch_paths: Vec<String>,
}

impl Default for LinuxSensorConfig {
    fn default() -> Self {
        LinuxSensorConfig {
            network: true,
            files: true,
            force_poll: false,
            file_watch_paths: fanotify::DEFAULT_WATCH.iter().map(|s| s.to_string()).collect(),
        }
    }
}

pub struct LinuxSensor {
    cfg: LinuxSensorConfig,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    /// Events dropped because the pipeline channel was full.
    pub dropped: Arc<AtomicU64>,
}

impl LinuxSensor {
    pub fn new(cfg: LinuxSensorConfig) -> Self {
        LinuxSensor { cfg, stop: Arc::new(AtomicBool::new(false)), threads: Vec::new(), dropped: Arc::new(AtomicU64::new(0)) }
    }
}

impl Sensor for LinuxSensor {
    fn start(&mut self, tx: Sender<Event>) -> anyhow::Result<()> {
        self.stop.store(false, Ordering::Relaxed);
        let p = process::start(tx.clone(), self.stop.clone(), self.dropped.clone(), self.cfg.force_poll)?;
        log::info!("process telemetry: {}", p.mode);
        self.threads.push(p.thread);
        if self.cfg.network {
            self.threads.push(net::start(tx.clone(), self.stop.clone(), self.dropped.clone())?);
            log::info!("network telemetry: /proc/net polling");
        }
        if self.cfg.files {
            match fanotify::FileSensor::open(&self.cfg.file_watch_paths) {
                Ok(fs) => {
                    log::info!("file telemetry: {}", fs.mode_name());
                    self.threads.push(fanotify::start(fs, tx, self.stop.clone(), self.dropped.clone())?);
                }
                Err(e) => log::warn!("file telemetry disabled: fanotify unavailable ({e})"),
            }
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }

    fn name(&self) -> &'static str {
        "linux"
    }
}
