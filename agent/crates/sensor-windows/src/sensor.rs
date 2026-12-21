use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crossbeam_channel::Sender;
use edr_core::event::Event;
use edr_core::sensor::Sensor;
use ferrisetw::trace::{stop_trace_by_name, UserTrace};

use crate::common::Base;
use crate::etw;
use crate::filter::ScriptAssembler;
use crate::procinfo::{self, HashCache};
use crate::proctable::ProcTable;

/// Runtime configuration. `agent_id` is optional: the core pipeline stamps it and assigns process
/// uids (contract section 5); the sensor only uses it if set.
#[derive(Clone, Debug)]
pub struct WindowsSensorConfig {
    pub agent_id: String,
    pub hostname: String,
    /// Maximum bytes of script text copied to `process.script.content_excerpt` (policy.excerpt_bytes).
    pub excerpt_bytes: usize,
    pub script_capture: bool,
    pub file_events: bool,
    pub registry_events: bool,
    pub network_events: bool,
    pub dns_events: bool,
    /// Report image loads (DLLs) outside system/program-files roots.
    pub image_load_events: bool,
    /// Hash process images at start (skipped above `hash_max_bytes`).
    pub hash_images: bool,
    pub hash_max_bytes: u64,
    /// Name of the real-time ETW session.
    pub session_name: String,
}

impl Default for WindowsSensorConfig {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            hostname: std::env::var("COMPUTERNAME").unwrap_or_default(),
            excerpt_bytes: 4096,
            script_capture: true,
            file_events: true,
            registry_events: true,
            network_events: true,
            dns_events: true,
            image_load_events: true,
            hash_images: true,
            hash_max_bytes: 32 * 1024 * 1024,
            session_name: "SentinelEtw".into(),
        }
    }
}

/// State shared by all ETW callbacks (they run on the single ETW processing thread, but the
/// closures must be `Send + Sync`, so interior mutability is used).
pub(crate) struct Shared {
    pub cfg: WindowsSensorConfig,
    pub base: Base,
    pub tx: Sender<Event>,
    pub procs: Mutex<ProcTable>,
    pub hashes: Mutex<HashCache>,
    pub devmap: Mutex<Vec<(String, String)>>,
    pub files: Mutex<etw::FileTracker>,
    pub udp: Mutex<etw::UdpSeen>,
    pub scripts: Mutex<ScriptAssembler>,
    pub dropped: AtomicU64,
    pub self_pid: u32,
}

impl Shared {
    pub fn send(&self, ev: Event) {
        if self.tx.try_send(ev).is_err() {
            let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_power_of_two() {
                log::warn!("sensor-windows: event channel full, {n} events dropped so far");
            }
        }
    }
}

pub struct WindowsSensor {
    cfg: WindowsSensorConfig,
    trace: Option<UserTrace>,
}

impl WindowsSensor {
    pub fn new(cfg: WindowsSensorConfig) -> Self {
        Self { cfg, trace: None }
    }
}

impl Default for WindowsSensor {
    fn default() -> Self {
        Self::new(WindowsSensorConfig::default())
    }
}

impl Sensor for WindowsSensor {
    fn start(&mut self, tx: Sender<Event>) -> anyhow::Result<()> {
        if self.trace.is_some() {
            anyhow::bail!("sensor already started");
        }
        let shared = Arc::new(Shared {
            base: Base { agent_id: self.cfg.agent_id.clone(), hostname: self.cfg.hostname.clone() },
            cfg: self.cfg.clone(),
            tx,
            procs: Mutex::new(ProcTable::new(32_768)),
            hashes: Mutex::new(HashCache::default()),
            devmap: Mutex::new(procinfo::device_map()),
            files: Mutex::new(etw::FileTracker::new(65_536)),
            udp: Mutex::new(etw::UdpSeen::new()),
            scripts: Mutex::new(ScriptAssembler::default()),
            dropped: AtomicU64::new(0),
            self_pid: std::process::id(),
        });

        etw::seed(&shared);

        // A previous agent instance that crashed leaves its session behind; best effort cleanup.
        let _ = stop_trace_by_name(&self.cfg.session_name);

        let mut builder = UserTrace::new().named(self.cfg.session_name.clone());
        for provider in etw::providers(&shared) {
            builder = builder.enable(provider);
        }
        let trace = builder
            .start_and_process()
            .map_err(|e| anyhow::anyhow!("starting ETW session {}: {:?} (agent must run as SYSTEM or Administrator)", self.cfg.session_name, e))?;
        self.trace = Some(trace);
        log::info!("sensor-windows: ETW session '{}' started", self.cfg.session_name);
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(t) = self.trace.take() {
            if let Err(e) = t.stop() {
                log::warn!("sensor-windows: stopping ETW session: {e:?}");
            }
        }
    }

    fn name(&self) -> &'static str {
        "windows-etw"
    }
}
