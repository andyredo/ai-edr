//! `sentinel run`: wire sensor -> pipeline -> queue -> uploader.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context;
use edr_core::bundle::Bundle;
use edr_core::detect::DetectionContent;
use edr_core::pipeline::{Control, HostInfo, Pipeline};
use edr_core::queue::DiskQueue;
use edr_core::response::ResponseExecutor;
use edr_core::rules_store::RulesStore;
use edr_core::sensor::{Responder, Sensor};
use edr_core::sigma::RuleSet;
use edr_core::transport::{Client, ClientOptions};
use edr_core::uploader::{Hooks, Uploader};

use crate::config::Config;
use crate::{platform, sysinfo};

/// Raw events between sensors and the pipeline. Slots are reserved up front
/// (about 2.5 KiB each), so 4096 slots cost about 10 MiB. Sensors drop and
/// count events when the pipeline falls this far behind.
const EVENT_CHANNEL: usize = 4_096;

pub fn load_local_rules(dir: &str) -> RuleSet {
    if dir.is_empty() {
        return RuleSet::default();
    }
    match RuleSet::load_dir(Path::new(dir)) {
        Ok((rs, errs)) => {
            for e in errs {
                log::warn!("local rule {} skipped: {}", e.source, e.error);
            }
            rs
        }
        Err(e) => {
            log::warn!("local rules dir {dir}: {e}");
            RuleSet::default()
        }
    }
}

fn build_content(b: Option<&Bundle>, local_dir: &str) -> DetectionContent {
    let base = match b {
        Some(b) => {
            let (c, errs) = DetectionContent::from_bundle(b);
            for e in errs {
                log::warn!("bundle rule {} skipped: {}", e.source, e.error);
            }
            c
        }
        None => DetectionContent { version: String::new(), ..Default::default() },
    };
    base.with_extra_rules(load_local_rules(local_dir))
}

pub fn run(cfg: Config, stop: Arc<AtomicBool>) -> anyhow::Result<()> {
    let data = cfg.data();
    std::fs::create_dir_all(&data).with_context(|| format!("create {}", data.display()))?;
    let policy = cfg.effective_policy();
    let host = HostInfo { agent_id: cfg.agent_id.clone(), hostname: sysinfo::hostname(), os: sysinfo::OS.to_string() };
    log::info!("sentinel {} starting (agent_id={}, host={}, mode={:?})", edr_core::AGENT_VERSION, host.agent_id, host.hostname, policy.mode);

    let queue = Arc::new(DiskQueue::open(&data.join("queue"), policy.max_queue_mb.saturating_mul(1024 * 1024))?);

    // Rules: verified installed bundle (+ optional local dev rules).
    let key = match edr_core::bundle::load_public_key(Path::new(&cfg.rules_pubkey)) {
        Ok(k) => Some(k),
        Err(e) => {
            log::warn!("rules public key unavailable ({e:#}); signed rule updates disabled");
            None
        }
    };
    let mut store = RulesStore::new(&data.join("rules"), key);
    let installed = match store.load_installed() {
        Ok(b) => b,
        Err(e) => {
            log::error!("installed rule bundle rejected: {e:#}");
            None
        }
    };
    let content = Arc::new(build_content(installed.as_ref(), &cfg.local_rules_dir));
    log::info!("detection content '{}': {} rules, {} IOCs", content.version, content.rules.len(), content.ioc.len());

    // Response.
    let responder: Arc<dyn Responder> = platform::responder(&data);
    let executor = Arc::new(ResponseExecutor::new(responder, data.join("quarantine")).with_isolation_state(data.join("isolation.json")));
    let endpoint = cfg.server_endpoint();
    if let Some(info) = executor.reapply_isolation(&[endpoint.clone()].into_iter().filter(|e| !e.is_empty()).collect::<Vec<_>>()) {
        log::warn!("host isolation re-applied at start: {} {}", info.status, info.reason);
    }

    let (ev_tx, ev_rx) = crossbeam_channel::bounded(EVENT_CHANNEL);
    let (ctl_tx, ctl_rx) = crossbeam_channel::unbounded::<Control>();

    let mut sensor: Box<dyn Sensor> = platform::sensor(&cfg, &policy)?;
    sensor.start(ev_tx.clone()).context("start sensor")?;
    log::info!("sensor '{}' started", sensor.name());

    if !cfg.browser_socket.is_empty() {
        match crate::browser::start_receiver(cfg.browser_socket.clone(), ev_tx.clone(), stop.clone()) {
            Ok(_) => log::info!("browser bridge listening on {}", cfg.browser_socket),
            Err(e) => log::warn!("browser bridge disabled: {e}"),
        }
    }
    drop(ev_tx);

    platform::on_content(&content);
    let mut pipeline = Pipeline::new(host.clone(), policy.clone(), content, executor.clone());
    pipeline.set_isolation_extra_allow([endpoint.clone()].into_iter().filter(|e| !e.is_empty()).collect());
    let pstats = pipeline.stats.clone();
    let pq = queue.clone();
    let pstop = stop.clone();
    let pipe_thread = std::thread::Builder::new().name("pipeline".into()).spawn(move || pipeline.run(ev_rx, ctl_rx, pq, pstop))?;

    let mut up_thread = None;
    if cfg.enrolled() {
        if cfg.server_url.starts_with("http://") && !cfg.allow_http {
            log::error!("server_url is http:// but allow_http is false; uploads disabled");
        } else {
            let client = make_client(&cfg)?;
            let shared_policy = Arc::new(RwLock::new(policy));
            let local_dir = cfg.local_rules_dir.clone();
            let cache = cfg.policy_cache();
            let up = Uploader {
                client,
                queue: queue.clone(),
                stop: stop.clone(),
                policy: shared_policy,
                control: ctl_tx.clone(),
                rules: store,
                executor,
                host,
                agent_version: edr_core::AGENT_VERSION.to_string(),
                server_endpoint: endpoint,
                hooks: Hooks {
                    self_usage: Box::new(sysinfo::SelfUsage::sampler()),
                    sensor_mode: Box::new(move || pstats.sensor_mode()),
                    build_content: Box::new(move |b| {
                        let c = build_content(Some(b), &local_dir);
                        platform::on_content(&c);
                        c
                    }),
                    persist_policy: Box::new(move |p| {
                        if let Ok(d) = serde_json::to_vec(p) {
                            if let Err(e) = crate::write_private(&cache, &d) {
                                log::warn!("persist policy: {e}");
                            }
                        }
                    }),
                },
            };
            up_thread = Some(std::thread::Builder::new().name("uploader".into()).spawn(move || up.run())?);
        }
    } else {
        log::warn!("not enrolled: running offline (local detection/response only, telemetry kept in the bounded queue)");
    }

    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
    }
    log::info!("stopping");
    sensor.stop();
    let _ = pipe_thread.join();
    if let Some(t) = up_thread {
        let _ = t.join();
    }
    drop(ctl_tx);
    log::info!("stopped");
    Ok(())
}

pub fn make_client(cfg: &Config) -> anyhow::Result<Client> {
    let id = cfg.identity_dir();
    let read = |n: &str| std::fs::read_to_string(id.join(n)).unwrap_or_default();
    let creds = edr_core::transport::Credentials {
        agent_id: cfg.agent_id.clone(),
        agent_key: cfg.agent_key.clone(),
        cert_pem: read("cert.pem"),
        key_pkcs8: std::fs::read(id.join("agent.key")).unwrap_or_default(),
        ca_pem: read("ca.pem"),
    };
    let extra = if cfg.ca_file.is_empty() { String::new() } else { std::fs::read_to_string(&cfg.ca_file).with_context(|| format!("read ca_file {}", cfg.ca_file))? };
    Client::new(&ClientOptions { server_url: cfg.server_url.clone(), extra_ca_pem: extra, timeout: Duration::from_secs(60) }, creds)
}
