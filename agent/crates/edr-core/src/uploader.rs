//! Uploader thread: ships queued batches, heartbeats, fetches signed rule
//! bundles, and executes server commands.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use crossbeam_channel::Sender;

use crate::bundle::Bundle;
use crate::detect::DetectionContent;
use crate::event::{Activity, Event};
use crate::pipeline::{Control, HostInfo};
use crate::policy::Policy;
use crate::queue::DiskQueue;
use crate::response::{response_event, Command, CommandResult, ResponseExecutor};
use crate::rules_store::RulesStore;
use crate::transport::{Client, Heartbeat};
use crate::util;

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
pub const RULES_POLL_INTERVAL: Duration = Duration::from_secs(300);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const MAX_BATCHES_PER_ROUND: usize = 64;
const COLLECT_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Hooks into the host binary (OS-specific bits stay out of edr-core).
pub struct Hooks {
    /// (cpu_pct, rss_bytes) of the agent process.
    pub self_usage: Box<dyn FnMut() -> (f64, u64) + Send>,
    /// Latest sensor mode reported by the sensor ("" when unknown).
    pub sensor_mode: Box<dyn FnMut() -> String + Send>,
    /// Build detection content from a verified bundle (adds local rules).
    pub build_content: Box<dyn Fn(&Bundle) -> DetectionContent + Send>,
    /// Persist a new policy so it survives restarts.
    pub persist_policy: Box<dyn Fn(&Policy) + Send>,
}

pub struct Uploader {
    pub client: Client,
    pub queue: Arc<DiskQueue>,
    pub stop: Arc<AtomicBool>,
    pub policy: Arc<RwLock<Policy>>,
    pub control: Sender<Control>,
    pub rules: RulesStore,
    pub executor: Arc<ResponseExecutor>,
    pub host: HostInfo,
    pub agent_version: String,
    /// `host:port` of the server, always allowed during isolation.
    pub server_endpoint: String,
    pub hooks: Hooks,
}

struct State {
    started: Instant,
    last_hb: Option<Instant>,
    last_rules: Option<Instant>,
    rules_due: bool,
    upload_backoff: Duration,
    next_upload: Instant,
    seen_commands: VecDeque<String>,
}

impl Uploader {
    pub fn run(mut self) {
        let mut st = State {
            started: Instant::now(),
            last_hb: None,
            last_rules: None,
            rules_due: true,
            upload_backoff: Duration::ZERO,
            next_upload: Instant::now(),
            seen_commands: VecDeque::new(),
        };
        while !self.stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= st.next_upload {
                self.upload_round(&mut st);
            }
            if st.last_hb.is_none_or(|t| now.duration_since(t) >= HEARTBEAT_INTERVAL) {
                st.last_hb = Some(now);
                self.heartbeat(&mut st);
            }
            if st.rules_due || st.last_rules.is_none_or(|t| now.duration_since(t) >= RULES_POLL_INTERVAL) {
                st.last_rules = Some(now);
                st.rules_due = false;
                self.update_rules();
            }
            let interval = Duration::from_secs(self.policy_snapshot().upload_interval_s);
            self.sleep(interval.min(Duration::from_secs(5)));
        }
        // Best effort final flush of what is already queued.
        self.queue.flush();
        let _ = self.upload_round(&mut st);
    }

    fn policy_snapshot(&self) -> Policy {
        self.policy.read().map(|p| p.clone()).unwrap_or_default()
    }

    fn sleep(&self, d: Duration) {
        let end = Instant::now() + d;
        while !self.stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= end {
                break;
            }
            std::thread::sleep((end - now).min(Duration::from_millis(200)));
        }
    }

    fn upload_round(&mut self, st: &mut State) -> bool {
        self.queue.flush();
        for _ in 0..MAX_BATCHES_PER_ROUND {
            let Some(batch) = self.queue.next_batch() else { break };
            match self.client.post_events(&batch.data) {
                Ok(n) => {
                    log::debug!("uploaded batch {} ({} events, accepted {n})", batch.seq, batch.lines);
                    self.queue.ack(batch.seq);
                    st.upload_backoff = Duration::ZERO;
                }
                Err(e) => {
                    st.upload_backoff = if st.upload_backoff.is_zero() { Duration::from_secs(2) } else { (st.upload_backoff * 2).min(MAX_BACKOFF) };
                    st.next_upload = Instant::now() + st.upload_backoff;
                    log::warn!("upload failed (retry in {:?}): {e:#}", st.upload_backoff);
                    return false;
                }
            }
        }
        st.next_upload = Instant::now() + Duration::from_secs(self.policy_snapshot().upload_interval_s);
        true
    }

    fn heartbeat(&mut self, st: &mut State) {
        let (cpu_pct, rss_bytes) = (self.hooks.self_usage)();
        let hb = Heartbeat {
            agent_id: self.host.agent_id.clone(),
            agent_version: self.agent_version.clone(),
            rules_version: self.rules.installed_version(),
            policy_version: self.policy_snapshot().version_string(),
            uptime_s: st.started.elapsed().as_secs(),
            queue_depth: self.queue.stats().lines,
            cpu_pct,
            rss_bytes,
            sensor_mode: (self.hooks.sensor_mode)(),
        };
        let resp = match self.client.heartbeat(&hb) {
            Ok(r) => r,
            Err(e) => {
                log::warn!("heartbeat failed: {e:#}");
                return;
            }
        };
        let server_rules = crate::bundle::version_string(&resp.rules_version);
        if !server_rules.is_empty() && server_rules != hb.rules_version {
            st.rules_due = true;
        }
        if let Some(p) = resp.policy {
            self.apply_policy(p);
        } else {
            let pv = crate::bundle::version_string(&resp.policy_version);
            let cur = self.policy_snapshot().version_string();
            if !pv.is_empty() && pv != cur {
                match self.client.fetch_policy() {
                    Ok(p) => self.apply_policy(p),
                    Err(e) => log::warn!("policy {pv} fetch failed: {e:#}"),
                }
            }
        }
        for cmd in resp.commands {
            if st.seen_commands.contains(&cmd.id) {
                continue;
            }
            st.seen_commands.push_back(cmd.id.clone());
            if st.seen_commands.len() > 1024 {
                st.seen_commands.pop_front();
            }
            let result = self.execute(&cmd, st);
            log::info!("command {} ({}) -> {}", cmd.id, cmd.kind, result.status);
            if let Err(e) = self.client.post_command_result(&cmd.id, &result) {
                log::warn!("posting result for command {} failed: {e:#}", cmd.id);
            }
        }
    }

    fn apply_policy(&self, p: Policy) {
        let p = p.sanitized();
        if let Ok(mut cur) = self.policy.write() {
            if *cur == p {
                return;
            }
            *cur = p.clone();
        }
        (self.hooks.persist_policy)(&p);
        let _ = self.control.send(Control::Policy(p));
    }

    fn update_rules(&mut self) {
        if !self.rules.has_key() {
            log::warn!("no pinned rules public key; rule updates disabled");
            return;
        }
        // `current` is an integer on the wire; 0 = nothing installed.
        let current = match self.rules.installed_version() {
            v if v.is_empty() => "0".to_string(),
            v => v,
        };
        let raw = match self.client.fetch_bundle(&current) {
            Ok(Some(raw)) => raw,
            Ok(None) => return,
            Err(e) => {
                log::warn!("rule bundle fetch failed: {e:#}");
                return;
            }
        };
        match self.rules.apply(&raw) {
            Ok(b) => {
                let content = (self.hooks.build_content)(&b);
                log::info!("installed rule bundle {}", content.version);
                let _ = self.control.send(Control::Content(Arc::new(content)));
            }
            Err(e) if RulesStore::is_rollback(&e) => log::error!("rejected rule bundle: {e:#}"),
            Err(e) => log::error!("rejected rule bundle (verification failed): {e:#}"),
        }
    }

    fn emit(&self, ev: Event) {
        let mut ev = ev;
        ev.stamp_host(&self.host.agent_id, &self.host.hostname, &self.host.os);
        if let Err(e) = self.queue.push(&ev.to_ndjson_line()) {
            log::error!("queue push failed: {e:#}");
        }
    }

    fn execute(&self, cmd: &Command, st: &mut State) -> CommandResult {
        if !cmd.expires_at.is_empty() {
            let exp = util::rfc3339_to_ns(&cmd.expires_at);
            if exp != 0 && exp < util::now_ns() {
                return CommandResult::failed("command expired");
            }
        }
        let arg_str = |k: &str| -> Option<String> {
            match cmd.args.get(k)? {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            }
        };
        let reason = format!("command {}", cmd.id);
        let trigger = Event::new(crate::event::EventClass::ResponseAction, Activity::Kill);
        match cmd.kind.as_str() {
            "kill_process" => {
                let Some(pid) = arg_str("pid").and_then(|p| p.parse::<u32>().ok()) else {
                    return CommandResult::failed("args.pid required");
                };
                let info = self.executor.kill(Some(pid), &reason);
                let res = result_of(&info);
                self.emit(response_event(&trigger, 3, Activity::Kill, info));
                res
            }
            "quarantine_file" => {
                let Some(path) = arg_str("path") else { return CommandResult::failed("args.path required") };
                let force = cmd.args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                let info = self.executor.quarantine(&path, &reason, force);
                let res = result_of(&info);
                self.emit(response_event(&trigger, 3, Activity::Quarantine, info));
                res
            }
            "isolate_host" => {
                let mut allow = self.policy_snapshot().isolation_allowlist;
                if !self.server_endpoint.is_empty() && !allow.contains(&self.server_endpoint) {
                    allow.push(self.server_endpoint.clone());
                }
                let info = self.executor.isolate(&allow);
                let res = result_of(&info);
                self.emit(response_event(&trigger, 3, Activity::Isolate, info));
                res
            }
            "release_host" => {
                let info = self.executor.release();
                let res = result_of(&info);
                self.emit(response_event(&trigger, 1, Activity::Isolate, info));
                res
            }
            "update_rules" => {
                st.rules_due = true;
                CommandResult::ok("rule update scheduled")
            }
            "collect_file" => match arg_str("path") {
                Some(p) => collect_file(&p, arg_str("max_bytes").and_then(|m| m.parse().ok()).unwrap_or(COLLECT_MAX_BYTES)),
                None => CommandResult::failed("args.path required"),
            },
            "run_query" => CommandResult::failed("run_query is not supported by this agent version"),
            other => CommandResult::failed(format!("unknown command type '{other}'")),
        }
    }
}

fn result_of(info: &crate::event::ResponseInfo) -> CommandResult {
    CommandResult { status: info.status.clone(), output: info.reason.clone() }
}

/// Output is the base64 of the file content (server contract), at most
/// `args.max_bytes` (default and cap 2 MiB); larger files are truncated.
fn collect_file(path: &str, max_bytes: u64) -> CommandResult {
    use std::io::Read;
    let p = std::path::Path::new(path);
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return CommandResult::failed("not a regular file"),
        Err(e) => return CommandResult::failed(format!("{e}")),
    }
    let cap = max_bytes.clamp(1, COLLECT_MAX_BYTES);
    let mut data = Vec::new();
    match std::fs::File::open(p).and_then(|f| f.take(cap).read_to_end(&mut data)) {
        Ok(_) => CommandResult::ok(base64::engine::general_purpose::STANDARD.encode(data)),
        Err(e) => CommandResult::failed(format!("{e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_file_is_base64_and_capped() {
        let p = std::env::temp_dir().join(format!("edr-collect-{}", std::process::id()));
        std::fs::write(&p, b"hello world").unwrap();
        let r = collect_file(p.to_str().unwrap(), 5);
        assert_eq!(r.status, "success");
        assert_eq!(r.output, base64::engine::general_purpose::STANDARD.encode(b"hello"));
        assert_eq!(collect_file("/nonexistent/x", 10).status, "failed");
        std::fs::remove_file(&p).ok();
    }
}
