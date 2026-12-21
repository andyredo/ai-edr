//! Local response: applies rule `response:` actions (prevent mode only) and
//! server commands through the platform `Responder`, emitting
//! `response_action` events for every attempt.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::detect::Detection;
use crate::event::{Activity, Event, EventClass, ResponseInfo};
use crate::policy::{Mode, Policy};
use crate::sensor::Responder;
use crate::sigma::ResponseAction;

/// Server command (contract section 3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Command {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub args: serde_json::Value,
    pub issued_at: String,
    pub expires_at: String,
}

impl Default for Command {
    fn default() -> Self {
        Command { id: String::new(), kind: String::new(), args: serde_json::Value::Null, issued_at: String::new(), expires_at: String::new() }
    }
}

/// Result reported to `POST /commands/{id}/result`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CommandResult {
    pub status: String,
    pub output: String,
}

impl CommandResult {
    pub fn ok(output: impl Into<String>) -> Self {
        CommandResult { status: "success".into(), output: output.into() }
    }
    pub fn failed(output: impl Into<String>) -> Self {
        CommandResult { status: "failed".into(), output: output.into() }
    }
}

/// Paths the agent refuses to quarantine automatically (would break the OS).
const PROTECTED_PREFIXES: &[&str] = &[
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib", "/lib", "/boot/", "/etc/", "/System/",
    "/usr/libexec/", "c:\\windows\\", "c:\\program files\\windows",
];

pub fn is_protected_path(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    PROTECTED_PREFIXES.iter().any(|pre| l.starts_with(&pre.to_ascii_lowercase()))
}

pub struct ResponseExecutor {
    responder: Arc<dyn Responder>,
    vault: PathBuf,
    self_pid: u32,
    /// File recording an active isolation (`{"allow": [...]}`) so it can be
    /// re-applied at start: nftables rules, pf anchors and netsh rules do
    /// not reliably survive reboots or policy refreshes.
    isolation_state: Option<PathBuf>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IsolationState {
    allow: Vec<String>,
    since: String,
}

impl ResponseExecutor {
    pub fn new(responder: Arc<dyn Responder>, vault: PathBuf) -> Self {
        ResponseExecutor { responder, vault, self_pid: std::process::id(), isolation_state: None }
    }

    /// Persist isolation state at `path` (e.g. `<data_dir>/isolation.json`).
    pub fn with_isolation_state(mut self, path: PathBuf) -> Self {
        self.isolation_state = Some(path);
        self
    }

    pub fn is_isolated(&self) -> bool {
        self.isolation_state.as_ref().is_some_and(|p| p.exists())
    }

    /// Re-apply a persisted isolation. Returns `None` when not isolated.
    /// `extra_allow` (current server endpoint) is merged so a moved server
    /// stays reachable.
    pub fn reapply_isolation(&self, extra_allow: &[String]) -> Option<ResponseInfo> {
        let path = self.isolation_state.as_ref()?;
        let data = std::fs::read(path).ok()?;
        let mut allow = match serde_json::from_slice::<IsolationState>(&data) {
            Ok(s) => s.allow,
            Err(_) => Vec::new(),
        };
        for a in extra_allow {
            if !allow.contains(a) {
                allow.push(a.clone());
            }
        }
        let mut info = self.isolate(&allow);
        info.reason = format!("re-applied persisted isolation at agent start; {}", info.reason);
        Some(info)
    }

    pub fn vault(&self) -> &Path {
        &self.vault
    }

    /// Apply a detection's response if the policy allows. Returns the
    /// `response_action` event (also for refusals and failures).
    pub fn on_detection(&self, det: &Detection, trigger: &Event, policy: &Policy) -> Option<Event> {
        let spec = det.response.as_ref()?;
        if policy.mode != Mode::Prevent {
            return None;
        }
        if policy.exclusions.event_excluded(trigger) {
            return None;
        }
        let rule_id = det.finding.finding.as_ref().map(|f| f.rule_id.as_str()).unwrap_or("");
        let reason = format!("rule {rule_id}");
        let (activity, info) = match spec.action {
            ResponseAction::KillProcess => (Activity::Kill, self.kill(trigger.pid(), &reason)),
            ResponseAction::QuarantineFile => {
                // Prefer the file the event is about; fall back to the image.
                let target = trigger
                    .file
                    .as_ref()
                    .map(|f| f.path.clone())
                    .filter(|p| !p.is_empty())
                    .or_else(|| trigger.process.as_ref().map(|p| p.path.clone()))
                    .unwrap_or_default();
                (Activity::Quarantine, self.quarantine(&target, &reason, false))
            }
            ResponseAction::BlockNetwork => {
                // The v0 Responder trait has no per-flow block; stopping the
                // process that owns the connection is the contained action.
                let mut i = self.kill(trigger.pid(), &format!("{reason}; block_network enforced by terminating the connecting process"));
                i.action = "block_network".into();
                (Activity::Block, i)
            }
        };
        Some(response_event(trigger, det.finding.severity, activity, info))
    }

    pub fn kill(&self, pid: Option<u32>, reason: &str) -> ResponseInfo {
        let mut info = ResponseInfo { action: "kill_process".into(), reason: reason.to_string(), ..Default::default() };
        let Some(pid) = pid else {
            info.status = "failed".into();
            info.reason = format!("{reason}; no pid");
            return info;
        };
        info.target = pid.to_string();
        if pid <= 1 || pid == self.self_pid {
            info.status = "failed".into();
            info.reason = format!("{reason}; refusing to kill protected pid {pid}");
            return info;
        }
        match self.responder.kill_process(pid) {
            Ok(()) => info.status = "success".into(),
            Err(e) => {
                info.status = "failed".into();
                info.reason = format!("{reason}; {e:#}");
            }
        }
        info
    }

    /// `force` skips the protected-path guard (explicit analyst command).
    pub fn quarantine(&self, path: &str, reason: &str, force: bool) -> ResponseInfo {
        let mut info = ResponseInfo { action: "quarantine_file".into(), target: path.to_string(), reason: reason.to_string(), ..Default::default() };
        if path.is_empty() {
            info.status = "failed".into();
            info.reason = format!("{reason}; no path");
        } else if !force && is_protected_path(path) {
            info.status = "failed".into();
            info.reason = format!("{reason}; refusing to auto-quarantine protected system path");
        } else {
            match self.responder.quarantine_file(Path::new(path), &self.vault) {
                Ok(dest) => {
                    info.status = "success".into();
                    info.reason = format!("{reason}; moved to {}", dest.display());
                }
                Err(e) => {
                    info.status = "failed".into();
                    info.reason = format!("{reason}; {e:#}");
                }
            }
        }
        info
    }

    pub fn isolate(&self, allow: &[String]) -> ResponseInfo {
        let mut info = ResponseInfo { action: "isolate_host".into(), target: "host".into(), ..Default::default() };
        match self.responder.isolate_host(allow) {
            Ok(()) => {
                info.status = "success".into();
                if let Some(p) = &self.isolation_state {
                    let st = IsolationState { allow: allow.to_vec(), since: crate::util::now_rfc3339() };
                    if let Err(e) = write_atomic(p, &serde_json::to_vec(&st).unwrap_or_default()) {
                        info.reason = format!("isolation state not persisted: {e}");
                    }
                }
            }
            Err(e) => {
                info.status = "failed".into();
                info.reason = format!("{e:#}");
            }
        }
        info
    }

    pub fn release(&self) -> ResponseInfo {
        let mut info = ResponseInfo { action: "release_host".into(), target: "host".into(), ..Default::default() };
        match self.responder.release_host() {
            Ok(()) => {
                info.status = "success".into();
                if let Some(p) = &self.isolation_state {
                    let _ = std::fs::remove_file(p);
                }
            }
            Err(e) => {
                info.status = "failed".into();
                info.reason = format!("{e:#}");
            }
        }
        info
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

pub fn response_event(trigger: &Event, severity: u8, activity: Activity, info: ResponseInfo) -> Event {
    let mut e = Event::new(EventClass::ResponseAction, activity);
    e.agent_id = trigger.agent_id.clone();
    e.hostname = trigger.hostname.clone();
    e.os = trigger.os.clone();
    e.severity = severity;
    e.process = trigger.process.clone();
    e.file = trigger.file.clone();
    e.response = Some(info);
    e
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::detect::sigma_finding;
    use crate::event::Process;
    use crate::sigma::Rule;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Recorder {
        pub killed: Mutex<Vec<u32>>,
        pub isolated: Mutex<Vec<Vec<String>>>,
    }

    impl Responder for Recorder {
        fn kill_process(&self, pid: u32) -> anyhow::Result<()> {
            self.killed.lock().unwrap().push(pid);
            Ok(())
        }
        fn quarantine_file(&self, path: &Path, vault: &Path) -> anyhow::Result<PathBuf> {
            Ok(vault.join(path.file_name().unwrap_or_default()))
        }
        fn isolate_host(&self, allow: &[String]) -> anyhow::Result<()> {
            self.isolated.lock().unwrap().push(allow.to_vec());
            Ok(())
        }
        fn release_host(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn detection(action: &str) -> (Detection, Event) {
        let y = format!("title: x\nid: r\nlevel: high\nlogsource: {{category: process_creation}}\ndetection:\n  s:\n    Image|endswith: /nc\n  condition: s\nresponse: {{action: {action}, min_mode: prevent}}\n");
        let rule = Rule::from_yaml(&y).unwrap();
        let mut ev = Event::new(EventClass::ProcessActivity, Activity::Launch);
        ev.process = Some(Process { pid: 4242, path: "/tmp/nc".into(), name: "nc".into(), ..Default::default() });
        (Detection { finding: sigma_finding(&rule, &ev), response: rule.response.clone() }, ev)
    }

    #[test]
    fn acts_only_in_prevent_mode() {
        let rec = Arc::new(Recorder::default());
        let ex = ResponseExecutor::new(rec.clone(), PathBuf::from("/vault"));
        let (det, ev) = detection("kill_process");
        let mut pol = Policy::default();
        assert!(ex.on_detection(&det, &ev, &pol).is_none());
        assert!(rec.killed.lock().unwrap().is_empty());
        pol.mode = Mode::Prevent;
        let r = ex.on_detection(&det, &ev, &pol).unwrap();
        assert_eq!(r.class, EventClass::ResponseAction);
        assert_eq!(r.activity, Activity::Kill);
        assert_eq!(r.response.as_ref().unwrap().status, "success");
        assert_eq!(*rec.killed.lock().unwrap(), vec![4242]);
        // Exclusions win over prevent.
        pol.exclusions.process_names.push("nc".into());
        assert!(ex.on_detection(&det, &ev, &pol).is_none());
    }

    #[test]
    fn isolation_state_persists_and_reapplies() {
        let dir = std::env::temp_dir().join(format!("edr-iso-{}-{}", std::process::id(), crate::util::now_ns()));
        let state = dir.join("isolation.json");
        let rec = Arc::new(Recorder::default());
        let ex = ResponseExecutor::new(rec.clone(), dir.join("vault")).with_isolation_state(state.clone());
        assert!(ex.reapply_isolation(&[]).is_none());
        assert_eq!(ex.isolate(&["10.0.0.1:443".into()]).status, "success");
        assert!(ex.is_isolated());
        // "Restart": a new executor re-applies from disk.
        let ex2 = ResponseExecutor::new(rec, dir.join("vault")).with_isolation_state(state.clone());
        let info = ex2.reapply_isolation(&["edr.example:8443".into()]).unwrap();
        assert_eq!(info.status, "success");
        let st: IsolationState = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
        assert_eq!(st.allow, vec!["10.0.0.1:443".to_string(), "edr.example:8443".to_string()]);
        assert_eq!(ex2.release().status, "success");
        assert!(!ex2.is_isolated());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn guards_protected_targets() {
        let rec = Arc::new(Recorder::default());
        let ex = ResponseExecutor::new(rec.clone(), PathBuf::from("/vault"));
        assert_eq!(ex.kill(Some(1), "t").status, "failed");
        assert_eq!(ex.kill(Some(std::process::id()), "t").status, "failed");
        assert_eq!(ex.quarantine("/usr/bin/python3", "t", false).status, "failed");
        assert_eq!(ex.quarantine("C:\\Windows\\System32\\x.dll", "t", false).status, "failed");
        assert_eq!(ex.quarantine("/tmp/evil", "t", false).status, "success");
        let (det, ev) = detection("quarantine_file");
        let pol = Policy { mode: Mode::Prevent, ..Policy::default() };
        let r = ex.on_detection(&det, &ev, &pol).unwrap();
        assert_eq!(r.activity, Activity::Quarantine);
        assert_eq!(r.response.unwrap().target, "/tmp/nc");
    }
}
