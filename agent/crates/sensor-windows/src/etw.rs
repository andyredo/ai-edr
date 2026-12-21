//! ETW providers and callbacks. Every callback maps a raw ETW event to a contract-section-2 JSON
//! event and sends it to the core. Callbacks never block: on a full channel the event is dropped
//! and counted.
//!
//! Field names and event ids below follow the public provider manifests
//! (`wevtutil gp <provider> /ge /gm`). They were written without access to a Windows host; see
//! docs/windows-sensor.md ("Validation checklist") for the manifest checks to run on a lab VM.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ferrisetw::native::time::FileTime;
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::EventRecord;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::common::{self, file_name, process_uid, rfc3339_from_unix_ns, truncate_utf8};
use crate::filter;
use crate::procinfo;
use crate::proctable::ProcInfo;
use crate::sensor::Shared;

// Provider GUIDs
const KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
const KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
const KERNEL_REGISTRY: &str = "70EB4F03-C1DE-4F73-A051-33D13D5413BD";
const POWERSHELL: &str = "A0C1853B-5C40-4B15-8766-3CF1C58F985A";

// Keyword masks
const KW_PROCESS: u64 = 0x10;
const KW_IMAGE: u64 = 0x40;
const KW_FILE_CREATE: u64 = 0x80;
const KW_FILE_WRITE: u64 = 0x200;
const KW_FILE_DELETE_PATH: u64 = 0x400;
const KW_FILE_RENAME_PATH: u64 = 0x800;
const KW_FILE_CREATE_NEW: u64 = 0x1000;
const KW_REG_SET_VALUE: u64 = 0x10;

/// FileObject -> path tracker so Write events (which carry no name) can be attributed.
pub struct FileTracker {
    map: HashMap<u64, (String, bool)>,
    cap: usize,
}

impl FileTracker {
    pub fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), cap }
    }
    fn track(&mut self, obj: u64, path: String) {
        if self.map.len() >= self.cap {
            self.map.clear();
        }
        self.map.insert(obj, (path, false));
    }
    /// Returns the path the first time a tracked object is written.
    fn first_write(&mut self, obj: u64) -> Option<String> {
        match self.map.get_mut(&obj) {
            Some((p, reported)) if !*reported => {
                *reported = true;
                Some(p.clone())
            }
            _ => None,
        }
    }
}

/// UDP flows seen recently, to avoid one event per datagram.
pub struct UdpSeen(HashSet<(u32, IpAddr, u16)>);
impl UdpSeen {
    pub fn new() -> Self {
        Self(HashSet::new())
    }
    fn first(&mut self, k: (u32, IpAddr, u16)) -> bool {
        if self.0.len() > 16_384 {
            self.0.clear();
        }
        self.0.insert(k)
    }
}

pub(crate) fn providers(sh: &Arc<Shared>) -> Vec<Provider> {
    let mut v = Vec::new();

    let s = sh.clone();
    v.push(
        Provider::by_guid(KERNEL_PROCESS)
            .any(KW_PROCESS | if sh.cfg.image_load_events { KW_IMAGE } else { 0 })
            .level(4)
            .add_filter(EventFilter::ByEventIds(vec![1, 2, 5]))
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| with_parser(r, l, |p| on_process(&s, r, p)))
            .build(),
    );

    if sh.cfg.file_events {
        let s = sh.clone();
        v.push(
            Provider::by_guid(KERNEL_FILE)
                .any(KW_FILE_CREATE | KW_FILE_WRITE | KW_FILE_DELETE_PATH | KW_FILE_RENAME_PATH | KW_FILE_CREATE_NEW)
                .level(5)
                .add_filter(EventFilter::ByEventIds(vec![12, 16, 26, 27, 30]))
                .add_callback(move |r: &EventRecord, l: &SchemaLocator| with_parser(r, l, |p| on_file(&s, r, p)))
                .build(),
        );
    }

    if sh.cfg.network_events {
        let s = sh.clone();
        v.push(
            Provider::by_guid(KERNEL_NETWORK)
                .any(0xFFFF_FFFF_FFFF_FFFF)
                .level(4)
                // 12/28 TCP connect v4/v6, 15/31 TCP accept v4/v6, 42/58 UDP send v4/v6
                .add_filter(EventFilter::ByEventIds(vec![12, 15, 28, 31, 42, 58]))
                .add_callback(move |r: &EventRecord, l: &SchemaLocator| with_parser(r, l, |p| on_network(&s, r, p)))
                .build(),
        );
    }

    if sh.cfg.dns_events {
        let s = sh.clone();
        v.push(
            Provider::by_guid(DNS_CLIENT)
                .any(0xFFFF_FFFF_FFFF_FFFF)
                .level(5)
                .add_filter(EventFilter::ByEventIds(vec![3008]))
                .add_callback(move |r: &EventRecord, l: &SchemaLocator| with_parser(r, l, |p| on_dns(&s, r, p)))
                .build(),
        );
    }

    if sh.cfg.registry_events {
        let s = sh.clone();
        v.push(
            Provider::by_guid(KERNEL_REGISTRY)
                .any(KW_REG_SET_VALUE)
                .level(4)
                .add_filter(EventFilter::ByEventIds(vec![5]))
                .add_callback(move |r: &EventRecord, l: &SchemaLocator| with_parser(r, l, |p| on_registry(&s, r, p)))
                .build(),
        );
    }

    if sh.cfg.script_capture {
        let s = sh.clone();
        v.push(
            Provider::by_guid(POWERSHELL)
                .any(0)
                .level(5)
                .add_filter(EventFilter::ByEventIds(vec![4104]))
                .add_callback(move |r: &EventRecord, l: &SchemaLocator| with_parser(r, l, |p| on_powershell(&s, r, p)))
                .build(),
        );
    }
    v
}

fn with_parser<F: FnOnce(&Parser)>(r: &EventRecord, l: &SchemaLocator, f: F) {
    match l.event_schema(r) {
        Ok(schema) => {
            let p = Parser::create(r, &schema);
            f(&p);
        }
        Err(e) => log::trace!("sensor-windows: no schema for event {}: {:?}", r.event_id(), e),
    }
}

// ---------- field helpers ----------

fn string(p: &Parser, name: &str) -> Option<String> {
    p.try_parse::<String>(name).ok()
}

fn number(p: &Parser, name: &str) -> Option<u64> {
    if let Ok(v) = p.try_parse::<u32>(name) {
        return Some(v as u64);
    }
    if let Ok(v) = p.try_parse::<u64>(name) {
        return Some(v);
    }
    if let Ok(v) = p.try_parse::<Pointer>(name) {
        return Some(*v as u64);
    }
    if let Ok(v) = p.try_parse::<u16>(name) {
        return Some(v as u64);
    }
    if let Ok(v) = p.try_parse::<u8>(name) {
        return Some(v as u64);
    }
    None
}

fn ip(p: &Parser, name: &str) -> Option<IpAddr> {
    if let Ok(a) = p.try_parse::<IpAddr>(name) {
        return Some(a);
    }
    // Some manifests declare IPv4 as a plain UInt32 holding the address in network byte order.
    p.try_parse::<u32>(name).ok().map(|x| IpAddr::V4(Ipv4Addr::from(x.to_le_bytes())))
}

/// Ports in the Kernel-Network manifest are network byte order.
fn port(p: &Parser, name: &str) -> Option<u16> {
    p.try_parse::<u16>(name).ok().map(u16::from_be)
}

fn filetime_raw_to_unix_ns(ft: i64) -> i128 {
    (ft as i128 - 116_444_736_000_000_000i128) * 100
}

fn event_ns(r: &EventRecord) -> i128 {
    filetime_raw_to_unix_ns(r.raw_timestamp())
}

fn to_dos(sh: &Shared, nt: &str) -> String {
    filter::nt_to_dos(nt, &sh.devmap.lock().unwrap())
}

// ---------- process context ----------

/// Build (and cache) the process object for `pid`.
fn process_json(sh: &Shared, pid: u32) -> Value {
    if let Some(p) = sh.procs.lock().unwrap().get(pid) {
        return p.to_json();
    }
    let info = lazy_lookup(sh, pid);
    let j = info.to_json();
    if !info.path.is_empty() {
        sh.procs.lock().unwrap().insert(info);
    }
    j
}

/// Create a ProcInfo for a process we did not see start (it existed before the sensor or the
/// start event was filtered). Start time is read from the OS so the uid is stable.
fn lazy_lookup(sh: &Shared, pid: u32) -> ProcInfo {
    let live = procinfo::query_live(pid);
    let path = live.path;
    ProcInfo {
        pid,
        ppid: 0,
        start_ns: live.start_ns,
        uid: process_uid(&sh.base.agent_id, pid, live.start_ns),
        parent_uid: String::new(),
        lineage: vec![],
        name: file_name(&path).to_string(),
        path,
        cmd_line: live.cmd_line,
        user: live.user,
        sha256: String::new(),
    }
}

/// Seed the table with running processes (called once from `WindowsSensor::start`).
pub(crate) fn seed(sh: &Shared) {
    for (pid, ppid) in procinfo::snapshot() {
        let mut info = lazy_lookup(sh, pid);
        info.ppid = ppid;
        if let Some(parent) = sh.procs.lock().unwrap().get(ppid) {
            info.parent_uid = parent.uid.clone();
            info.lineage = parent.child_lineage();
        }
        if !info.path.is_empty() {
            sh.procs.lock().unwrap().insert(info);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit(
    sh: &Shared,
    class: &str,
    activity: &str,
    severity: u8,
    time_ns: i128,
    process: Value,
    actor_process: Option<Value>,
    extra: Vec<(&str, Value)>,
) {
    let mut ev: Map<String, Value> =
        common::new_event(&sh.base, class, activity, severity, rfc3339_from_unix_ns(time_ns));
    // `actor` is stamped by the core ProcessTable; only launch/terminate carry the parent here.
    if let Some(ap) = actor_process {
        let user = process.get("user").cloned().unwrap_or(json!(""));
        ev.insert("actor".into(), json!({ "process": ap, "user": user }));
    }
    ev.insert("process".into(), process);
    for (k, v) in extra {
        ev.insert(k.into(), v);
    }
    if let Some(e) = common::to_event(ev) {
        sh.send(e);
    }
}

// ---------- Microsoft-Windows-Kernel-Process ----------

fn on_process(sh: &Shared, r: &EventRecord, p: &Parser) {
    match r.event_id() {
        1 => process_start(sh, r, p),
        2 => process_stop(sh, r, p),
        5 => image_load(sh, r, p),
        _ => {}
    }
}

fn process_start(sh: &Shared, r: &EventRecord, p: &Parser) {
    let pid = number(p, "ProcessID").unwrap_or(0) as u32;
    if pid == 0 {
        return;
    }
    let ppid = number(p, "ParentProcessID").unwrap_or(0) as u32;
    let start_ns = p
        .try_parse::<FileTime>("CreateTime")
        .map(|f| f.as_unix_timestamp_nanos())
        .unwrap_or_else(|_| event_ns(r));
    let image = string(p, "ImageName").unwrap_or_default();

    // The process may already be gone (short-lived); fall back to the event contents.
    let live = procinfo::query_live(pid);
    let path = if !live.path.is_empty() { live.path } else { to_dos(sh, &image) };
    let cmd_line = if !live.cmd_line.is_empty() {
        live.cmd_line
    } else {
        string(p, "CommandLine").unwrap_or_default()
    };
    let sha256 = if sh.cfg.hash_images && !path.is_empty() {
        sh.hashes.lock().unwrap().sha256(&path, sh.cfg.hash_max_bytes)
    } else {
        String::new()
    };

    let parent = {
        let known = sh.procs.lock().unwrap().get(ppid).cloned();
        match known {
            Some(pp) => pp,
            None => {
                let pp = lazy_lookup(sh, ppid);
                if !pp.path.is_empty() {
                    sh.procs.lock().unwrap().insert(pp.clone());
                }
                pp
            }
        }
    };

    let info = ProcInfo {
        pid,
        ppid,
        start_ns,
        uid: process_uid(&sh.base.agent_id, pid, start_ns),
        parent_uid: parent.uid.clone(),
        lineage: parent.child_lineage(),
        name: file_name(&path).to_string(),
        path,
        cmd_line,
        user: live.user,
        sha256,
    };
    let pj = info.to_json();
    let parent_j = parent.to_json();
    sh.procs.lock().unwrap().insert(info);
    emit(sh, "process_activity", "launch", 0, event_ns(r), pj, Some(parent_j), vec![]);
}

fn process_stop(sh: &Shared, r: &EventRecord, p: &Parser) {
    let pid = number(p, "ProcessID").unwrap_or(0) as u32;
    if pid == 0 {
        return;
    }
    let Some(info) = sh.procs.lock().unwrap().remove(pid) else { return };
    let parent_j = sh.procs.lock().unwrap().get(info.ppid).map(|x| x.to_json());
    emit(sh, "process_activity", "terminate", 0, event_ns(r), info.to_json(), parent_j, vec![]);
}

fn image_load(sh: &Shared, r: &EventRecord, p: &Parser) {
    let pid = number(p, "ProcessID").unwrap_or(r.process_id() as u64) as u32;
    let image = string(p, "ImageName").unwrap_or_default();
    if image.is_empty() {
        return;
    }
    let path = to_dos(sh, &image);
    if !filter::module_interesting(&path) {
        return;
    }
    let sha256 = if sh.cfg.hash_images { sh.hashes.lock().unwrap().sha256(&path, sh.cfg.hash_max_bytes) } else { String::new() };
    let pj = process_json(sh, pid);
    emit(
        sh,
        "module_activity",
        "load",
        0,
        event_ns(r),
        pj,
        None,
        vec![("module", json!({ "path": path, "sha256": sha256, "signer": "" }))],
    );
}

// ---------- Microsoft-Windows-Kernel-File ----------

fn on_file(sh: &Shared, r: &EventRecord, p: &Parser) {
    let nt_name = |names: &[&str]| names.iter().find_map(|n| string(p, n));
    match r.event_id() {
        // Create: only remember interesting objects, so later Write events can be attributed.
        12 => {
            let (Some(obj), Some(name)) = (number(p, "FileObject"), nt_name(&["FileName"])) else { return };
            let path = to_dos(sh, &name);
            if filter::file_interesting(&path, false) {
                sh.files.lock().unwrap().track(obj, path);
            }
        }
        16 => {
            let Some(obj) = number(p, "FileObject") else { return };
            if let Some(path) = sh.files.lock().unwrap().first_write(obj) {
                file_event(sh, r, "modify", path, "");
            }
        }
        26 => {
            if let Some(name) = nt_name(&["FilePath", "FileName"]) {
                let path = to_dos(sh, &name);
                if filter::file_interesting(&path, false) {
                    file_event(sh, r, "delete", path, "");
                }
            }
        }
        27 => {
            // Only the source path is exposed by this event; the destination arrives via the
            // follow-up Create/CreateNewFile for the new name when it is interesting.
            if let Some(name) = nt_name(&["FilePath", "FileName"]) {
                let path = to_dos(sh, &name);
                if filter::file_interesting(&path, false) {
                    file_event(sh, r, "rename", path, "");
                }
            }
        }
        30 => {
            if let Some(name) = nt_name(&["FileName", "FilePath"]) {
                let path = to_dos(sh, &name);
                if filter::file_interesting(&path, false) {
                    file_event(sh, r, "create", path, "");
                }
            }
        }
        _ => {}
    }
}

fn file_event(sh: &Shared, r: &EventRecord, activity: &str, path: String, target: &str) {
    let pid = r.process_id();
    if pid == sh.self_pid {
        return;
    }
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let pj = process_json(sh, pid);
    emit(
        sh,
        "file_activity",
        activity,
        0,
        event_ns(r),
        pj,
        None,
        vec![("file", json!({ "path": path, "target_path": target, "sha256": "", "size": size }))],
    );
}

// ---------- Microsoft-Windows-Kernel-Network ----------

fn on_network(sh: &Shared, r: &EventRecord, p: &Parser) {
    let (activity, protocol, direction) = match r.event_id() {
        12 | 28 => ("connect", "tcp", "outbound"),
        15 | 31 => ("accept", "tcp", "inbound"),
        42 | 58 => ("connect", "udp", "outbound"),
        _ => return,
    };
    let pid = number(p, "PID").unwrap_or(r.process_id() as u64) as u32;
    let (Some(daddr), Some(saddr)) = (ip(p, "daddr"), ip(p, "saddr")) else { return };
    let dport = port(p, "dport").unwrap_or(0);
    let sport = port(p, "sport").unwrap_or(0);

    if protocol == "udp" {
        let skip = dport == 53 || daddr.is_multicast() || daddr.is_unspecified() || is_broadcast(&daddr);
        if skip || !sh.udp.lock().unwrap().first((pid, daddr, dport)) {
            return;
        }
    }
    // For accepted connections the "d" side is the remote peer in this manifest; keep the
    // contract meaning: src = local for outbound, src = remote for inbound.
    let (src_ip, src_port, dst_ip, dst_port) = if direction == "inbound" {
        (daddr, dport, saddr, sport)
    } else {
        (saddr, sport, daddr, dport)
    };
    let pj = process_json(sh, pid);
    emit(
        sh,
        "network_activity",
        activity,
        0,
        event_ns(r),
        pj,
        None,
        vec![(
            "network",
            json!({
                "direction": direction, "protocol": protocol,
                "src_ip": src_ip.to_string(), "src_port": src_port,
                "dst_ip": dst_ip.to_string(), "dst_port": dst_port,
                "hostname": ""
            }),
        )],
    );
}

fn is_broadcast(a: &IpAddr) -> bool {
    matches!(a, IpAddr::V4(v) if v.is_broadcast())
}

// ---------- Microsoft-Windows-DNS-Client ----------

fn dns_rtype(t: u32) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    }
}

fn on_dns(sh: &Shared, r: &EventRecord, p: &Parser) {
    if r.event_id() != 3008 {
        return;
    }
    let Some(name) = string(p, "QueryName") else { return };
    let name = name.trim_end_matches('.').to_string();
    if name.is_empty() || name.eq_ignore_ascii_case("localhost") {
        return;
    }
    let rtype = dns_rtype(number(p, "QueryType").unwrap_or(0) as u32);
    let answers: Vec<String> = string(p, "QueryResults")
        .unwrap_or_default()
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let pj = process_json(sh, r.process_id());
    emit(
        sh,
        "dns_activity",
        "query",
        0,
        event_ns(r),
        pj,
        None,
        vec![("dns", json!({ "query": name, "rtype": rtype, "answers": answers }))],
    );
}

// ---------- Microsoft-Windows-Kernel-Registry ----------

fn on_registry(sh: &Shared, r: &EventRecord, p: &Parser) {
    if r.event_id() != 5 {
        return;
    }
    let Some(raw_key) = string(p, "KeyName").or_else(|| string(p, "RelativeName")) else { return };
    let value_name = string(p, "ValueName").unwrap_or_default();
    let key = filter::normalize_registry_key(&raw_key);
    if !filter::registry_interesting(&key, &value_name) {
        return;
    }
    let reg_type = number(p, "Type").unwrap_or(0) as u32;
    let data = p
        .try_parse::<Vec<u8>>("CapturedData")
        .map(|d| filter::decode_reg_data(reg_type, &d))
        .unwrap_or_default();
    let pid = r.process_id();
    if pid == sh.self_pid {
        return;
    }
    let pj = process_json(sh, pid);
    // Sigma convention: TargetObject is the key path including the value name.
    let target = if value_name.is_empty() { key } else { format!("{key}\\{value_name}") };
    emit(
        sh,
        "registry_activity",
        "set",
        0,
        event_ns(r),
        pj,
        None,
        vec![("registry", json!({ "key": target, "value_name": value_name, "data": data }))],
    );
}

// ---------- Microsoft-Windows-PowerShell (4104 ScriptBlock) ----------

fn on_powershell(sh: &Shared, r: &EventRecord, p: &Parser) {
    if r.event_id() != 4104 {
        return;
    }
    let pid = r.process_id();
    if pid == sh.self_pid {
        return;
    }
    let Some(text) = string(p, "ScriptBlockText") else { return };
    let id = string(p, "ScriptBlockId").unwrap_or_default();
    let number_ = number(p, "MessageNumber").unwrap_or(1) as u32;
    let total = number(p, "MessageTotal").unwrap_or(1) as u32;
    let Some(full) = sh.scripts.lock().unwrap().push(&id, number_, total, text) else { return };

    let path = string(p, "Path").unwrap_or_default();
    let sha = hex::encode(Sha256::digest(full.as_bytes()));
    let excerpt = truncate_utf8(&full, sh.cfg.excerpt_bytes).to_string();
    let mut pj = process_json(sh, pid);
    pj["script"] = json!({
        "interpreter": "powershell",
        "path": path,
        "content_sha256": sha,
        "content_excerpt": excerpt,
    });
    emit(sh, "script_activity", "execute", 0, event_ns(r), pj, None, vec![]);
}
