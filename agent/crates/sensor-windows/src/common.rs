//! Event construction helpers. Sensors build JSON per docs/CONTRACTS.md section 2 and convert it to
//! `edr_core::event::Event` at a single point (`to_event`), so the sensor does not depend on the
//! exact field layout of the core structs beyond serde compatibility with the contract.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default)]
pub struct Base {
    /// Optional. Left empty, the core pipeline stamps `agent_id` and assigns process uids itself.
    pub agent_id: String,
    pub hostname: String,
}

pub const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

pub fn rfc3339_from_unix_ns(ns: i128) -> String {
    let secs = ns.div_euclid(1_000_000_000) as i64;
    let sub = ns.rem_euclid(1_000_000_000) as u32;
    match chrono::DateTime::from_timestamp(secs, sub) {
        Some(dt) => dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        None => now_rfc3339(),
    }
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

/// Contract section 5: uid = hex(sha256(agent_id || pid || start_time_ns))[:32]
pub fn process_uid(agent_id: &str, pid: u32, start_ns: i128) -> String {
    let mut h = Sha256::new();
    h.update(agent_id.as_bytes());
    h.update(pid.to_string().as_bytes());
    h.update(start_ns.to_string().as_bytes());
    hex::encode(h.finalize())[..32].to_string()
}

/// Base event with common fields. `time` is RFC3339Nano UTC.
pub fn new_event(base: &Base, class: &str, activity: &str, severity: u8, time: String) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".into(), json!(uuid::Uuid::now_v7().to_string()));
    m.insert("time".into(), json!(time));
    m.insert("agent_id".into(), json!(base.agent_id)); // empty: the core stamps it (Event::stamp_host)
    m.insert("hostname".into(), json!(base.hostname));
    m.insert("os".into(), json!("windows"));
    m.insert("class".into(), json!(class));
    m.insert("activity".into(), json!(activity));
    m.insert("severity".into(), json!(severity));
    m
}

pub fn to_event(v: Map<String, Value>) -> Option<edr_core::event::Event> {
    match serde_json::from_value::<edr_core::event::Event>(Value::Object(v)) {
        Ok(e) => Some(e),
        Err(e) => {
            log::debug!("sensor-windows: event rejected by edr-core schema: {e}");
            None
        }
    }
}

/// Streaming SHA-256 of a reader (does not rely on `sha2`'s optional `std::io::Write` impl).
pub fn sha256_reader<R: std::io::Read>(mut r: R) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Truncate to at most `max` bytes on a char boundary.
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_is_32_hex() {
        let u = process_uid("a", 4, 1);
        assert_eq!(u.len(), 32);
        assert_ne!(u, process_uid("a", 5, 1));
    }

    #[test]
    fn truncates_on_boundary() {
        assert_eq!(truncate_utf8("aé", 2), "a");
        assert_eq!(truncate_utf8("abc", 10), "abc");
    }

    #[test]
    fn time_roundtrip() {
        assert_eq!(rfc3339_from_unix_ns(0), "1970-01-01T00:00:00.000000000Z");
    }

    #[test]
    fn name_of_path() {
        assert_eq!(file_name(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
    }
}
