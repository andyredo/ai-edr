//! Small shared helpers: ids, time formatting, hashing.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// UUIDv7 string (time ordered, so ids sort by creation time).
pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// Current UTC time as RFC3339 with nanoseconds.
pub fn now_rfc3339() -> String {
    format_rfc3339(OffsetDateTime::now_utc())
}

pub fn now_ns() -> u64 {
    let t = OffsetDateTime::now_utc().unix_timestamp_nanos();
    u64::try_from(t).unwrap_or(0)
}

pub fn ns_to_rfc3339(ns: u64) -> String {
    match OffsetDateTime::from_unix_timestamp_nanos(ns as i128) {
        Ok(t) => format_rfc3339(t),
        Err(_) => String::new(),
    }
}

fn format_rfc3339(t: OffsetDateTime) -> String {
    // Rfc3339 formatting of a UTC OffsetDateTime only fails for years outside
    // 0..=9999, which cannot come from a system clock or u64 nanoseconds.
    t.format(&Rfc3339).unwrap_or_default()
}

/// Parse RFC3339 to ns since epoch (0 if unparsable or before the epoch).
pub fn rfc3339_to_ns(s: &str) -> u64 {
    OffsetDateTime::parse(s, &Rfc3339)
        .ok()
        .and_then(|t| u64::try_from(t.unix_timestamp_nanos()).ok())
        .unwrap_or(0)
}

pub fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Stream-hash a file. Returns `None` if unreadable or larger than `max_bytes`.
pub fn sha256_file(path: &Path, max_bytes: u64) -> Option<String> {
    let f = File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    sha256_reader(f, max_bytes)
}

pub fn sha256_reader<R: Read>(mut r: R, max_bytes: u64) -> Option<String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        total += n as u64;
        if total > max_bytes {
            return None;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

/// Process GUID per contract section 5:
/// `hex(sha256(agent_id || pid || start_time_ns))[:32]` where `agent_id` is
/// its UTF-8 string, `pid` is 4 bytes big-endian and `start_time_ns` is
/// 8 bytes big-endian (fixed widths avoid concatenation ambiguity).
pub fn process_uid(agent_id: &str, pid: u32, start_ns: u64) -> String {
    let mut h = Sha256::new();
    h.update(agent_id.as_bytes());
    h.update(pid.to_be_bytes());
    h.update(start_ns.to_be_bytes());
    let mut s = hex::encode(h.finalize());
    s.truncate(32);
    s
}

/// Truncate a string to at most `max` bytes on a char boundary.
pub fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
}

/// Lossy UTF-8 of the first `max` bytes of a byte slice.
pub fn excerpt(bytes: &[u8], max: usize) -> String {
    let take = bytes.len().min(max);
    let mut s = String::from_utf8_lossy(&bytes[..take]).into_owned();
    // Replacement chars can expand the string; enforce the byte budget.
    truncate_utf8(&mut s, max);
    s
}

pub fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
    Ok(b)
}

/// Basename for both `/` and `\` separated paths.
pub fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_is_stable_and_32_hex() {
        let a = process_uid("agent", 42, 1_700_000_000_000_000_000);
        assert_eq!(a.len(), 32);
        assert_eq!(a, process_uid("agent", 42, 1_700_000_000_000_000_000));
        assert_ne!(a, process_uid("agent", 42, 1_700_000_000_000_000_001));
    }

    #[test]
    fn time_roundtrip() {
        let ns = 1_700_000_000_123_456_789u64;
        let s = ns_to_rfc3339(ns);
        assert!(s.ends_with('Z'), "{s}");
        assert_eq!(rfc3339_to_ns(&s), ns);
    }

    #[test]
    fn truncation_respects_char_boundary() {
        let mut s = "héllo".to_string();
        truncate_utf8(&mut s, 2);
        assert_eq!(s, "h");
        assert_eq!(basename("C:\\Windows\\cmd.exe"), "cmd.exe");
        assert_eq!(basename("/usr/bin/bash"), "bash");
    }
}
