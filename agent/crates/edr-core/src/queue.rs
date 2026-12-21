//! Disk-backed bounded queue of NDJSON lines.
//!
//! Lines are appended to the active segment file; segments rotate by size.
//! The uploader takes the oldest closed segment as one batch and deletes it
//! on acknowledgement. When the total size exceeds the cap, the oldest
//! segments are deleted (drop-oldest) so the newest telemetry survives an
//! outage. Survives restarts: existing segments are picked up on open.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::Context;

const SEG_EXT: &str = "seg";
const MAX_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
const MIN_SEGMENT_BYTES: u64 = 16 * 1024;

#[derive(Debug)]
struct Segment {
    seq: u64,
    bytes: u64,
    lines: u64,
}

struct Active {
    seg: Segment,
    w: BufWriter<File>,
}

struct Inner {
    dir: PathBuf,
    max_bytes: u64,
    seg_max: u64,
    active: Option<Active>,
    closed: VecDeque<Segment>,
    /// Bytes on disk (closed + active, including unflushed buffer).
    total: u64,
    next_seq: u64,
    dropped_lines: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub bytes: u64,
    pub lines: u64,
    pub segments: usize,
    pub dropped_lines: u64,
}

/// One upload unit.
#[derive(Debug)]
pub struct Batch {
    pub seq: u64,
    pub lines: u64,
    pub data: Vec<u8>,
}

pub struct DiskQueue {
    inner: Mutex<Inner>,
}

fn seg_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(format!("{seq:020}.{SEG_EXT}"))
}

fn segment_size_for(max_bytes: u64) -> u64 {
    (max_bytes / 8).clamp(MIN_SEGMENT_BYTES, MAX_SEGMENT_BYTES)
}

impl DiskQueue {
    pub fn open(dir: &Path, max_bytes: u64) -> anyhow::Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("create queue dir {}", dir.display()))?;
        let mut segs = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some(SEG_EXT) {
                continue;
            }
            let Some(seq) = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()) else {
                continue;
            };
            match recover_segment(&p) {
                Ok((bytes, lines)) if bytes > 0 => segs.push(Segment { seq, bytes, lines }),
                _ => {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        segs.sort_by_key(|s| s.seq);
        let total = segs.iter().map(|s| s.bytes).sum();
        let next_seq = segs.last().map_or(1, |s| s.seq + 1);
        let mut inner = Inner {
            dir: dir.to_path_buf(),
            max_bytes: max_bytes.max(MIN_SEGMENT_BYTES),
            seg_max: segment_size_for(max_bytes),
            active: None,
            closed: segs.into(),
            total,
            next_seq,
            dropped_lines: 0,
        };
        inner.enforce_cap();
        Ok(DiskQueue { inner: Mutex::new(inner) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave the queue logically
        // corrupt (files are the source of truth), so recover from poison.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Append one NDJSON line (must end with `\n`).
    pub fn push(&self, line: &[u8]) -> anyhow::Result<()> {
        self.lock().push(line)
    }

    pub fn flush(&self) {
        let mut g = self.lock();
        if let Some(a) = g.active.as_mut() {
            let _ = a.w.flush();
        }
    }

    /// Oldest batch, rotating the active segment if nothing is closed yet.
    /// The batch stays queued until `ack`.
    pub fn next_batch(&self) -> Option<Batch> {
        let mut g = self.lock();
        if g.closed.is_empty() {
            g.rotate();
        }
        while let Some(seg) = g.closed.front() {
            let (seq, lines) = (seg.seq, seg.lines);
            let path = seg_path(&g.dir, seq);
            let mut data = Vec::with_capacity(seg.bytes as usize);
            match File::open(&path).and_then(|mut f| f.read_to_end(&mut data)) {
                Ok(_) if !data.is_empty() => return Some(Batch { seq, lines, data }),
                _ => {
                    // Unreadable or vanished: drop it and continue.
                    if let Some(s) = g.closed.pop_front() {
                        g.total = g.total.saturating_sub(s.bytes);
                        g.dropped_lines += s.lines;
                    }
                    let _ = fs::remove_file(&path);
                }
            }
        }
        None
    }

    pub fn ack(&self, seq: u64) {
        let mut g = self.lock();
        if let Some(pos) = g.closed.iter().position(|s| s.seq == seq) {
            if let Some(s) = g.closed.remove(pos) {
                g.total = g.total.saturating_sub(s.bytes);
            }
            let _ = fs::remove_file(seg_path(&g.dir, seq));
        }
    }

    pub fn set_max_bytes(&self, max_bytes: u64) {
        let mut g = self.lock();
        g.max_bytes = max_bytes.max(MIN_SEGMENT_BYTES);
        g.seg_max = segment_size_for(max_bytes);
        g.enforce_cap();
    }

    pub fn stats(&self) -> QueueStats {
        let g = self.lock();
        QueueStats {
            bytes: g.total,
            lines: g.closed.iter().map(|s| s.lines).sum::<u64>() + g.active.as_ref().map_or(0, |a| a.seg.lines),
            segments: g.closed.len() + usize::from(g.active.is_some()),
            dropped_lines: g.dropped_lines,
        }
    }
}

impl Inner {
    fn push(&mut self, line: &[u8]) -> anyhow::Result<()> {
        let len = line.len() as u64;
        if len == 0 {
            return Ok(());
        }
        if len > self.seg_max || len > self.max_bytes {
            self.dropped_lines += 1;
            return Ok(());
        }
        if self.active.as_ref().is_some_and(|a| a.seg.bytes + len > self.seg_max) {
            self.rotate();
        }
        if self.active.is_none() {
            let seq = self.next_seq;
            self.next_seq += 1;
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(seg_path(&self.dir, seq))
                .context("open queue segment")?;
            self.active = Some(Active { seg: Segment { seq, bytes: 0, lines: 0 }, w: BufWriter::with_capacity(64 * 1024, f) });
        }
        if let Some(a) = self.active.as_mut() {
            a.w.write_all(line).context("write queue segment")?;
            a.seg.bytes += len;
            a.seg.lines += 1;
        }
        self.total += len;
        self.enforce_cap();
        Ok(())
    }

    fn rotate(&mut self) {
        if let Some(mut a) = self.active.take() {
            let _ = a.w.flush();
            if a.seg.bytes > 0 {
                self.closed.push_back(a.seg);
            } else {
                let _ = fs::remove_file(seg_path(&self.dir, a.seg.seq));
            }
        }
    }

    fn enforce_cap(&mut self) {
        while self.total > self.max_bytes {
            if let Some(s) = self.closed.pop_front() {
                let _ = fs::remove_file(seg_path(&self.dir, s.seq));
                self.total = self.total.saturating_sub(s.bytes);
                self.dropped_lines += s.lines;
                continue;
            }
            // Only the active segment remains and it alone exceeds the cap.
            if self.active.is_some() {
                self.rotate();
                continue;
            }
            break;
        }
    }
}

/// Count bytes/lines and cut a torn trailing line left by a crash.
fn recover_segment(p: &Path) -> std::io::Result<(u64, u64)> {
    let mut data = Vec::new();
    File::open(p)?.read_to_end(&mut data)?;
    let keep = match data.iter().rposition(|b| *b == b'\n') {
        Some(i) => i + 1,
        None => 0,
    };
    if keep != data.len() {
        let f = OpenOptions::new().write(true).open(p)?;
        f.set_len(keep as u64)?;
    }
    let lines = data[..keep].iter().filter(|b| **b == b'\n').count() as u64;
    Ok((keep as u64, lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("edr-q-{name}-{}-{}", std::process::id(), crate::util::now_ns()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn line(i: usize, pad: usize) -> Vec<u8> {
        let mut s = format!("{{\"i\":{i},\"p\":\"{}\"}}", "x".repeat(pad)).into_bytes();
        s.push(b'\n');
        s
    }

    #[test]
    fn fifo_batches_and_ack() {
        let d = tmpdir("fifo");
        let q = DiskQueue::open(&d, 1024 * 1024).unwrap();
        for i in 0..10 {
            q.push(&line(i, 10)).unwrap();
        }
        let b = q.next_batch().unwrap();
        assert_eq!(b.lines, 10);
        assert!(b.data.starts_with(b"{\"i\":0"));
        // Not acked: same batch again.
        let b2 = q.next_batch().unwrap();
        assert_eq!(b2.seq, b.seq);
        q.ack(b.seq);
        assert!(q.next_batch().is_none());
        assert_eq!(q.stats().bytes, 0);
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn drop_oldest_when_over_cap() {
        let d = tmpdir("cap");
        // 64 KiB cap -> 16 KiB segments.
        let q = DiskQueue::open(&d, 64 * 1024).unwrap();
        let n = 2000;
        for i in 0..n {
            q.push(&line(i, 200)).unwrap();
        }
        let st = q.stats();
        assert!(st.bytes <= 64 * 1024, "bytes {}", st.bytes);
        assert!(st.dropped_lines > 0);
        // Newest data survives: the last line is still queued, the first is gone.
        let mut all = Vec::new();
        while let Some(b) = q.next_batch() {
            all.extend_from_slice(&b.data);
            q.ack(b.seq);
        }
        let text = String::from_utf8(all).unwrap();
        assert!(text.contains(&format!("\"i\":{}", n - 1)));
        assert!(!text.contains("\"i\":0,"));
        let kept = text.lines().count() as u64;
        assert_eq!(kept + st.dropped_lines, n as u64);
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn survives_restart_and_trims_torn_line() {
        let d = tmpdir("restart");
        {
            let q = DiskQueue::open(&d, 1024 * 1024).unwrap();
            q.push(&line(1, 1)).unwrap();
            q.push(&line(2, 1)).unwrap();
            q.flush();
        }
        // Simulate a crash mid-write.
        let seg = fs::read_dir(&d).unwrap().next().unwrap().unwrap().path();
        let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(b"{\"torn\":").unwrap();
        drop(f);
        let q = DiskQueue::open(&d, 1024 * 1024).unwrap();
        let b = q.next_batch().unwrap();
        assert_eq!(b.lines, 2);
        assert!(b.data.ends_with(b"\n"));
        q.push(&line(3, 1)).unwrap();
        q.ack(b.seq);
        let b = q.next_batch().unwrap();
        assert!(b.data.starts_with(b"{\"i\":3"));
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn oversized_line_is_dropped() {
        let d = tmpdir("big");
        let q = DiskQueue::open(&d, 64 * 1024).unwrap();
        q.push(&line(0, 100_000)).unwrap();
        assert_eq!(q.stats().dropped_lines, 1);
        assert!(q.next_batch().is_none());
        fs::remove_dir_all(&d).ok();
    }
}
