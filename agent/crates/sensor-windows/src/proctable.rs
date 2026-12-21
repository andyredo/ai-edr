//! Small per-sensor process cache used to attach process context (path, command line, user) to raw
//! events that only carry a PID (file, network, DNS, registry, script events), so that the core
//! `ProcessTable` can still resolve unknown processes. The cache never emits `uid`, `parent_uid`
//! or `lineage`: the core assigns those (contract section 5) and would otherwise inherit values
//! computed with an unknown agent id.

use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub start_ns: i128,
    pub uid: String,
    pub parent_uid: String,
    pub lineage: Vec<String>,
    pub name: String,
    pub path: String,
    pub cmd_line: String,
    pub user: String,
    pub sha256: String,
}

impl ProcInfo {
    pub fn to_json(&self) -> Value {
        json!({
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "path": self.path,
            "cmd_line": self.cmd_line,
            "user": self.user,
            "sha256": self.sha256,
            "start_time": super::common::rfc3339_from_unix_ns(self.start_ns),
        })
    }

    /// Lineage for a child of this process: our lineage plus our uid, at most 16 entries (contract section 5).
    pub fn child_lineage(&self) -> Vec<String> {
        let mut l = self.lineage.clone();
        if !self.uid.is_empty() {
            l.push(self.uid.clone());
        }
        if l.len() > 16 {
            let cut = l.len() - 16;
            l.drain(..cut);
        }
        l
    }
}

pub struct ProcTable {
    map: HashMap<u32, ProcInfo>,
    cap: usize,
}

impl ProcTable {
    pub fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), cap }
    }
    pub fn insert(&mut self, p: ProcInfo) {
        if self.map.len() >= self.cap {
            // Bounded memory: drop an arbitrary half. Entries are re-created lazily from the OS on demand.
            let victims: Vec<u32> = self.map.keys().copied().take(self.cap / 2).collect();
            for k in victims {
                self.map.remove(&k);
            }
        }
        self.map.insert(p.pid, p);
    }
    pub fn get(&self, pid: u32) -> Option<&ProcInfo> {
        self.map.get(&pid)
    }
    pub fn remove(&mut self, pid: u32) -> Option<ProcInfo> {
        self.map.remove(&pid)
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_is_capped() {
        let p = ProcInfo { uid: "x".into(), lineage: (0..16).map(|i| i.to_string()).collect(), ..Default::default() };
        let l = p.child_lineage();
        assert_eq!(l.len(), 16);
        assert_eq!(l.last().unwrap(), "x");
        assert_eq!(l.first().unwrap(), "1");
    }

    #[test]
    fn table_is_bounded() {
        let mut t = ProcTable::new(10);
        for i in 0..100 {
            t.insert(ProcInfo { pid: i, ..Default::default() });
        }
        assert!(t.len() <= 10);
    }
}
