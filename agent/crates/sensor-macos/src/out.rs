//! Event emitter shared by standard mode and the Network Extension hub.

use crossbeam_channel::Sender;
use edr_core::event::Event;
use serde_json::{json, Value};

use crate::common::{self, rfc3339_from_unix_ns, Base};

#[derive(Clone)]
pub(crate) struct Out {
    pub base: Base,
    pub tx: Sender<Event>,
}

#[allow(clippy::too_many_arguments)]
impl Out {
    /// Build and send an event. `extra` holds class specific objects (`file`, `network`, ...).
    pub fn emit(
        &self,
        class: &str,
        activity: &str,
        severity: u8,
        time_ns: Option<i128>,
        process: Option<Value>,
        actor: Option<Value>,
        extra: Vec<(&str, Value)>,
    ) {
        let t = time_ns.map(rfc3339_from_unix_ns).unwrap_or_else(common::now_rfc3339);
        let mut ev = common::new_event(&self.base, class, activity, severity, t);
        if let Some(a) = actor {
            let user = process.as_ref().and_then(|p| p.get("user").cloned()).unwrap_or(json!(""));
            ev.insert("actor".into(), json!({ "process": a, "user": user }));
        }
        if let Some(p) = process {
            ev.insert("process".into(), p);
        }
        for (k, v) in extra {
            ev.insert(k.into(), v);
        }
        if let Some(e) = common::to_event(ev) {
            let _ = self.tx.try_send(e);
        }
    }

    pub fn finding(&self, rule_id: &str, title: &str, severity: u8, mitre: &[&str], confidence: u8, process: Option<Value>, extra: Vec<(&str, Value)>) {
        let mut ex = vec![(
            "finding",
            json!({ "rule_id": rule_id, "rule_title": title, "rule_source": "ioc", "mitre": mitre, "confidence": confidence, "related_event_ids": [] }),
        )];
        ex.extend(extra);
        self.emit("detection_finding", "execute", severity, None, process, None, ex);
    }
}
