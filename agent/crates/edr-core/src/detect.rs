//! Detection pipeline: Sigma rules + IOC matching -> detection_finding events.

use std::sync::Arc;

use crate::bundle::Bundle;
use crate::event::{severity, Activity, Event, EventClass, Finding};
use crate::ioc::{IocHit, IocSet};
use crate::sigma::{LoadError, ResponseSpec, Rule, RuleSet};

/// Immutable, shareable detection content. Swapped atomically on update.
#[derive(Debug, Default)]
pub struct DetectionContent {
    pub version: String,
    pub rules: RuleSet,
    pub ioc: IocSet,
    /// YARA sources are carried for future on-host scanning (phase 2) and
    /// are not evaluated by the agent today.
    pub yara_count: usize,
}

impl DetectionContent {
    pub fn from_bundle(b: &Bundle) -> (DetectionContent, Vec<LoadError>) {
        let (rules, errors) = RuleSet::compile(b.sigma.iter().map(|s| (s.id.clone(), s.yaml.as_str())));
        let content = DetectionContent {
            version: crate::bundle::version_string(&b.version),
            rules,
            ioc: IocSet::from_lists(&b.ioc),
            yara_count: b.yara.len(),
        };
        (content, errors)
    }

    /// Merge extra local rules (e.g. a development rules directory).
    pub fn with_extra_rules(mut self, extra: RuleSet) -> Self {
        if extra.is_empty() {
            return self;
        }
        let mut all: Vec<Rule> = std::mem::take(&mut self.rules).into_rules();
        let seen: std::collections::HashSet<String> = all.iter().map(|r| r.id.clone()).collect();
        all.extend(extra.into_rules().into_iter().filter(|r| !seen.contains(&r.id)));
        self.rules = RuleSet::new(all);
        self
    }
}

/// A finding plus the response the rule asks for (if any).
#[derive(Debug, Clone)]
pub struct Detection {
    pub finding: Event,
    pub response: Option<ResponseSpec>,
}

pub struct Detector {
    content: Arc<DetectionContent>,
}

impl Detector {
    pub fn new(content: Arc<DetectionContent>) -> Self {
        Detector { content }
    }

    pub fn swap(&mut self, content: Arc<DetectionContent>) {
        self.content = content;
    }

    pub fn content(&self) -> &Arc<DetectionContent> {
        &self.content
    }

    pub fn evaluate(&self, ev: &Event) -> Vec<Detection> {
        if matches!(ev.class, EventClass::DetectionFinding | EventClass::ResponseAction) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for r in self.content.rules.evaluate(ev) {
            out.push(Detection { finding: sigma_finding(r, ev), response: r.response.clone() });
        }
        for hit in self.content.ioc.check(ev) {
            out.push(Detection { finding: ioc_finding(&hit, ev), response: None });
        }
        out
    }
}

fn base_finding(ev: &Event) -> Event {
    let mut f = Event::new(EventClass::DetectionFinding, Activity::Create);
    f.agent_id = ev.agent_id.clone();
    f.hostname = ev.hostname.clone();
    f.os = ev.os.clone();
    f.process = ev.process.clone();
    f.actor = ev.actor.clone();
    f.file = ev.file.clone();
    f.network = ev.network.clone();
    f.dns = ev.dns.clone();
    f.registry = ev.registry.clone();
    f.module = ev.module.clone();
    f.browser = ev.browser.clone();
    f.download = ev.download.clone();
    f
}

pub fn sigma_finding(r: &Rule, ev: &Event) -> Event {
    let mut f = base_finding(ev);
    f.severity = r.severity;
    f.finding = Some(Finding {
        rule_id: r.id.clone(),
        rule_title: r.title.clone(),
        rule_source: "sigma".into(),
        mitre: r.mitre.clone(),
        confidence: r.confidence(),
        related_event_ids: vec![ev.id.clone()],
    });
    f
}

pub fn ioc_finding(hit: &IocHit, ev: &Event) -> Event {
    let mut f = base_finding(ev);
    f.severity = severity::HIGH;
    f.finding = Some(Finding {
        rule_id: format!("ioc:{}:{}", hit.kind, hit.value),
        rule_title: format!("IOC match: {} {} ({})", hit.kind, hit.value, hit.field),
        rule_source: "ioc".into(),
        mitre: Vec::new(),
        confidence: 90,
        related_event_ids: vec![ev.id.clone()],
    });
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Process;
    use crate::ioc::IocLists;

    #[test]
    fn produces_sigma_and_ioc_findings() {
        let yaml = "title: Curl pipe\nid: r-1\nstatus: stable\nlevel: critical\ntags: [attack.t1105]\nlogsource: {category: process_creation}\ndetection:\n  sel:\n    CommandLine|contains: 'curl'\n  condition: sel\nresponse: {action: kill_process, min_mode: prevent}\n";
        let (rules, errs) = RuleSet::compile(vec![("r".to_string(), yaml)]);
        assert!(errs.is_empty());
        let content = DetectionContent {
            version: "1".into(),
            rules,
            ioc: IocSet::from_lists(&IocLists { sha256: vec!["ab".repeat(32)], ..Default::default() }),
            yara_count: 0,
        };
        let d = Detector::new(Arc::new(content));
        let mut ev = Event::new(EventClass::ProcessActivity, Activity::Launch);
        ev.process = Some(Process { pid: 9, cmd_line: "curl x".into(), sha256: "ab".repeat(32), ..Default::default() });
        let out = d.evaluate(&ev);
        assert_eq!(out.len(), 2);
        let s = out.iter().find(|x| x.finding.finding.as_ref().unwrap().rule_source == "sigma").unwrap();
        assert_eq!(s.finding.severity, 4);
        assert_eq!(s.finding.class, EventClass::DetectionFinding);
        let f = s.finding.finding.as_ref().unwrap();
        assert_eq!(f.related_event_ids, vec![ev.id.clone()]);
        assert_eq!(f.mitre, vec!["T1105"]);
        assert_eq!(f.confidence, 90);
        assert!(s.response.is_some());
        // Findings are never re-evaluated.
        assert!(d.evaluate(&s.finding).is_empty());
    }
}
