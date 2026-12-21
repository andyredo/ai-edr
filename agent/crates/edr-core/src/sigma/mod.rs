//! Sigma-subset rule engine (docs/CONTRACTS.md section 4).
//!
//! Rules are parsed from YAML, compiled once (aliases resolved to field ids,
//! wildcards and regexes compiled, condition parsed to an AST) and indexed by
//! event class so each event only visits rules that can match it.

pub mod condition;
pub mod matcher;

use std::collections::HashMap;
use std::path::Path;

use serde_norway::Value as Y;

use crate::event::{Activity, Event, EventClass};
use condition::Cond;
use matcher::{scalar_from_yaml, FieldMatcher, Scalar};

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct SigmaError(String);

impl SigmaError {
    pub fn new(s: impl Into<String>) -> Self {
        SigmaError(s.into())
    }
}

/// Upper bound on a single rule's YAML to keep parsing bounded.
pub const MAX_RULE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseAction {
    KillProcess,
    QuarantineFile,
    BlockNetwork,
}

impl ResponseAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            ResponseAction::KillProcess => "kill_process",
            ResponseAction::QuarantineFile => "quarantine_file",
            ResponseAction::BlockNetwork => "block_network",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResponseSpec {
    pub action: ResponseAction,
    /// Only `prevent` exists today; kept for forward compatibility.
    pub min_mode: String,
}

#[derive(Debug)]
enum Selection {
    /// A map: every field matcher must match.
    Map(Vec<FieldMatcher>),
    /// A list of maps: any map matches.
    AnyMap(Vec<Vec<FieldMatcher>>),
    /// A list of plain values: keyword search over common text fields.
    Keywords(Vec<FieldMatcher>),
}

impl Selection {
    fn matches(&self, ev: &Event) -> bool {
        match self {
            Selection::Map(ms) => ms.iter().all(|m| m.matches(ev)),
            Selection::AnyMap(maps) => maps.iter().any(|ms| ms.iter().all(|m| m.matches(ev))),
            Selection::Keywords(ms) => ms.iter().any(|m| m.matches(ev)),
        }
    }
}

/// Which events a logsource applies to.
#[derive(Debug, Clone)]
struct Scope {
    classes: Vec<EventClass>,
    activity: Option<Activity>,
    /// `script` category: script_activity events, or process launches that
    /// carry script context from script following.
    script: bool,
    product: Option<String>,
}

impl Scope {
    fn applies(&self, ev: &Event) -> bool {
        if let Some(p) = &self.product {
            if !ev.os.is_empty() && !ev.os.eq_ignore_ascii_case(p) {
                return false;
            }
        }
        if self.script {
            return ev.class == EventClass::ScriptActivity
                || (ev.class == EventClass::ProcessActivity
                    && ev.activity == Activity::Launch
                    && ev.process.as_ref().is_some_and(|p| p.script.is_some()));
        }
        self.classes.contains(&ev.class) && self.activity.is_none_or(|a| a == ev.activity)
    }
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub status: String,
    pub level: String,
    pub severity: u8,
    pub tags: Vec<String>,
    pub mitre: Vec<String>,
    pub category: String,
    pub response: Option<ResponseSpec>,
    scope: Scope,
    selections: Vec<Selection>,
    condition: Cond,
}

impl Rule {
    pub fn from_yaml(src: &str) -> Result<Rule, SigmaError> {
        if src.len() > MAX_RULE_BYTES {
            return Err(SigmaError::new("rule too large"));
        }
        let doc: Y = serde_norway::from_str(src).map_err(|e| SigmaError::new(format!("yaml: {e}")))?;
        let map = doc.as_mapping().ok_or_else(|| SigmaError::new("rule is not a mapping"))?;
        let get_str = |k: &str| map.get(k).and_then(|v| v.as_str()).map(str::to_string);

        let title = get_str("title").ok_or_else(|| SigmaError::new("missing title"))?;
        let id = get_str("id").ok_or_else(|| SigmaError::new(format!("rule '{title}' missing id")))?;
        let status = get_str("status").unwrap_or_default();
        let level = get_str("level").unwrap_or_else(|| "medium".into()).to_ascii_lowercase();
        let severity = level_to_severity(&level)
            .ok_or_else(|| SigmaError::new(format!("rule '{title}': unknown level '{level}'")))?;
        let tags: Vec<String> = match map.get("tags") {
            Some(Y::Sequence(s)) => s.iter().filter_map(|t| t.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        };
        let mitre = tags.iter().filter_map(|t| mitre_from_tag(t)).collect();

        let ls = map.get("logsource").and_then(|v| v.as_mapping()).ok_or_else(|| SigmaError::new("missing logsource"))?;
        let category = ls.get("category").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        let product = ls.get("product").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
        let scope = scope_for(&category, product).map_err(|e| SigmaError::new(format!("rule '{title}': {e}")))?;

        let det = map.get("detection").and_then(|v| v.as_mapping()).ok_or_else(|| SigmaError::new("missing detection"))?;
        let mut names = Vec::new();
        let mut selections = Vec::new();
        let mut cond_src: Vec<String> = Vec::new();
        for (k, v) in det {
            let name = k.as_str().ok_or_else(|| SigmaError::new("non-string selection name"))?;
            if name == "condition" {
                match v {
                    Y::String(s) => cond_src.push(s.clone()),
                    Y::Sequence(seq) => {
                        for c in seq {
                            cond_src.push(c.as_str().ok_or_else(|| SigmaError::new("condition list must be strings"))?.to_string());
                        }
                    }
                    _ => return Err(SigmaError::new("condition must be a string")),
                }
                continue;
            }
            if name == "timeframe" {
                return Err(SigmaError::new("timeframe is not supported"));
            }
            let sel = compile_selection(v).map_err(|e| SigmaError::new(format!("rule '{title}', selection '{name}': {e}")))?;
            names.push(name.to_string());
            selections.push(sel);
        }
        if cond_src.is_empty() {
            return Err(SigmaError::new(format!("rule '{title}': missing condition")));
        }
        let mut conds = Vec::with_capacity(cond_src.len());
        for c in &cond_src {
            conds.push(condition::parse(c, &names).map_err(|e| SigmaError::new(format!("rule '{title}': {e}")))?);
        }
        let condition = if conds.len() == 1 { conds.remove(0) } else { Cond::Or(conds) };

        let response = match map.get("response") {
            None | Some(Y::Null) => None,
            Some(r) => Some(parse_response(r).map_err(|e| SigmaError::new(format!("rule '{title}': {e}")))?),
        };

        Ok(Rule { id, title, status, level, severity, tags, mitre, category, response, scope, selections, condition })
    }

    pub fn applies(&self, ev: &Event) -> bool {
        self.scope.applies(ev)
    }

    pub fn matches(&self, ev: &Event) -> bool {
        if !self.scope.applies(ev) {
            return false;
        }
        // Memoize selections: conditions like `1 of them and not filter`
        // can reference a selection more than once.
        let mut memo: [Option<bool>; 32] = [None; 32];
        let sels = &self.selections;
        self.condition.eval(&mut |i| {
            if i < memo.len() {
                *memo[i].get_or_insert_with(|| sels[i].matches(ev))
            } else {
                sels[i].matches(ev)
            }
        })
    }

    /// Confidence 0-100 derived from rule maturity.
    pub fn confidence(&self) -> u8 {
        match self.status.as_str() {
            "stable" => 90,
            "test" => 75,
            "experimental" => 60,
            "deprecated" => 30,
            _ => 50,
        }
    }
}

pub fn level_to_severity(level: &str) -> Option<u8> {
    Some(match level {
        "informational" | "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => return None,
    })
}

/// `attack.t1059.001` -> `T1059.001`; tactic tags are ignored.
pub fn mitre_from_tag(tag: &str) -> Option<String> {
    let t = tag.strip_prefix("attack.")?;
    let b = t.as_bytes();
    if b.len() >= 5 && (b[0] == b't' || b[0] == b'T') && b[1..5].iter().all(u8::is_ascii_digit) {
        Some(t.to_ascii_uppercase())
    } else {
        None
    }
}

fn scope_for(category: &str, product: Option<String>) -> Result<Scope, String> {
    use EventClass as C;
    let (classes, activity, script) = match category {
        "process_creation" => (vec![C::ProcessActivity], Some(Activity::Launch), false),
        "process_termination" => (vec![C::ProcessActivity], Some(Activity::Terminate), false),
        "file_event" => (vec![C::FileActivity], None, false),
        "file_delete" => (vec![C::FileActivity], Some(Activity::Delete), false),
        "file_rename" => (vec![C::FileActivity], Some(Activity::Rename), false),
        "network_connection" => (vec![C::NetworkActivity], None, false),
        "dns_query" | "dns" => (vec![C::DnsActivity], None, false),
        "registry_set" => (vec![C::RegistryActivity], Some(Activity::Set), false),
        "registry_event" | "registry_add" | "registry_delete" => (vec![C::RegistryActivity], None, false),
        "image_load" => (vec![C::ModuleActivity], None, false),
        "script" | "ps_script" => (vec![C::ScriptActivity], None, true),
        "browser" => (vec![C::BrowserActivity], None, false),
        "authentication" => (vec![C::Authentication], None, false),
        "" => return Err("logsource.category is required".into()),
        other => return Err(format!("unsupported logsource category '{other}'")),
    };
    if let Some(p) = &product {
        if !matches!(p.as_str(), "linux" | "windows" | "macos") {
            return Err(format!("unsupported logsource product '{p}'"));
        }
    }
    Ok(Scope { classes, activity, script, product })
}

/// Text fields searched by keyword selections (a YAML list of plain values).
const KEYWORD_FIELDS: &[&str] = &["process.cmd_line", "process.path", "process.script.content_excerpt", "file.path", "dns.query", "browser.url"];

fn compile_selection(v: &Y) -> Result<Selection, SigmaError> {
    match v {
        Y::Mapping(m) => Ok(Selection::Map(compile_map(m)?)),
        Y::Sequence(seq) if seq.iter().all(|x| x.is_mapping()) && !seq.is_empty() => {
            let mut maps = Vec::with_capacity(seq.len());
            for x in seq {
                if let Some(m) = x.as_mapping() {
                    maps.push(compile_map(m)?);
                }
            }
            Ok(Selection::AnyMap(maps))
        }
        Y::Sequence(seq) => {
            let values: Vec<Scalar> = seq.iter().map(scalar_from_yaml).collect::<Result<_, _>>()?;
            let mut ms = Vec::new();
            for f in KEYWORD_FIELDS {
                ms.push(FieldMatcher::compile(&format!("{f}|contains"), &values)?);
            }
            Ok(Selection::Keywords(ms))
        }
        _ => Err(SigmaError::new("selection must be a map, a list of maps or a list of keywords")),
    }
}

fn compile_map(m: &serde_norway::Mapping) -> Result<Vec<FieldMatcher>, SigmaError> {
    let mut out = Vec::with_capacity(m.len());
    for (k, v) in m {
        let spec = k.as_str().ok_or_else(|| SigmaError::new("field names must be strings"))?;
        let values: Vec<Scalar> = match v {
            Y::Sequence(seq) => seq.iter().map(scalar_from_yaml).collect::<Result<_, _>>()?,
            other => vec![scalar_from_yaml(other)?],
        };
        out.push(FieldMatcher::compile(spec, &values)?);
    }
    if out.is_empty() {
        return Err(SigmaError::new("empty selection"));
    }
    Ok(out)
}

fn parse_response(v: &Y) -> Result<ResponseSpec, SigmaError> {
    let m = v.as_mapping().ok_or_else(|| SigmaError::new("response must be a map"))?;
    let action = match m.get("action").and_then(|a| a.as_str()) {
        Some("kill_process") => ResponseAction::KillProcess,
        Some("quarantine_file") => ResponseAction::QuarantineFile,
        Some("block_network") => ResponseAction::BlockNetwork,
        other => return Err(SigmaError::new(format!("unsupported response action {other:?}"))),
    };
    let min_mode = m.get("min_mode").and_then(|a| a.as_str()).unwrap_or("prevent").to_string();
    if min_mode != "prevent" {
        return Err(SigmaError::new(format!("unsupported response min_mode '{min_mode}'")));
    }
    Ok(ResponseSpec { action, min_mode })
}

/// A compiled set of rules, indexed by event class.
#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    by_class: HashMap<EventClass, Vec<usize>>,
}

/// A rule that failed to load and why (reported, never fatal).
#[derive(Debug, Clone)]
pub struct LoadError {
    pub source: String,
    pub error: String,
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut by_class: HashMap<EventClass, Vec<usize>> = HashMap::new();
        for (i, r) in rules.iter().enumerate() {
            let mut classes = r.scope.classes.clone();
            if r.scope.script {
                classes.push(EventClass::ProcessActivity);
            }
            for c in classes {
                by_class.entry(c).or_default().push(i);
            }
        }
        RuleSet { rules, by_class }
    }

    /// Compile many `(source_name, yaml)` pairs; bad rules are skipped and
    /// returned as errors. Duplicate ids keep the first rule.
    pub fn compile<'a>(sources: impl IntoIterator<Item = (String, &'a str)>) -> (RuleSet, Vec<LoadError>) {
        let mut rules: Vec<Rule> = Vec::new();
        let mut errors = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (name, yaml) in sources {
            match Rule::from_yaml(yaml) {
                Ok(r) => {
                    if seen.insert(r.id.clone()) {
                        rules.push(r);
                    } else {
                        errors.push(LoadError { source: name, error: format!("duplicate rule id {}", r.id) });
                    }
                }
                Err(e) => errors.push(LoadError { source: name, error: e.to_string() }),
            }
        }
        (RuleSet::new(rules), errors)
    }

    /// Load every `*.yml`/`*.yaml` under `dir` (recursive, bounded depth).
    pub fn load_dir(dir: &Path) -> std::io::Result<(RuleSet, Vec<LoadError>)> {
        let mut files = Vec::new();
        collect_yaml(dir, 0, &mut files)?;
        files.sort();
        let mut texts = Vec::with_capacity(files.len());
        let mut errors = Vec::new();
        for f in files {
            match std::fs::read_to_string(&f) {
                Ok(t) => texts.push((f.display().to_string(), t)),
                Err(e) => errors.push(LoadError { source: f.display().to_string(), error: e.to_string() }),
            }
        }
        let (rs, mut errs) = RuleSet::compile(texts.iter().map(|(n, t)| (n.clone(), t.as_str())));
        errors.append(&mut errs);
        Ok((rs, errors))
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn into_rules(self) -> Vec<Rule> {
        self.rules
    }

    /// Rules matching the event.
    pub fn evaluate<'a>(&'a self, ev: &Event) -> Vec<&'a Rule> {
        match self.by_class.get(&ev.class) {
            Some(idx) => idx.iter().map(|i| &self.rules[*i]).filter(|r| r.matches(ev)).collect(),
            None => Vec::new(),
        }
    }
}

fn collect_yaml(dir: &Path, depth: usize, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    if depth > 8 {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_yaml(&p, depth + 1, out)?;
        } else if ft.is_file() && p.extension().is_some_and(|e| e == "yml" || e == "yaml") {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
