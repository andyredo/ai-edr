//! Offline tools: `scan-file` and `test-rules`. These print to stdout.

use std::io::BufRead;
use std::path::Path;
use std::sync::Arc;

use edr_core::detect::{DetectionContent, Detector};
use edr_core::event::{Activity, Event, EventClass, FileInfo};
use edr_core::pipeline::{HostInfo, Pipeline};
use edr_core::policy::Policy;
use edr_core::response::ResponseExecutor;
use edr_core::rules_store::RulesStore;
use edr_core::sensor::NullResponder;
use edr_core::sigma::RuleSet;
use edr_core::util;

use crate::config::Config;

const MAX_SCAN_BYTES: u64 = 1 << 32;
const MAX_LINE: usize = 4 * 1024 * 1024;

fn load_rules_dir(dir: &Path) -> anyhow::Result<RuleSet> {
    let (rs, errs) = RuleSet::load_dir(dir)?;
    for e in &errs {
        eprintln!("warning: rule {} skipped: {}", e.source, e.error);
    }
    eprintln!("loaded {} rules from {} ({} skipped)", rs.len(), dir.display(), errs.len());
    Ok(rs)
}

/// Installed bundle (if readable and verifiable) plus an optional rules dir.
fn offline_content(cfg: &Config, rules_dir: Option<&Path>) -> anyhow::Result<DetectionContent> {
    let mut content = DetectionContent::default();
    if let Ok(key) = edr_core::bundle::load_public_key(Path::new(&cfg.rules_pubkey)) {
        let mut store = RulesStore::new(&cfg.data().join("rules"), Some(key));
        if let Ok(Some(b)) = store.load_installed() {
            content = DetectionContent::from_bundle(&b).0;
            eprintln!("using installed bundle {} ({} rules, {} IOCs)", content.version, content.rules.len(), content.ioc.len());
        }
    }
    if let Some(d) = rules_dir {
        content = content.with_extra_rules(load_rules_dir(d)?);
    }
    Ok(content)
}

/// Hash + IOC + file_event rules for one file. Returns exit code
/// (0 clean, 1 findings).
pub fn scan_file(cfg: &Config, path: &Path, rules_dir: Option<&Path>) -> anyhow::Result<i32> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    let sha = util::sha256_file(path, MAX_SCAN_BYTES).unwrap_or_default();
    let content = offline_content(cfg, rules_dir)?;
    let det = Detector::new(Arc::new(content));
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()).display().to_string();
    let mut ev = Event::new(EventClass::FileActivity, Activity::Create);
    ev.os = crate::sysinfo::OS.into();
    ev.hostname = crate::sysinfo::hostname();
    ev.file = Some(FileInfo { path: abs.clone(), sha256: sha.clone(), size: meta.len(), ..Default::default() });
    let findings: Vec<serde_json::Value> = det
        .evaluate(&ev)
        .into_iter()
        .filter_map(|d| d.finding.finding)
        .map(|f| serde_json::json!({"rule_id": f.rule_id, "rule_title": f.rule_title, "source": f.rule_source, "confidence": f.confidence}))
        .collect();
    let out = serde_json::json!({
        "path": abs,
        "size": meta.len(),
        "sha256": sha,
        "findings": findings,
        "note": "YARA rules from the bundle are not evaluated on the agent in v0",
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(if findings.is_empty() { 0 } else { 1 })
}

/// Replay NDJSON events through the full pipeline (process table, script
/// following, Sigma, IOC) in detect mode and print findings. A line may carry
/// `"_expect": ["rule-id", ...]` (or `[]`) to assert exactly which rules fire.
/// Returns exit code: 0 ok, 1 expectation mismatch, 2 unparsable input.
pub fn test_rules(rules_dir: &Path, events: &Path) -> anyhow::Result<i32> {
    let rules = load_rules_dir(rules_dir)?;
    let content = Arc::new(DetectionContent { version: "test".into(), rules, ..Default::default() });
    let exec = Arc::new(ResponseExecutor::new(Arc::new(NullResponder), std::env::temp_dir()));
    let host = HostInfo { agent_id: "test-agent".into(), hostname: "test-host".into(), os: String::new() };
    let mut pipe = Pipeline::new(host, Policy::default(), content, exec);
    pipe.set_offline();

    let f = std::fs::File::open(events)?;
    let reader = std::io::BufReader::new(f);
    let (mut n_events, mut n_findings, mut mismatches, mut bad) = (0usize, 0usize, 0usize, 0usize);
    for (i, line) in reader.split(b'\n').enumerate() {
        let line = line?;
        let lineno = i + 1;
        if line.len() > MAX_LINE || line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let v: serde_json::Value = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("line {lineno}: invalid JSON: {e}");
                bad += 1;
                continue;
            }
        };
        let expect: Option<Vec<String>> = v.get("_expect").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect());
        let ev: Event = match serde_json::from_value(v) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("line {lineno}: not an event: {e}");
                bad += 1;
                continue;
            }
        };
        n_events += 1;
        let mut fired: Vec<String> = Vec::new();
        for out in pipe.process(ev) {
            if let Some(f) = &out.finding {
                n_findings += 1;
                println!("{lineno}\t{}\t{}\t{}\t{}", f.rule_id, out.severity, f.rule_source, f.rule_title);
                fired.push(f.rule_id.clone());
            }
        }
        if let Some(mut want) = expect {
            want.sort();
            fired.sort();
            fired.dedup();
            if want != fired {
                mismatches += 1;
                eprintln!("line {lineno}: expected {want:?}, fired {fired:?}");
            }
        }
    }
    eprintln!("{n_events} events, {n_findings} findings, {mismatches} expectation mismatches, {bad} bad lines");
    Ok(if bad > 0 {
        2
    } else if mismatches > 0 {
        1
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    /// Runs the repository's Sigma rules over `agent/testdata/events.ndjson`
    /// and checks every `_expect` (positives and benign negatives). Skipped
    /// when the rules directory is not present (agent built standalone).
    #[test]
    fn repo_rules_match_testdata_expectations() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rules = root.join("../rules/sigma");
        if !rules.is_dir() {
            eprintln!("skipping: {} not found", rules.display());
            return;
        }
        let events = root.join("testdata/events.ndjson");
        let rc = super::test_rules(&rules, &events).expect("test-rules runs");
        assert_eq!(rc, 0, "rule expectations failed; run `sentinel test-rules ../rules/sigma testdata/events.ndjson` for details");
    }
}
