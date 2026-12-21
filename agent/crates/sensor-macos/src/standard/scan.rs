//! Unified log follower and periodic persistence scanners for standard mode.
//!
//! Scanners diff fingerprints between runs. The first run is a silent baseline, except for launchd
//! items that already point into temporary or download locations (those are reported immediately).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{Ctx, QEvent};
use crate::parse::{map_log_line, parse_btm, parse_profiles, LogEvent};

// ---------- helpers ----------

/// Run a command with a timeout. Returns (exit code, stdout, stderr).
pub(super) fn run(cmd: &str, args: &[&str], secs: u64) -> Option<(i32, String, String)> {
    let mut child = Command::new(cmd).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let t1 = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = so.read_to_end(&mut b);
        b
    });
    let t2 = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > Duration::from_secs(secs) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return None,
        }
    };
    let o = t1.join().ok()?;
    let e = t2.join().ok()?;
    Some((status.code().unwrap_or(-1), String::from_utf8_lossy(&o).into_owned(), String::from_utf8_lossy(&e).into_owned()))
}

fn sleep_interruptible(ctx: &Ctx, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !ctx.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn suspicious_path(s: &str) -> bool {
    ["/tmp/", "/private/tmp/", "/private/var/tmp/", "/var/tmp/", "/Downloads/", "/Shared/"].iter().any(|p| s.contains(p))
}

// ---------- unified log ----------

const LOG_PREDICATE: &str = concat!(
    "process == \"sudo\" OR process == \"authd\" OR process == \"loginwindow\" OR process == \"tccd\" OR process == \"syspolicyd\" ",
    "OR process == \"sentinel-shell\" OR (process == \"logger\" AND eventMessage CONTAINS \"sentinel-shell\") ",
    "OR subsystem BEGINSWITH \"com.apple.XProtectFramework\" OR process CONTAINS \"XProtect\""
);

pub(super) fn run_ulog_loop(ctx: Arc<Ctx>) {
    let mut backoff = 2u64;
    while !ctx.stop.load(Ordering::Relaxed) {
        let child = Command::new("/usr/bin/log")
            .args(["stream", "--style", "ndjson", "--predicate", LOG_PREDICATE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else {
            sleep_interruptible(&ctx, Duration::from_secs(backoff));
            backoff = (backoff * 2).min(60);
            continue;
        };
        ctx.log_pid.store(child.id() as i32, Ordering::Relaxed);
        let started = Instant::now();
        if let Some(so) = child.stdout.take() {
            let mut rd = BufReader::new(so);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match rd.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                if ctx.stop.load(Ordering::Relaxed) {
                    break;
                }
                let line = String::from_utf8_lossy(&buf);
                if let Some(ev) = map_log_line(line.trim()) {
                    on_log_event(&ctx, ev);
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        ctx.log_pid.store(0, Ordering::Relaxed);
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 2;
        }
        sleep_interruptible(&ctx, Duration::from_secs(backoff));
        backoff = (backoff * 2).min(60);
    }
}

fn on_log_event(ctx: &Ctx, ev: LogEvent) {
    match ev {
        LogEvent::Auth { user, text, severity } => {
            let pj = json!({ "pid": 0, "name": "sudo", "path": "/usr/bin/sudo", "cmd_line": text, "user": user });
            ctx.out.emit("authentication", "logon", severity, None, Some(pj), None, vec![]);
        }
        LogEvent::Finding { rule_id, title, severity, mitre } => {
            ctx.out.finding(rule_id, &title, severity, &mitre, 70, None, vec![]);
        }
        LogEvent::Tcc { service, client } => {
            ctx.out.emit(
                "registry_activity",
                "set",
                0,
                None,
                None,
                None,
                vec![("registry", json!({ "key": format!("TCC/{service}"), "value_name": client, "data": "source=unified-log granted" }))],
            );
        }
        LogEvent::Shell { uid, pid, cwd, cmd } => {
            // Interactive command from the zsh preexec hook (deploy/macos/zsh-sentinel-hook.zsh).
            let sha = hex::encode(Sha256::digest(cmd.as_bytes()));
            let pj = json!({
                "pid": pid, "name": "zsh", "path": "/bin/zsh", "cmd_line": cmd, "cwd": cwd, "user": ctx.user(uid),
                "script": { "interpreter": "zsh", "path": "", "content_sha256": sha, "content_excerpt": cmd },
            });
            ctx.out.emit("script_activity", "execute", 0, None, Some(pj), None, vec![]);
        }
    }
}

// ---------- scanners ----------

#[derive(Default)]
struct Scan {
    /// id -> fingerprint of what we reported last time
    state: HashMap<String, String>,
    baseline_done: bool,
    /// launchd plist path -> (fingerprint, program summary)
    plist_cache: HashMap<String, (String, String)>,
    /// client -> signed state
    signed_cache: HashMap<String, String>,
}

enum Rec {
    File { path: String, fp: String },
    Reg { key: String, name: String, data: String },
}

fn file_fp(path: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some(format!("{}:{}:{}", m.len(), m.mtime(), m.mtime_nsec()))
}

fn list_dir(dir: &str, only_ext: Option<&str>) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path().to_string_lossy().into_owned();
            if let Some(x) = only_ext {
                if !p.ends_with(x) {
                    continue;
                }
            }
            if e.file_name().to_string_lossy().starts_with('.') && only_ext.is_none() {
                continue;
            }
            v.push(p);
        }
    }
    v.sort();
    v
}

fn plist_summary(sc: &mut Scan, path: &str, fp: &str) -> String {
    if let Some((f, d)) = sc.plist_cache.get(path) {
        if f == fp {
            return d.clone();
        }
    }
    let mut summary = String::new();
    if let Some((0, out, _)) = run("/usr/bin/plutil", &["-convert", "json", "-o", "-", path], 5) {
        if let Ok(v) = serde_json::from_str::<Value>(&out) {
            let prog = v.get("Program").and_then(|x| x.as_str()).map(|s| s.to_string());
            let args = v.get("ProgramArguments").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "));
            summary = args.or(prog).unwrap_or_default();
            if v.get("RunAtLoad").and_then(|x| x.as_bool()) == Some(true) {
                summary.push_str(" [RunAtLoad]");
            }
        }
    }
    if sc.plist_cache.len() > 2048 {
        sc.plist_cache.clear();
    }
    sc.plist_cache.insert(path.to_string(), (fp.to_string(), summary.clone()));
    summary
}

fn scan_files(ctx: &Ctx, sc: &mut Scan, recs: &mut Vec<Rec>) {
    let homes = ctx.homes();
    // launchd
    let mut dirs = vec!["/Library/LaunchAgents".to_string(), "/Library/LaunchDaemons".to_string()];
    for (h, _, _) in &homes {
        dirs.push(format!("{h}/Library/LaunchAgents"));
    }
    for d in dirs {
        for p in list_dir(&d, Some(".plist")) {
            let Some(fp) = file_fp(&p) else { continue };
            let summary = plist_summary(sc, &p, &fp);
            recs.push(Rec::Reg { key: format!("launchd/{p}"), name: String::new(), data: summary });
            recs.push(Rec::File { path: p, fp });
        }
    }
    // cron and periodic
    let mut paths: Vec<String> = vec!["/private/etc/crontab".into()];
    paths.extend(list_dir("/private/var/at/tabs", None));
    for d in ["daily", "weekly", "monthly"] {
        paths.extend(list_dir(&format!("/private/etc/periodic/{d}"), None));
    }
    paths.extend(list_dir("/private/etc/periodic.d", None));
    // ssh keys
    paths.push("/var/root/.ssh/authorized_keys".into());
    for (h, _, _) in &homes {
        paths.push(format!("{h}/.ssh/authorized_keys"));
    }
    // authorization plugins
    paths.extend(list_dir("/Library/Security/SecurityAgentPlugins", None));
    for p in paths {
        if let Some(fp) = file_fp(&p) {
            recs.push(Rec::File { path: p, fp });
        }
    }
}

fn scan_profiles(recs: &mut Vec<Rec>) {
    if let Some((0, out, _)) = run("/usr/bin/profiles", &["-C", "-o", "stdout-xml"], 20) {
        for (id, name) in parse_profiles(&out) {
            recs.push(Rec::Reg { key: format!("ConfigurationProfile/{id}"), name: name.clone(), data: name });
        }
    }
}

fn scan_btm(recs: &mut Vec<Rec>) {
    // Without root sfltool asks for an administrator password in a GUI dialog.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Some((0, out, _)) = run("/usr/bin/sfltool", &["dumpbtm"], 30) {
        for it in parse_btm(&out) {
            let id = if it.identifier.is_empty() { it.executable.clone() } else { it.identifier.clone() };
            let data = format!("name={} developer={} type={} exec={} url={}", it.name, it.developer, it.kind, it.executable, it.url);
            recs.push(Rec::Reg { key: format!("BTM/{id}"), name: it.name, data });
        }
    }
}

fn sqlite_json(db: &str, sql: &str) -> Vec<Value> {
    match run("/usr/bin/sqlite3", &["-readonly", "-json", db, sql], 15) {
        Some((0, out, _)) if !out.trim().is_empty() => serde_json::from_str::<Vec<Value>>(&out).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// `true`, `false` or `unknown`. Ad hoc signatures count as unsigned.
fn signed_state(sc: &mut Scan, client: &str, client_type: i64, budget: &mut u32) -> String {
    if let Some(s) = sc.signed_cache.get(client) {
        return s.clone();
    }
    if *budget == 0 {
        return "unknown".into();
    }
    *budget -= 1;
    let path = if client_type == 1 {
        Some(client.to_string())
    } else if client.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        run("/usr/bin/mdfind", &[&format!("kMDItemCFBundleIdentifier == '{client}'")], 10).and_then(|(_, o, _)| o.lines().next().map(|l| l.to_string()))
    } else {
        None
    };
    let state = match path {
        Some(p) if !p.is_empty() && std::path::Path::new(&p).exists() => match run("/usr/bin/codesign", &["-dv", "--verbose=2", &p], 10) {
            Some((0, _, e)) => {
                if e.contains("Signature=adhoc") {
                    "false"
                } else {
                    "true"
                }
            }
            Some((_, _, e)) if e.contains("not signed at all") => "false",
            _ => "unknown",
        },
        _ => "unknown",
    }
    .to_string();
    sc.signed_cache.insert(client.to_string(), state.clone());
    state
}

fn scan_tcc(ctx: &Ctx, sc: &mut Scan, recs: &mut Vec<Rec>) {
    let mut dbs = vec![("system".to_string(), "/Library/Application Support/com.apple.TCC/TCC.db".to_string())];
    for (h, _, _) in ctx.homes() {
        let name = h.rsplit('/').next().unwrap_or("").to_string();
        dbs.push((name, format!("{h}/Library/Application Support/com.apple.TCC/TCC.db")));
    }
    let sql = "SELECT service, client, client_type, auth_reason FROM access WHERE auth_value=2 AND service IN \
               ('kTCCServiceScreenCapture','kTCCServiceAccessibility','kTCCServiceSystemPolicyAllFiles','kTCCServiceListenEvent','kTCCServicePostEvent','kTCCServiceCamera','kTCCServiceMicrophone')";
    let mut budget = 12u32;
    for (scope, db) in dbs {
        if !std::path::Path::new(&db).exists() {
            continue;
        }
        for row in sqlite_json(&db, sql) {
            let service = row.get("service").and_then(|x| x.as_str()).unwrap_or("");
            let client = row.get("client").and_then(|x| x.as_str()).unwrap_or("");
            if service.is_empty() || client.is_empty() {
                continue;
            }
            let ct = row.get("client_type").and_then(|x| x.as_i64()).unwrap_or(0);
            let reason = row.get("auth_reason").and_then(|x| x.as_i64()).unwrap_or(0);
            let signed = signed_state(sc, client, ct, &mut budget);
            recs.push(Rec::Reg {
                key: format!("TCC/{service}"),
                name: client.to_string(),
                data: format!("signed={signed} client_type={ct} auth_reason={reason} scope={scope}"),
            });
        }
    }
}

/// Refresh the quarantine event cache (uuid -> download origin) from every user's LSQuarantine DB.
fn scan_quarantine(ctx: &Ctx) {
    for (h, _, _) in ctx.homes() {
        let db = format!("{h}/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
        if !std::path::Path::new(&db).exists() {
            continue;
        }
        let rows = sqlite_json(
            &db,
            "SELECT LSQuarantineEventIdentifier AS id, LSQuarantineDataURLString AS data_url, LSQuarantineOriginURLString AS origin_url, \
             LSQuarantineAgentName AS agent FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT 2000",
        );
        let mut m = ctx.quarantine.write().unwrap();
        if m.len() > 20_000 {
            m.clear();
        }
        for r in rows {
            let s = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let id = s("id");
            if !id.is_empty() {
                m.insert(id, QEvent { data_url: s("data_url"), origin_url: s("origin_url"), agent: s("agent") });
            }
        }
    }
}

/// Live lookup of one quarantine event (a download that happened after the last scan).
pub(super) fn quarantine_lookup(ctx: &Ctx, uuid: &str) -> Option<QEvent> {
    if uuid.is_empty() || !uuid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return None;
    }
    let sql = format!(
        "SELECT LSQuarantineDataURLString AS data_url, LSQuarantineOriginURLString AS origin_url, LSQuarantineAgentName AS agent \
         FROM LSQuarantineEvent WHERE LSQuarantineEventIdentifier = '{uuid}' LIMIT 1"
    );
    for (h, _, _) in ctx.homes() {
        let db = format!("{h}/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
        if !std::path::Path::new(&db).exists() {
            continue;
        }
        if let Some(r) = sqlite_json(&db, &sql).into_iter().next() {
            let s = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let q = QEvent { data_url: s("data_url"), origin_url: s("origin_url"), agent: s("agent") };
            ctx.quarantine.write().unwrap().insert(uuid.to_string(), q.clone());
            return Some(q);
        }
    }
    None
}

fn run_scans(ctx: &Ctx, sc: &mut Scan) {
    let mut recs: Vec<Rec> = Vec::new();
    scan_files(ctx, sc, &mut recs);
    scan_profiles(&mut recs);
    scan_btm(&mut recs);
    scan_tcc(ctx, sc, &mut recs);
    scan_quarantine(ctx);

    let mut current: HashMap<String, String> = HashMap::new();
    for r in &recs {
        match r {
            Rec::File { path, fp } => {
                current.insert(format!("file:{path}"), fp.clone());
            }
            Rec::Reg { key, name, data } => {
                current.insert(format!("reg:{key}\u{0}{name}"), data.clone());
            }
        }
    }
    for r in recs {
        match r {
            Rec::File { path, fp } => {
                let id = format!("file:{path}");
                let act = match sc.state.get(&id) {
                    None if sc.baseline_done => Some("create"),
                    Some(old) if *old != fp => Some("modify"),
                    _ => None,
                };
                if let Some(act) = act {
                    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    ctx.out.emit("file_activity", act, 0, None, None, None, vec![("file", json!({ "path": path, "target_path": "", "sha256": "", "size": size }))]);
                }
            }
            Rec::Reg { key, name, data } => {
                let id = format!("reg:{key}\u{0}{name}");
                let changed = match sc.state.get(&id) {
                    None => sc.baseline_done || (key.starts_with("launchd/") && suspicious_path(&data)),
                    Some(old) => *old != data,
                };
                if changed {
                    ctx.out.emit("registry_activity", "set", 0, None, None, None, vec![("registry", json!({ "key": key, "value_name": name, "data": data }))]);
                }
            }
        }
    }
    for (id, _) in sc.state.iter().filter(|(id, _)| id.starts_with("file:") && !current.contains_key(*id)) {
        let path = &id[5..];
        ctx.out.emit("file_activity", "delete", 0, None, None, None, vec![("file", json!({ "path": path, "target_path": "", "sha256": "", "size": 0 }))]);
    }
    sc.state = current;
    sc.baseline_done = true;
}

pub(super) fn run_scan_loop(ctx: Arc<Ctx>) {
    let mut sc = Scan::default();
    let mut last = Instant::now() - Duration::from_secs(3600);
    // Give the other collectors a moment to come up.
    sleep_interruptible(&ctx, Duration::from_secs(3));
    while !ctx.stop.load(Ordering::Relaxed) {
        let due = last.elapsed() >= Duration::from_secs(300);
        let kicked = ctx.scan_now.load(Ordering::Relaxed) && last.elapsed() >= Duration::from_secs(10);
        if due || kicked {
            ctx.scan_now.store(false, Ordering::Relaxed);
            run_scans(&ctx, &mut sc);
            last = Instant::now();
        }
        sleep_interruptible(&ctx, Duration::from_millis(500));
    }
}
