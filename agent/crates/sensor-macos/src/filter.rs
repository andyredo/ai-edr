//! Portable helpers: interpreter detection, script argument extraction, file filtering.

/// Map an executable path to the contract's `script.interpreter` value.
pub fn interpreter_for(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let n = name.to_ascii_lowercase();
    Some(match n.as_str() {
        "bash" => "bash",
        "sh" | "dash" | "ksh" | "csh" | "tcsh" => "sh",
        "zsh" => "zsh",
        "osascript" => "osascript",
        "node" | "nodejs" | "bun" | "deno" => "node",
        "perl" => "perl",
        "ruby" => "ruby",
        "php" => "php",
        "pwsh" | "powershell" => "powershell",
        _ if n.starts_with("python") => "python",
        _ => return None,
    })
}

/// What to capture for a script exec.
#[derive(Debug, PartialEq, Eq)]
pub enum ScriptSource {
    /// A script file path from argv.
    File(String),
    /// Inline code passed with -c / -e.
    Inline(String),
}

/// Inspect argv (argv[0] is the interpreter) and decide where the script text is.
pub fn script_source(interpreter: &str, args: &[String]) -> Option<ScriptSource> {
    let rest = args.get(1..)?;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        match a {
            "-c" if matches!(interpreter, "bash" | "sh" | "zsh" | "python") => {
                return rest.get(i + 1).map(|s| ScriptSource::Inline(s.clone()))
            }
            "-e" | "-E" if matches!(interpreter, "osascript" | "perl" | "ruby" | "node") => {
                // osascript accepts several -e; join them like osascript does (newline separated).
                let mut parts = Vec::new();
                while i < rest.len() && (rest[i] == "-e" || rest[i] == "-E") {
                    if let Some(code) = rest.get(i + 1) {
                        parts.push(code.clone());
                    }
                    i += 2;
                }
                return Some(ScriptSource::Inline(parts.join("\n")));
            }
            "-Command" | "-command" | "-c" if interpreter == "powershell" => {
                return rest.get(i + 1).map(|s| ScriptSource::Inline(s.clone()))
            }
            "--" => {
                return rest.get(i + 1).map(|s| ScriptSource::File(s.clone()));
            }
            _ if a.starts_with('-') => {
                // options that take a value
                if matches!(a, "-W" | "-X" | "-m" | "-r" | "-I" | "-o") && interpreter != "bash" {
                    i += 1;
                }
                i += 1;
            }
            _ => return Some(ScriptSource::File(a.to_string())),
        }
    }
    None
}

const FILE_PREFIXES: &[&str] = &[
    "/Library/LaunchAgents/",
    "/Library/LaunchDaemons/",
    "/Library/StartupItems/",
    "/Library/Preferences/",
    "/private/tmp/",
    "/tmp/",
    "/private/var/tmp/",
    "/private/var/folders/",
    "/Users/Shared/",
    "/Library/PrivilegedHelperTools/",
    "/Library/Extensions/",
    "/Library/Application Support/",
    "/etc/",
    "/private/etc/",
    "/Applications/",
];

const FILE_SUBSTRINGS: &[&str] = &[
    "/Library/LaunchAgents/",
    "/Library/Application Support/com.apple.backgroundtaskmanagement",
    "/Downloads/",
    "/.ssh/",
    "/Library/Cookies/",
    "/.zshrc",
    "/.zprofile",
    "/.bash_profile",
    "/.bashrc",
    "/Library/Keychains/",
    "/Library/Cookies/",
    "/Library/Safari/",
    "/Library/Application Support/Google/Chrome/",
    "/Library/Application Support/Firefox/",
];

const FILE_EXT: &[&str] = &[
    "sh", "command", "zsh", "bash", "py", "pl", "rb", "js", "scpt", "scptd", "applescript", "app", "plist", "dylib",
    "so", "pkg", "dmg", "mpkg", "jar", "kext", "workflow", "action", "terminal", "tool", "xpc", "bundle",
];

/// Paths worth reporting for file events (keeps volume manageable on top of ES muting).
pub fn file_interesting(path: &str) -> bool {
    if path.starts_with("/Library/Application Support/Sentinel/") || path.starts_with("/var/db/sentinel/") {
        return false; // never report the agent's own writes
    }
    if FILE_PREFIXES.iter().any(|p| path.starts_with(p)) || FILE_SUBSTRINGS.iter().any(|s| path.contains(s)) {
        // /Applications and Application Support are chatty: only report code-like files there.
        if path.starts_with("/Applications/") || path.starts_with("/Library/Application Support/") {
            return has_code_ext(path);
        }
        return true;
    }
    has_code_ext(path)
}

fn has_code_ext(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => FILE_EXT.contains(&ext.to_ascii_lowercase().as_str()),
        _ => false,
    }
}

/// `libraries`: dylib maps are only interesting from user-writable locations.
pub fn mmap_interesting(path: &str) -> bool {
    path.starts_with("/Users/")
        || path.starts_with("/private/tmp/")
        || path.starts_with("/tmp/")
        || path.starts_with("/private/var/folders/")
        || path.starts_with("/Users/Shared/")
        || path.starts_with("/Volumes/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn interpreters() {
        assert_eq!(interpreter_for("/bin/bash"), Some("bash"));
        assert_eq!(interpreter_for("/usr/bin/python3.11"), Some("python"));
        assert_eq!(interpreter_for("/usr/bin/osascript"), Some("osascript"));
        assert_eq!(interpreter_for("/usr/bin/curl"), None);
    }

    #[test]
    fn script_args() {
        assert_eq!(script_source("bash", &v(&["bash", "/tmp/a.sh", "x"])), Some(ScriptSource::File("/tmp/a.sh".into())));
        assert_eq!(script_source("bash", &v(&["bash", "-c", "id"])), Some(ScriptSource::Inline("id".into())));
        assert_eq!(
            script_source("osascript", &v(&["osascript", "-e", "a", "-e", "b"])),
            Some(ScriptSource::Inline("a\nb".into()))
        );
        assert_eq!(script_source("python", &v(&["python3", "-u", "x.py"])), Some(ScriptSource::File("x.py".into())));
        assert_eq!(script_source("zsh", &v(&["zsh"])), None);
    }

    #[test]
    fn files() {
        assert!(file_interesting("/Users/a/Library/LaunchAgents/x.plist"));
        assert!(file_interesting("/private/tmp/payload"));
        assert!(file_interesting("/Users/a/Downloads/doc.pdf"));
        assert!(!file_interesting("/Users/a/Documents/readme.txt"));
        assert!(!file_interesting("/Applications/Safari.app/Contents/Info.txt"));
        assert!(file_interesting("/Applications/Evil.app"));
        assert!(!file_interesting("/Library/Application Support/Sentinel/q/a.sh"));
    }
}

/// Parse a `host:port` or `[v6]:port` allow-list entry.
pub fn split_host_port(entry: &str) -> Option<(String, u16)> {
    let entry = entry.trim();
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_string(), port.parse().ok()?));
    }
    let (host, port) = entry.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

/// pf ruleset for the isolation anchor. `targets` are already-validated addresses.
pub fn pf_isolation_rules(targets: &[(std::net::IpAddr, u16)]) -> String {
    let mut r = String::from("# Sentinel host isolation (managed by sentinel, do not edit)\n");
    r.push_str("pass quick on lo0 all\n");
    r.push_str("pass out quick proto udp from any port 68 to any port 67 keep state\n");
    r.push_str("pass in quick proto udp from any port 67 to any port 68 keep state\n");
    r.push_str("pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }\n");
    for (ip, port) in targets {
        let fam = if ip.is_ipv4() { "inet" } else { "inet6" };
        r.push_str(&format!("pass out quick {fam} proto tcp to {ip} port {port} keep state\n"));
    }
    r.push_str("block drop all\n");
    r
}

#[cfg(test)]
mod pf_tests {
    use super::*;

    #[test]
    fn rules_and_hostport() {
        assert_eq!(split_host_port("edr.example.com:8443"), Some(("edr.example.com".into(), 8443)));
        assert_eq!(split_host_port("[::1]:443"), Some(("::1".into(), 443)));
        let r = pf_isolation_rules(&[("10.0.0.5".parse().unwrap(), 8443), ("2001:db8::1".parse().unwrap(), 443)]);
        assert!(r.contains("pass out quick inet proto tcp to 10.0.0.5 port 8443 keep state"));
        assert!(r.contains("inet6 proto tcp to 2001:db8::1 port 443"));
        assert!(r.trim_end().ends_with("block drop all"));
    }
}
