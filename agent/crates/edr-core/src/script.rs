//! Script following: detect interpreters, resolve the script they run from
//! argv, and capture a hash plus bounded excerpt of the script content.

use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;

use crate::event::Script;
use crate::util;

/// Scripts larger than this are not hashed (a partial hash would be
/// misleading); the excerpt is still captured.
pub const MAX_SCRIPT_HASH_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interp {
    PowerShell,
    Pwsh,
    Bash,
    Sh,
    Zsh,
    Dash,
    Python,
    Node,
    Osascript,
    Wscript,
    Cscript,
    Perl,
    Ruby,
    Php,
}

impl Interp {
    /// Contract interpreter names (`pwsh` reports as `powershell`, `dash` as `sh`).
    pub fn contract_name(&self) -> &'static str {
        match self {
            Interp::PowerShell | Interp::Pwsh => "powershell",
            Interp::Bash => "bash",
            Interp::Sh | Interp::Dash => "sh",
            Interp::Zsh => "zsh",
            Interp::Python => "python",
            Interp::Node => "node",
            Interp::Osascript => "osascript",
            Interp::Wscript => "wscript",
            Interp::Cscript => "cscript",
            Interp::Perl => "perl",
            Interp::Ruby => "ruby",
            Interp::Php => "php",
        }
    }
}

/// Detect an interpreter from an image name or path (case-insensitive,
/// `.exe` stripped, versioned names like `python3.12`, `php8.2`, `perl5.36`).
pub fn detect_interpreter(name_or_path: &str) -> Option<Interp> {
    let base = util::basename(name_or_path).to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    let stem = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-' || c == '_');
    Some(match stem {
        "powershell" | "powershell_ise" => Interp::PowerShell,
        "pwsh" => Interp::Pwsh,
        "bash" | "rbash" => Interp::Bash,
        "sh" | "busybox-sh" | "ash" => Interp::Sh,
        "dash" => Interp::Dash,
        "zsh" => Interp::Zsh,
        "python" | "pythonw" | "python3w" => Interp::Python,
        "node" | "nodejs" => Interp::Node,
        "osascript" => Interp::Osascript,
        "wscript" => Interp::Wscript,
        "cscript" => Interp::Cscript,
        "perl" => Interp::Perl,
        "ruby" => Interp::Ruby,
        "php" | "php-cgi" => Interp::Php,
        _ => return None,
    })
}

/// What the interpreter was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptSource {
    File(String),
    Inline(String),
}

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// Resolve the script source from argv (argv[0] is the interpreter itself).
pub fn resolve_source(interp: Interp, argv: &[String]) -> Option<ScriptSource> {
    let args = argv.get(1..)?;
    match interp {
        Interp::Bash | Interp::Sh | Interp::Dash | Interp::Zsh => {
            unix_shell(args, &["-o", "+o", "-O", "+O", "--rcfile", "--init-file"])
        }
        Interp::Python => generic(args, &["-c"], &["-m"], &["-W", "-X", "-Q"]),
        Interp::Node => generic(args, &["-e", "--eval", "-p", "--print"], &[], &["-r", "--require", "--import", "--loader", "--input-type"]),
        Interp::Perl => generic(args, &["-e", "-E"], &[], &["-I", "-M", "-m"]),
        Interp::Ruby => generic(args, &["-e"], &[], &["-I", "-r", "-C"]),
        Interp::Php => php(args),
        Interp::Osascript => osascript(args),
        Interp::Wscript | Interp::Cscript => args
            .iter()
            .find(|a| !a.starts_with("//") && !a.is_empty())
            .map(|a| ScriptSource::File(a.clone())),
        Interp::PowerShell | Interp::Pwsh => powershell(interp, args),
    }
}

fn unix_shell(args: &[String], value_flags: &[&str]) -> Option<ScriptSource> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return args.get(i + 1).map(|s| ScriptSource::File(s.clone()));
        }
        if a.starts_with('-') || a.starts_with('+') {
            if value_flags.contains(&a) {
                i += 2;
                continue;
            }
            // Combined short flags such as `-xc` or `-ec`: `c` means the next
            // non-flag argument is the command string.
            if !a.starts_with("--") && a[1..].contains('c') {
                return args[i + 1..].iter().find(|x| !x.starts_with('-')).map(|s| ScriptSource::Inline(s.clone()));
            }
            i += 1;
            continue;
        }
        return Some(ScriptSource::File(a.to_string()));
    }
    None
}

/// `inline` flags take the code as the next argument; `module` flags mean no
/// script file; `value` flags consume one argument.
fn generic(args: &[String], inline: &[&str], module: &[&str], value: &[&str]) -> Option<ScriptSource> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if inline.contains(&a) {
            return args.get(i + 1).map(|s| ScriptSource::Inline(s.clone()));
        }
        // `-cCODE` / `-eCODE` glued forms.
        if let Some(f) = inline.iter().find(|f| f.len() == 2 && a.len() > 2 && a.starts_with(**f)) {
            return Some(ScriptSource::Inline(a[f.len()..].to_string()));
        }
        if module.contains(&a) {
            return None;
        }
        if a == "--" {
            return args.get(i + 1).map(|s| ScriptSource::File(s.clone()));
        }
        if value.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(ScriptSource::File(a.to_string()));
    }
    None
}

fn php(args: &[String]) -> Option<ScriptSource> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-r" => return args.get(i + 1).map(|s| ScriptSource::Inline(s.clone())),
            "-f" => return args.get(i + 1).map(|s| ScriptSource::File(s.clone())),
            "-c" | "-d" | "-z" => i += 2,
            _ if a.starts_with('-') => i += 1,
            _ => return Some(ScriptSource::File(a.to_string())),
        }
    }
    None
}

fn osascript(args: &[String]) -> Option<ScriptSource> {
    let mut inline: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-e" => {
                if let Some(s) = args.get(i + 1) {
                    inline.push(s);
                }
                i += 2;
            }
            "-l" | "-s" => i += 2,
            _ if a.starts_with('-') => i += 1,
            _ if inline.is_empty() => return Some(ScriptSource::File(a.to_string())),
            _ => break,
        }
    }
    if inline.is_empty() {
        None
    } else {
        Some(ScriptSource::Inline(inline.join("\n")))
    }
}

/// PowerShell parameters are case-insensitive and accept unique prefixes.
fn ps_param(a: &str) -> Option<String> {
    let s = a.strip_prefix('-').or_else(|| a.strip_prefix('/'))?;
    Some(lower(s))
}

fn powershell(interp: Interp, args: &[String]) -> Option<ScriptSource> {
    const VALUE_PARAMS: &[&str] = &[
        "executionpolicy", "ep", "ex", "exec", "windowstyle", "w", "win", "window", "version", "v",
        "configurationname", "config", "inputformat", "if", "outputformat", "of", "o", "psconsolefile",
        "workingdirectory", "wd", "settingsfile", "custompipename",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let Some(p) = ps_param(a) else {
            // Positional: Windows PowerShell treats it as -Command, pwsh as -File.
            return Some(if interp == Interp::Pwsh {
                ScriptSource::File(a.to_string())
            } else {
                ScriptSource::Inline(args[i..].join(" "))
            });
        };
        if p == "file" || p == "f" {
            return args.get(i + 1).map(|s| ScriptSource::File(s.clone()));
        }
        if p == "command" || p == "c" || p == "com" || p == "comm" || p == "comma" || p == "comman" {
            return args.get(i + 1..).filter(|r| !r.is_empty()).map(|r| ScriptSource::Inline(r.join(" ")));
        }
        if (p.len() >= 2 && "encodedcommand".starts_with(p.as_str())) || p == "ec" || p == "e" {
            let raw = args.get(i + 1)?;
            return Some(ScriptSource::Inline(decode_ps_encoded(raw).unwrap_or_else(|| raw.clone())));
        }
        if VALUE_PARAMS.contains(&p.as_str()) {
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

/// Decode `-EncodedCommand` (base64 of UTF-16LE).
pub fn decode_ps_encoded(b64: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&units))
}

/// Split a command line when the sensor has no argv (whitespace, honoring
/// double and single quotes). Good enough for interpreter argument parsing.
pub fn split_cmdline(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has = false;
    for c in cmd.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"') | (None, '\'') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
        if out.len() >= 256 {
            break;
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Build the `Script` object for a process, reading the script file if any.
/// Returns `None` when the interpreter runs interactively (no script).
pub fn capture(interp: Interp, argv: &[String], cwd: &str, excerpt_bytes: usize) -> Option<Script> {
    let src = resolve_source(interp, argv)?;
    let mut s = Script { interpreter: interp.contract_name().to_string(), ..Default::default() };
    match src {
        ScriptSource::Inline(code) => {
            s.content_sha256 = util::sha256_hex(code.as_bytes());
            s.content_excerpt = util::excerpt(code.as_bytes(), excerpt_bytes);
        }
        ScriptSource::File(p) => {
            let path = resolve_path(&p, cwd);
            s.path = path.display().to_string();
            if let Some((sha, ex)) = read_script(&path, excerpt_bytes) {
                s.content_sha256 = sha;
                s.content_excerpt = ex;
            }
        }
    }
    Some(s)
}

fn resolve_path(p: &str, cwd: &str) -> PathBuf {
    let path = Path::new(p);
    let windows_abs = p.as_bytes().get(1) == Some(&b':') || p.starts_with("\\\\");
    if path.is_absolute() || windows_abs || cwd.is_empty() {
        path.to_path_buf()
    } else {
        Path::new(cwd).join(path)
    }
}

/// Hash the whole file (bounded) and return the first `excerpt_bytes`.
fn read_script(path: &Path, excerpt_bytes: usize) -> Option<(String, String)> {
    let f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut head = Vec::with_capacity(excerpt_bytes.min(64 * 1024));
    let mut f = f;
    (&mut f).take(excerpt_bytes as u64).read_to_end(&mut head).ok()?;
    let ex = util::excerpt(&head, excerpt_bytes);
    let sha = if meta.len() <= MAX_SCRIPT_HASH_BYTES {
        // Hash = head + remainder, streaming; no second open.
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(&head);
        let mut buf = [0u8; 64 * 1024];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => h.update(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Some((String::new(), ex)),
            }
        }
        hex::encode(h.finalize())
    } else {
        String::new()
    };
    Some((sha, ex))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn detects_interpreters() {
        for (n, want) in [
            ("/usr/bin/python3.12", Interp::Python),
            ("python", Interp::Python),
            ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", Interp::PowerShell),
            ("pwsh", Interp::Pwsh),
            ("/bin/bash", Interp::Bash),
            ("/bin/dash", Interp::Dash),
            ("/bin/zsh", Interp::Zsh),
            ("/usr/bin/node", Interp::Node),
            ("/usr/bin/osascript", Interp::Osascript),
            ("WScript.exe", Interp::Wscript),
            ("cscript.exe", Interp::Cscript),
            ("/usr/bin/perl5.36", Interp::Perl),
            ("ruby3.2", Interp::Ruby),
            ("php8.2", Interp::Php),
        ] {
            assert_eq!(detect_interpreter(n), Some(want), "{n}");
        }
        assert_eq!(detect_interpreter("/usr/bin/curl"), None);
        assert_eq!(detect_interpreter("/usr/bin/shred"), None);
        assert_eq!(Interp::Pwsh.contract_name(), "powershell");
    }

    #[test]
    fn resolves_sources() {
        use ScriptSource::*;
        assert_eq!(resolve_source(Interp::Python, &v(&["python3", "-u", "x.py", "arg"])), Some(File("x.py".into())));
        assert_eq!(resolve_source(Interp::Python, &v(&["python3", "-c", "print(1)"])), Some(Inline("print(1)".into())));
        assert_eq!(resolve_source(Interp::Python, &v(&["python3", "-m", "http.server"])), None);
        assert_eq!(resolve_source(Interp::Python, &v(&["python3"])), None);
        assert_eq!(resolve_source(Interp::Bash, &v(&["bash", "-x", "run.sh"])), Some(File("run.sh".into())));
        assert_eq!(resolve_source(Interp::Bash, &v(&["bash", "-c", "id; whoami"])), Some(Inline("id; whoami".into())));
        assert_eq!(resolve_source(Interp::Sh, &v(&["sh", "-ec", "echo hi"])), Some(Inline("echo hi".into())));
        assert_eq!(resolve_source(Interp::Bash, &v(&["bash", "-i"])), None);
        assert_eq!(resolve_source(Interp::Bash, &v(&["bash", "-o", "pipefail", "s.sh"])), Some(File("s.sh".into())));
        assert_eq!(resolve_source(Interp::Node, &v(&["node", "-r", "dotenv/config", "app.js"])), Some(File("app.js".into())));
        assert_eq!(resolve_source(Interp::Node, &v(&["node", "-e", "1+1"])), Some(Inline("1+1".into())));
        assert_eq!(resolve_source(Interp::Perl, &v(&["perl", "-e", "print 1"])), Some(Inline("print 1".into())));
        assert_eq!(resolve_source(Interp::Php, &v(&["php", "-r", "echo 1;"])), Some(Inline("echo 1;".into())));
        assert_eq!(resolve_source(Interp::Php, &v(&["php", "shell.php"])), Some(File("shell.php".into())));
        assert_eq!(
            resolve_source(Interp::Osascript, &v(&["osascript", "-e", "display dialog \"x\"", "-e", "beep"])),
            Some(Inline("display dialog \"x\"\nbeep".into()))
        );
        assert_eq!(resolve_source(Interp::Osascript, &v(&["osascript", "/tmp/a.scpt"])), Some(File("/tmp/a.scpt".into())));
        assert_eq!(resolve_source(Interp::Wscript, &v(&["wscript.exe", "//B", "//Nologo", "C:\\x\\a.vbs"])), Some(File("C:\\x\\a.vbs".into())));
        assert_eq!(
            resolve_source(Interp::PowerShell, &v(&["powershell.exe", "-NoP", "-ExecutionPolicy", "Bypass", "-File", "C:\\a.ps1"])),
            Some(File("C:\\a.ps1".into()))
        );
        assert_eq!(
            resolve_source(Interp::PowerShell, &v(&["powershell.exe", "-nop", "-c", "IEX", "(x)"])),
            Some(Inline("IEX (x)".into()))
        );
        // "Write-Output hi" as UTF-16LE base64.
        let enc = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA";
        assert_eq!(resolve_source(Interp::PowerShell, &v(&["powershell", "-enc", enc])), Some(Inline("Write-Output hi".into())));
        assert_eq!(resolve_source(Interp::Pwsh, &v(&["pwsh", "-EncodedCommand", enc])), Some(Inline("Write-Output hi".into())));
        assert_eq!(resolve_source(Interp::Pwsh, &v(&["pwsh", "./x.ps1"])), Some(File("./x.ps1".into())));
    }

    #[test]
    fn split_cmdline_quotes() {
        assert_eq!(split_cmdline(r#"python3 -c "import os; print(1)" 'a b'"#), v(&["python3", "-c", "import os; print(1)", "a b"]));
        assert_eq!(split_cmdline("a  b"), v(&["a", "b"]));
        assert_eq!(split_cmdline("a \"\""), v(&["a", ""]));
    }

    #[test]
    fn capture_reads_file_hash_and_bounded_excerpt() {
        let dir = std::env::temp_dir().join(format!("edr-script-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let content = "#!/bin/sh\necho hello\n".repeat(100);
        std::fs::write(dir.join("s.sh"), &content).unwrap();
        let s = capture(Interp::Sh, &v(&["sh", "s.sh"]), dir.to_str().unwrap(), 16).unwrap();
        assert_eq!(s.interpreter, "sh");
        assert_eq!(s.path, dir.join("s.sh").display().to_string());
        assert_eq!(s.content_sha256, util::sha256_hex(content.as_bytes()));
        assert_eq!(s.content_excerpt, "#!/bin/sh\necho h");
        // Missing file: path recorded, no content.
        let m = capture(Interp::Python, &v(&["python3", "/nonexistent/x.py"]), "/", 16).unwrap();
        assert_eq!(m.path, "/nonexistent/x.py");
        assert!(m.content_sha256.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
