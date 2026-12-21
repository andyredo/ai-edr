//! Portable filtering and parsing helpers (no Windows API).

use std::collections::HashMap;

/// Convert an NT device path (`\Device\HarddiskVolume3\Windows\x.exe`) to a DOS path using a
/// device-prefix map such as `[("\\device\\harddiskvolume3", "C:")]` (keys lower-case).
pub fn nt_to_dos(nt: &str, devmap: &[(String, String)]) -> String {
    let lower = nt.to_ascii_lowercase();
    for (dev, drive) in devmap {
        if lower.starts_with(dev.as_str()) && (lower.len() == dev.len() || lower.as_bytes()[dev.len()] == b'\\') {
            return format!("{}{}", drive, &nt[dev.len()..]);
        }
    }
    if let Some(rest) = nt.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    if let Some(rest) = nt.strip_prefix(r"\SystemRoot") {
        return format!(r"C:\Windows{}", rest); // best effort
    }
    nt.to_string()
}

/// Normalise a kernel registry path to the hive abbreviations used by Sigma rules.
pub fn normalize_registry_key(raw: &str) -> String {
    let up = raw.to_ascii_uppercase();
    if up.starts_with(r"\REGISTRY\MACHINE") {
        return format!("HKLM{}", &raw[r"\REGISTRY\MACHINE".len()..]);
    }
    if up.starts_with(r"\REGISTRY\USER") {
        let rest = &raw[r"\REGISTRY\USER".len()..];
        // fold `_Classes` hives to HKU\<sid>_Classes (kept as is)
        return format!("HKU{}", rest);
    }
    raw.to_string()
}

const REG_PATTERNS: &[&str] = &[
    r"\currentversion\run",
    r"\currentversion\runonce",
    r"\currentversion\policies\explorer\run",
    r"\image file execution options\",
    r"\currentversion\winlogon\shell",
    r"\currentversion\winlogon\userinit",
    r"\currentversion\winlogon\notify",
    r"\windows nt\currentversion\windows\appinit_dlls",
    r"\control\session manager\appcertdlls",
    r"\control\lsa\",
    r"\active setup\installed components",
    r"\environment\userinitmprlogonscript",
    r"\software\classes\ms-settings\shell\open\command",
    r"\currentversion\silentprocessexit",
    r"\control\securityproviders",
    r"\control\print\monitors",
    r"\microsoft\windows defender\exclusions",
    r"\policies\microsoft\windows defender",
];

/// Services: only ImagePath / ServiceDll / FailureCommand writes matter.
pub fn registry_interesting(key: &str, value_name: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let v = value_name.to_ascii_lowercase();
    if k.contains(r"\services\") {
        return matches!(v.as_str(), "imagepath" | "servicedll" | "failurecommand" | "start");
    }
    REG_PATTERNS.iter().any(|p| k.contains(p))
}

const INTERESTING_EXT: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "lnk", "jar", "iso", "img", "vhd", "vhdx", "chm", "docm", "xlsm", "pptm", "xll", "one",
    "reg", "inf", "gadget", "appx", "msix", "pif", "scf", "url", "application",
];

const INTERESTING_DIRS: &[&str] = &[
    r"\start menu\programs\startup\",
    r"\system32\tasks\",
    r"\system32\drivers\",
    r"\windows\temp\",
    r"\appdata\local\temp\",
    r"\users\public\",
    r"\programdata\",
    r"\system32\wbem\",
    r"\windows\system32\spool\drivers\",
];

/// Paths whose creation/modification is worth reporting. Keeps ETW volume manageable.
pub fn file_interesting(path: &str, include_sentinel_dirs: bool) -> bool {
    let p = path.to_ascii_lowercase();
    if !include_sentinel_dirs && p.contains(r"\programdata\sentinel\") {
        return false; // never report the agent's own writes
    }
    if INTERESTING_DIRS.iter().any(|d| p.contains(d)) {
        return true;
    }
    match p.rsplit_once('.') {
        Some((_, ext)) if !ext.contains('\\') => INTERESTING_EXT.contains(&ext),
        _ => false,
    }
}

/// Image loads from these roots are ubiquitous and low value; everything else is reported.
pub fn module_interesting(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    const SYSTEM_ROOTS: &[&str] = &[
        r"c:\windows\system32\",
        r"c:\windows\syswow64\",
        r"c:\windows\winsxs\",
        r"c:\windows\microsoft.net\",
        r"c:\windows\assembly\",
        r"c:\program files\",
        r"c:\program files (x86)\",
    ];
    !SYSTEM_ROOTS.iter().any(|r| p.starts_with(r))
}

/// Decode registry data captured by ETW into a printable string.
pub fn decode_reg_data(reg_type: u32, data: &[u8]) -> String {
    match reg_type {
        1 | 2 | 6 => {
            let u16s: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&u16s).trim_end_matches('\0').to_string()
        }
        7 => {
            let u16s: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&u16s).trim_end_matches('\0').replace('\0', "; ")
        }
        4 if data.len() >= 4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string(),
        11 if data.len() >= 8 => {
            u64::from_le_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]).to_string()
        }
        _ => {
            let n = data.len().min(64);
            hex::encode(&data[..n])
        }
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
        return None; // bare IPv6 without brackets is ambiguous
    }
    Some((host.to_string(), port.parse().ok()?))
}

/// Reassembles multi-part PowerShell 4104 ScriptBlock events (MessageNumber / MessageTotal).
#[derive(Default)]
pub struct ScriptAssembler {
    parts: HashMap<String, Vec<Option<String>>>,
}

impl ScriptAssembler {
    const MAX_PENDING: usize = 64;

    /// `number` is 1-based. Returns the complete text when all parts have arrived.
    pub fn push(&mut self, id: &str, number: u32, total: u32, text: String) -> Option<String> {
        if total <= 1 {
            return Some(text);
        }
        if self.parts.len() >= Self::MAX_PENDING && !self.parts.contains_key(id) {
            self.parts.clear();
        }
        let total = total.min(1024) as usize;
        let slot = self.parts.entry(id.to_string()).or_insert_with(|| vec![None; total]);
        let idx = (number as usize).saturating_sub(1);
        if idx < slot.len() {
            slot[idx] = Some(text);
        }
        if slot.iter().all(|p| p.is_some()) {
            let v = self.parts.remove(id)?;
            return Some(v.into_iter().flatten().collect::<Vec<_>>().concat());
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_path_conversion() {
        let m = vec![(r"\device\harddiskvolume3".to_string(), "C:".to_string())];
        assert_eq!(nt_to_dos(r"\Device\HarddiskVolume3\Windows\cmd.exe", &m), r"C:\Windows\cmd.exe");
        assert_eq!(nt_to_dos(r"\Device\HarddiskVolume35\x", &m), r"\Device\HarddiskVolume35\x");
        assert_eq!(nt_to_dos(r"\??\C:\a", &m), r"C:\a");
    }

    #[test]
    fn registry_norm_and_filter() {
        assert_eq!(
            normalize_registry_key(r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        );
        assert!(registry_interesting(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "evil"));
        assert!(registry_interesting(r"HKLM\SYSTEM\CurrentControlSet\Services\foo", "ImagePath"));
        assert!(!registry_interesting(r"HKLM\SYSTEM\CurrentControlSet\Services\foo", "Description"));
        assert!(!registry_interesting(r"HKCU\Software\Vendor\Settings", "x"));
        assert!(registry_interesting(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
            "Debugger"
        ));
    }

    #[test]
    fn file_filter() {
        assert!(file_interesting(r"C:\Users\a\Downloads\x.exe", false));
        assert!(file_interesting(r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.txt", false));
        assert!(!file_interesting(r"C:\Users\a\Documents\notes.txt", false));
        assert!(!file_interesting(r"C:\ProgramData\Sentinel\Quarantine\a.exe", false));
        assert!(!file_interesting(r"C:\Users\a.b\Documents\readme", false));
    }

    #[test]
    fn module_filter() {
        assert!(!module_interesting(r"C:\Windows\System32\kernel32.dll"));
        assert!(module_interesting(r"C:\Users\a\AppData\Local\Temp\x.dll"));
    }

    #[test]
    fn reg_data() {
        let d: Vec<u8> = "calc.exe\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_reg_data(1, &d), "calc.exe");
        assert_eq!(decode_reg_data(4, &[1, 0, 0, 0]), "1");
    }

    #[test]
    fn host_port() {
        assert_eq!(split_host_port("edr.example.com:8443"), Some(("edr.example.com".into(), 8443)));
        assert_eq!(split_host_port("[::1]:443"), Some(("::1".into(), 443)));
        assert_eq!(split_host_port("::1"), None);
        assert_eq!(split_host_port("nohost"), None);
    }

    #[test]
    fn script_reassembly() {
        let mut a = ScriptAssembler::default();
        assert_eq!(a.push("b", 2, 2, "world".into()), None);
        assert_eq!(a.push("b", 1, 2, "hello ".into()).as_deref(), Some("hello world"));
        assert_eq!(a.push("c", 1, 1, "x".into()).as_deref(), Some("x"));
    }
}
