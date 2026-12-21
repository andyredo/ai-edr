//! Win32 helpers: process image path / command line / user lookup, NT path mapping, file hashing.

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, PSID};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenUser, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[link(name = "ntdll")]
extern "system" {
    // NTSTATUS NtQueryInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG)
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

/// `ProcessCommandLineInformation` (Windows 8.1+), returns a UNICODE_STRING followed by its buffer.
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_limited(pid: u32) -> Option<OwnedHandle> {
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().map(OwnedHandle) }
}

#[derive(Default, Debug, Clone)]
pub struct LiveInfo {
    pub path: String,
    pub cmd_line: String,
    pub user: String,
    pub start_ns: i128,
}

/// Query a live process. Any field may be empty if the process exited or access was denied.
pub fn query_live(pid: u32) -> LiveInfo {
    let mut out = LiveInfo::default();
    if pid == 0 {
        return out;
    }
    let Some(h) = open_limited(pid) else { return out };
    out.path = image_path(&h).unwrap_or_default();
    out.cmd_line = command_line(&h).unwrap_or_default();
    out.user = token_user(&h).unwrap_or_default();
    out.start_ns = start_time_ns(&h).unwrap_or(0);
    out
}

fn start_time_ns(h: &OwnedHandle) -> Option<i128> {
    let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u).ok()? };
    let ft = ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64;
    Some((ft as i128 - 116_444_736_000_000_000i128) * 100)
}

/// (pid, parent pid) of every running process.
pub fn snapshot() -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let snap = OwnedHandle(snap);
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        if Process32FirstW(snap.0, &mut e).is_ok() {
            loop {
                out.push((e.th32ProcessID, e.th32ParentProcessID));
                if Process32NextW(snap.0, &mut e).is_err() {
                    break;
                }
            }
        }
    }
    out
}

fn image_path(h: &OwnedHandle) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn command_line(h: &OwnedHandle) -> Option<String> {
    let mut needed = 0u32;
    unsafe {
        // First call reports the needed size (STATUS_INFO_LENGTH_MISMATCH / BUFFER_TOO_SMALL).
        NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE_INFORMATION, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1 << 20 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize + 16];
    let mut ret = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            h.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut ret,
        )
    };
    if status < 0 {
        return None;
    }
    // UNICODE_STRING { u16 Length; u16 MaximumLength; (padding) PWSTR Buffer } with Buffer pointing into `buf`.
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        max_length: u16,
        buffer: *const u16,
    }
    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let chars = (us.length / 2) as usize;
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, chars) };
    Some(String::from_utf16_lossy(slice))
}

fn token_user(h: &OwnedHandle) -> Option<String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(h.0, TOKEN_QUERY, &mut token).ok()?;
        let token = OwnedHandle(token);
        let mut len = 0u32;
        let _ = GetTokenInformation(token.0, TokenUser, None, 0, &mut len);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        GetTokenInformation(token.0, TokenUser, Some(buf.as_mut_ptr() as *mut c_void), len, &mut len).ok()?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_to_account(tu.User.Sid)
    }
}

unsafe fn sid_to_account(sid: PSID) -> Option<String> {
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    let mut nlen = name.len() as u32;
    let mut dlen = domain.len() as u32;
    let mut use_ = SID_NAME_USE::default();
    LookupAccountSidW(
        PCWSTR::null(),
        sid,
        PWSTR(name.as_mut_ptr()),
        &mut nlen,
        PWSTR(domain.as_mut_ptr()),
        &mut dlen,
        &mut use_,
    )
    .ok()?;
    let n = String::from_utf16_lossy(&name[..nlen as usize]);
    let d = String::from_utf16_lossy(&domain[..dlen as usize]);
    Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
}

/// Build `[(\device\harddiskvolumeN (lower-case), "C:")]` from the logical drives.
pub fn device_map() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if n > 0 {
            let first = buf.split(|c| *c == 0).next().unwrap_or(&[]);
            v.push((String::from_utf16_lossy(first).to_ascii_lowercase(), drive));
        }
    }
    v
}

/// SHA-256 of a file, skipping anything larger than `max_bytes`. Cached by (path, size, mtime).
#[derive(Default)]
pub struct HashCache {
    map: HashMap<(String, u64, u64), String>,
}

impl HashCache {
    pub fn sha256(&mut self, path: &str, max_bytes: u64) -> String {
        let Ok(meta) = std::fs::metadata(Path::new(path)) else { return String::new() };
        if !meta.is_file() || meta.len() > max_bytes {
            return String::new();
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = (path.to_ascii_lowercase(), meta.len(), mtime);
        if let Some(h) = self.map.get(&key) {
            return h.clone();
        }
        let Ok(f) = std::fs::File::open(path) else { return String::new() };
        let Ok(hex) = crate::common::sha256_reader(f) else { return String::new() };
        if self.map.len() > 8192 {
            self.map.clear();
        }
        self.map.insert(key, hex.clone());
        hex
    }
}
