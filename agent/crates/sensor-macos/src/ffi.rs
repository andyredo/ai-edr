//! Minimal hand-written bindings for Apple's EndpointSecurity framework (macOS 12+; message
//! version 4+ layouts). Only the parts the sensor reads are declared; trailing fields we never
//! touch are omitted, which is sound because we only ever receive `*const es_message_t` from ES and
//! never allocate or copy these structs.
//!
//! Layouts follow `EndpointSecurity/ESMessage.h` and `ESTypes.h` and are checked at compile time
//! against offsets taken from the macOS SDK (see the end of this file). Event structs
//! whose layout is awkward (exec) are read through ES accessor functions instead of fields.
#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::{c_char, c_int, c_void};

#[link(name = "EndpointSecurity", kind = "dylib")]
extern "C" {}
#[link(name = "bsm", kind = "dylib")]
extern "C" {}

pub const CS_CDHASH_LEN: usize = 20;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct audit_token_t {
    pub val: [u32; 8],
}

impl audit_token_t {
    pub fn euid(&self) -> u32 {
        self.val[1]
    }
    pub fn ruid(&self) -> u32 {
        self.val[3]
    }
    pub fn pid(&self) -> i32 {
        self.val[5] as i32
    }
    pub fn pidversion(&self) -> u32 {
        self.val[7]
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct es_string_token_t {
    pub length: usize,
    pub data: *const c_char,
}

impl es_string_token_t {
    /// # Safety
    /// `data` must be valid for `length` bytes (true for tokens inside a live `es_message_t`).
    pub unsafe fn to_string_lossy(self) -> String {
        if self.data.is_null() || self.length == 0 {
            return String::new();
        }
        let b = std::slice::from_raw_parts(self.data as *const u8, self.length);
        String::from_utf8_lossy(b).into_owned()
    }
}

#[repr(C)]
pub struct es_file_t {
    pub path: es_string_token_t,
    pub path_truncated: bool,
    pub stat: libc::stat,
}

#[repr(C)]
pub struct es_process_t {
    pub audit_token: audit_token_t,
    pub ppid: i32,
    pub original_ppid: i32,
    pub group_id: i32,
    pub session_id: i32,
    pub codesigning_flags: u32,
    pub is_platform_binary: bool,
    pub is_es_client: bool,
    pub cdhash: [u8; CS_CDHASH_LEN],
    pub signing_id: es_string_token_t,
    pub team_id: es_string_token_t,
    pub executable: *const es_file_t,
    // message version >= 2
    pub tty: *const es_file_t,
    // message version >= 3
    pub start_time: libc::timeval,
    // message version >= 4
    pub responsible_audit_token: audit_token_t,
    pub parent_audit_token: audit_token_t,
}

// ---- events (only leading fields we read) ----

#[repr(C)]
pub struct es_event_exec_t {
    pub target: *const es_process_t,
    // remaining fields are accessed through es_exec_arg_count / es_exec_arg / es_exec_env_*
}

#[repr(C)]
pub struct es_event_fork_t {
    pub child: *const es_process_t,
}

#[repr(C)]
pub struct es_event_exit_t {
    pub stat: c_int,
}

pub const ES_DESTINATION_TYPE_EXISTING_FILE: u32 = 0;
pub const ES_DESTINATION_TYPE_NEW_PATH: u32 = 1;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct es_new_path_t {
    pub dir: *const es_file_t,
    pub filename: es_string_token_t,
}

#[repr(C)]
pub union es_destination_t {
    pub existing_file: *const es_file_t,
    pub new_path: es_new_path_t,
}

#[repr(C)]
pub struct es_event_create_t {
    pub destination_type: u32,
    pub destination: es_destination_t,
}

#[repr(C)]
pub struct es_event_write_t {
    pub target: *const es_file_t,
}

#[repr(C)]
pub struct es_event_close_t {
    pub modified: bool,
    pub target: *const es_file_t,
}

#[repr(C)]
pub struct es_event_rename_t {
    pub source: *const es_file_t,
    pub destination_type: u32,
    pub destination: es_destination_t,
}

#[repr(C)]
pub struct es_event_unlink_t {
    pub target: *const es_file_t,
    pub parent_dir: *const es_file_t,
}

#[repr(C)]
pub struct es_event_kextload_t {
    pub identifier: es_string_token_t,
}

#[repr(C)]
pub struct es_event_mmap_t {
    pub protection: i32,
    pub max_protection: i32,
    pub flags: i32,
    pub file_pos: u64,
    pub source: *const es_file_t,
}

/// The real union is much larger (it holds every event struct); we only need its address.
#[repr(C)]
pub union es_events_t {
    pub exec: std::mem::ManuallyDrop<es_event_exec_t>,
    pub fork: std::mem::ManuallyDrop<es_event_fork_t>,
    pub exit: std::mem::ManuallyDrop<es_event_exit_t>,
    pub create: std::mem::ManuallyDrop<es_event_create_t>,
    pub write: std::mem::ManuallyDrop<es_event_write_t>,
    pub close: std::mem::ManuallyDrop<es_event_close_t>,
    pub rename: std::mem::ManuallyDrop<es_event_rename_t>,
    pub unlink: std::mem::ManuallyDrop<es_event_unlink_t>,
    pub kextload: std::mem::ManuallyDrop<es_event_kextload_t>,
    pub mmap: std::mem::ManuallyDrop<es_event_mmap_t>,
}

/// `es_result_t`: result_type + union(auth result / flags / `uint8_t reserved[32]`). 36 bytes.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct es_result_t {
    pub result_type: u32,
    /// `result[0]` is the auth result or flags; the rest is reserved.
    pub result: [u32; 8],
}

/// `es_event_id_t`: opaque.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct es_event_id_t {
    pub reserved: [u8; 32],
}

#[repr(C)]
pub union es_action_t {
    pub auth: es_event_id_t,
    pub notify: es_result_t,
}

pub type es_event_type_t = u32;

#[repr(C)]
pub struct es_message_t {
    pub version: u32,
    pub time: libc::timespec,
    pub mach_time: u64,
    pub deadline: u64,
    pub process: *const es_process_t,
    /// message version >= 2
    pub seq_num: u64,
    pub action_type: u32,
    pub action: es_action_t,
    pub event_type: es_event_type_t,
    pub event: es_events_t,
    // thread, global_seq_num, opaque[]: not declared
}

pub enum es_client_t {}

// es_event_type_t values (ESTypes.h)
pub const ES_EVENT_TYPE_AUTH_EXEC: u32 = 0;
pub const ES_EVENT_TYPE_NOTIFY_EXEC: u32 = 9;
pub const ES_EVENT_TYPE_NOTIFY_FORK: u32 = 11;
pub const ES_EVENT_TYPE_NOTIFY_CLOSE: u32 = 12;
pub const ES_EVENT_TYPE_NOTIFY_CREATE: u32 = 13;
pub const ES_EVENT_TYPE_NOTIFY_EXIT: u32 = 15;
pub const ES_EVENT_TYPE_NOTIFY_KEXTLOAD: u32 = 17;
pub const ES_EVENT_TYPE_NOTIFY_MMAP: u32 = 20;
pub const ES_EVENT_TYPE_NOTIFY_RENAME: u32 = 25;
pub const ES_EVENT_TYPE_NOTIFY_UNLINK: u32 = 32;
pub const ES_EVENT_TYPE_NOTIFY_WRITE: u32 = 33;

// es_action_type_t
pub const ES_ACTION_TYPE_AUTH: u32 = 0;
pub const ES_ACTION_TYPE_NOTIFY: u32 = 1;

// es_auth_result_t
pub const ES_AUTH_RESULT_ALLOW: u32 = 0;
pub const ES_AUTH_RESULT_DENY: u32 = 1;

// es_return_t
pub const ES_RETURN_SUCCESS: u32 = 0;

// es_new_client_result_t
pub const ES_NEW_CLIENT_RESULT_SUCCESS: u32 = 0;
pub const ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT: u32 = 1;
pub const ES_NEW_CLIENT_RESULT_ERR_INTERNAL: u32 = 2;
pub const ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: u32 = 3;
pub const ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: u32 = 4;
pub const ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: u32 = 5;
pub const ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS: u32 = 6;

// es_mute_path_type_t (macOS 12+)
pub const ES_MUTE_PATH_TYPE_PREFIX: u32 = 0;
pub const ES_MUTE_PATH_TYPE_LITERAL: u32 = 1;
pub const ES_MUTE_PATH_TYPE_TARGET_PREFIX: u32 = 2;
pub const ES_MUTE_PATH_TYPE_TARGET_LITERAL: u32 = 3;

/// `es_handler_block_t`: `void (^)(es_client_t *, const es_message_t *)`. Pointer arguments are
/// declared as `*const c_void` so that block2's encoding requirements are met; they are cast back
/// inside the handler.
pub type HandlerBlock = block2::Block<dyn Fn(*const c_void, *const c_void)>;

extern "C" {
    pub fn es_new_client(client: *mut *mut es_client_t, handler: &HandlerBlock) -> u32;
    pub fn es_delete_client(client: *mut es_client_t) -> u32;
    pub fn es_subscribe(client: *mut es_client_t, events: *const es_event_type_t, event_count: u32) -> u32;
    pub fn es_unsubscribe(client: *mut es_client_t, events: *const es_event_type_t, event_count: u32) -> u32;
    pub fn es_unsubscribe_all(client: *mut es_client_t) -> u32;
    pub fn es_respond_auth_result(client: *mut es_client_t, message: *const es_message_t, result: u32, cache: bool) -> u32;
    pub fn es_mute_path(client: *mut es_client_t, path: *const c_char, path_type: u32) -> u32;
    pub fn es_mute_process(client: *mut es_client_t, audit_token: *const audit_token_t) -> u32;
    pub fn es_clear_cache(client: *mut es_client_t) -> u32;
    pub fn es_exec_arg_count(event: *const es_event_exec_t) -> u32;
    pub fn es_exec_arg(event: *const es_event_exec_t, index: u32) -> es_string_token_t;
    pub fn es_exec_env_count(event: *const es_event_exec_t) -> u32;
    pub fn es_exec_env(event: *const es_event_exec_t, index: u32) -> es_string_token_t;
}

// mach time helpers (for AUTH deadlines)
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct mach_timebase_info_data_t {
    pub numer: u32,
    pub denom: u32,
}

extern "C" {
    pub fn mach_absolute_time() -> u64;
    pub fn mach_timebase_info(info: *mut mach_timebase_info_data_t) -> c_int;
}

/// Compile-time layout checks. The numbers were printed by a C program built against
/// `EndpointSecurity/ESMessage.h` (macOS 27.3 SDK, arm64); a wrong field here would silently
/// misread every message.
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::{offset_of, size_of};
    macro_rules! at {
        ($t:ty, $($f:ident = $o:expr),+ $(,)?) => { $(assert!(offset_of!($t, $f) == $o);)+ };
    }
    assert!(size_of::<es_file_t>() == 168);
    at!(es_file_t, path = 0, path_truncated = 16, stat = 24);
    assert!(size_of::<es_process_t>() >= 208);
    at!(es_process_t, audit_token = 0, ppid = 32, codesigning_flags = 48, is_platform_binary = 52, is_es_client = 53, cdhash = 54);
    at!(es_process_t, signing_id = 80, team_id = 96, executable = 112, tty = 120, start_time = 128);
    at!(es_process_t, responsible_audit_token = 144, parent_audit_token = 176);
    at!(es_new_path_t, dir = 0, filename = 8);
    at!(es_event_create_t, destination_type = 0, destination = 8);
    at!(es_event_close_t, modified = 0, target = 8);
    at!(es_event_rename_t, source = 0, destination_type = 8, destination = 16);
    at!(es_event_unlink_t, target = 0, parent_dir = 8);
    at!(es_event_mmap_t, protection = 0, max_protection = 4, flags = 8, file_pos = 16, source = 24);
    assert!(size_of::<es_action_t>() == 36);
    at!(es_message_t, version = 0, time = 8, mach_time = 24, deadline = 32, process = 40, seq_num = 48);
    at!(es_message_t, action_type = 56, action = 60, event_type = 96, event = 104);
};
