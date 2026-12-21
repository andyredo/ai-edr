//! Event model (docs/CONTRACTS.md section 2).
//!
//! Events are serialized one per line (NDJSON). Field names are snake_case and
//! class/activity values are the exact strings from the contract.

use serde::{Deserialize, Serialize};

use crate::util;

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident { $first:ident => $fs:literal, $($variant:ident => $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            #[default]
            $first,
            $($variant),+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $name::$first => $fs, $($name::$variant => $s),+ }
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s { $fs => Some($name::$first), $($s => Some($name::$variant),)+ _ => None }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

string_enum!(
    /// OCSF-aligned event class.
    EventClass {
        ProcessActivity => "process_activity",
        FileActivity => "file_activity",
        NetworkActivity => "network_activity",
        DnsActivity => "dns_activity",
        ModuleActivity => "module_activity",
        RegistryActivity => "registry_activity",
        ScriptActivity => "script_activity",
        Authentication => "authentication",
        BrowserActivity => "browser_activity",
        DetectionFinding => "detection_finding",
        ResponseAction => "response_action",
    }
);

string_enum!(
    /// Activity within a class.
    Activity {
        Launch => "launch",
        Terminate => "terminate",
        Create => "create",
        Modify => "modify",
        Delete => "delete",
        Rename => "rename",
        Read => "read",
        Open => "open",
        Connect => "connect",
        Accept => "accept",
        Query => "query",
        Load => "load",
        Set => "set",
        Execute => "execute",
        Logon => "logon",
        Navigate => "navigate",
        Download => "download",
        ExtensionInstall => "extension_install",
        Block => "block",
        Kill => "kill",
        Quarantine => "quarantine",
        Isolate => "isolate",
    }
);

/// Severity 0 info .. 4 critical.
pub mod severity {
    pub const INFO: u8 = 0;
    pub const LOW: u8 = 1;
    pub const MEDIUM: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const CRITICAL: u8 = 4;
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Event {
    pub id: String,
    pub time: String,
    pub agent_id: String,
    pub hostname: String,
    pub os: String,
    pub class: EventClass,
    pub activity: Activity,
    pub severity: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<FileInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Dns>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<Registry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<Module>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<Browser>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<Download>,
    /// Additive extra passed through verbatim (browser navigation details).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub navigation: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseInfo>,
    /// Extension (additive, optional): sensor mode report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_status: Option<AgentStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub uid: String,
    pub parent_uid: String,
    pub name: String,
    pub path: String,
    pub cmd_line: String,
    pub cwd: String,
    pub user: String,
    pub sha256: String,
    pub signer: String,
    pub start_time: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lineage: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<Script>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub integrity: String,
    /// Extension (additive, optional): nearest ancestor that was an
    /// interpreter running a script. Lets detections see "spawned by script X"
    /// for grandchildren, where `actor.process.script` is not enough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_origin: Option<ScriptOrigin>,
    /// Extension (additive, optional): where the executable was downloaded
    /// from (macOS quarantine xattr / kMDItemWhereFroms; Windows MotW).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_origin: Option<DownloadOrigin>,
    /// Start time in ns since the Unix epoch (sensor-provided, used for the uid).
    #[serde(skip)]
    pub start_ns: u64,
    /// Raw argv when the sensor has it (used for script path resolution).
    #[serde(skip)]
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Script {
    pub interpreter: String,
    pub path: String,
    pub content_sha256: String,
    pub content_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct DownloadOrigin {
    pub url: String,
    pub origin_url: String,
    /// Downloading application (e.g. "Safari", "Google Chrome", "curl").
    pub agent: String,
    pub domain: String,
}

/// Extension (additive, optional): sensor health/mode report, e.g. macOS
/// `{"mode":"standard","reason":"ES not entitled"}`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct AgentStatus {
    pub mode: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct ScriptOrigin {
    pub uid: String,
    pub interpreter: String,
    pub path: String,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Actor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    pub user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct FileInfo {
    pub path: String,
    pub target_path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Network {
    pub direction: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Dns {
    pub query: String,
    pub rtype: String,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Registry {
    pub key: String,
    pub value_name: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Module {
    pub path: String,
    pub sha256: String,
    pub signer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Browser {
    pub browser: String,
    pub url: String,
    pub domain: String,
    /// Number or string depending on the browser; kept verbatim.
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    pub tab_id: serde_json::Value,
    pub extension_id: String,
    pub extension_name: String,
    pub permissions: Vec<String>,
    /// Additive extras from the browser extension (browser/README.md).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub install_type: String,
    /// `install|uninstall|enable|disable` for `extension_install` events.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub change: String,
}

/// Additive extra: browser download details (browser/README.md).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Download {
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub filename: String,
    pub mime: String,
    pub danger: String,
    pub state: String,
    pub referrer: String,
    pub referrer_domain: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Finding {
    pub rule_id: String,
    pub rule_title: String,
    pub rule_source: String,
    pub mitre: Vec<String>,
    pub confidence: u8,
    pub related_event_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct ResponseInfo {
    pub action: String,
    pub target: String,
    pub status: String,
    pub reason: String,
}

impl Event {
    /// New event with a fresh UUIDv7 id and the current time. Host fields are
    /// stamped later by the pipeline (`stamp_host`).
    pub fn new(class: EventClass, activity: Activity) -> Self {
        Event {
            id: util::new_id(),
            time: util::now_rfc3339(),
            class,
            activity,
            ..Default::default()
        }
    }

    pub fn stamp_host(&mut self, agent_id: &str, hostname: &str, os: &str) {
        if self.agent_id.is_empty() {
            self.agent_id = agent_id.to_string();
        }
        if self.hostname.is_empty() {
            self.hostname = hostname.to_string();
        }
        if self.os.is_empty() {
            self.os = os.to_string();
        }
    }

    pub fn pid(&self) -> Option<u32> {
        self.process.as_ref().map(|p| p.pid).filter(|p| *p != 0)
    }

    pub fn to_ndjson_line(&self) -> Vec<u8> {
        // Serializing plain structs of strings and integers cannot fail.
        let mut v = serde_json::to_vec(self).unwrap_or_default();
        v.push(b'\n');
        v
    }
}

/// A resolved field value for rule matching. Borrowed where possible.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue<'a> {
    Missing,
    Str(&'a str),
    Int(i64),
    List(&'a [String]),
    Owned(String),
}

impl FieldValue<'_> {
    pub fn is_missing(&self) -> bool {
        match self {
            FieldValue::Missing => true,
            FieldValue::Str(s) => s.is_empty(),
            FieldValue::List(l) => l.is_empty(),
            FieldValue::Owned(s) => s.is_empty(),
            FieldValue::Int(_) => false,
        }
    }
}

/// Canonical field identifiers. Resolved once when a rule is compiled so the
/// hot path is a jump table instead of string comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldId {
    Id,
    Time,
    AgentId,
    Hostname,
    Os,
    Class,
    Activity,
    Severity,
    Proc(ProcField),
    ActorProc(ProcField),
    ActorUser,
    FilePath,
    FileTargetPath,
    FileSha256,
    FileSize,
    NetDirection,
    NetProtocol,
    NetSrcIp,
    NetSrcPort,
    NetDstIp,
    NetDstPort,
    NetHostname,
    DnsQuery,
    DnsRtype,
    DnsAnswers,
    RegKey,
    RegValueName,
    RegData,
    ModPath,
    ModSha256,
    ModSigner,
    BrBrowser,
    BrUrl,
    BrDomain,
    BrTabId,
    BrExtensionId,
    BrExtensionName,
    BrPermissions,
    BrChange,
    BrVersion,
    BrInstallType,
    DlFilename,
    DlMime,
    DlDanger,
    DlState,
    DlReferrer,
    DlReferrerDomain,
    FindRuleId,
    FindRuleTitle,
    FindRuleSource,
    FindMitre,
    FindConfidence,
    RespAction,
    RespTarget,
    RespStatus,
    RespReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcField {
    Pid,
    Ppid,
    Uid,
    ParentUid,
    Name,
    Path,
    CmdLine,
    Cwd,
    User,
    Sha256,
    Signer,
    StartTime,
    Lineage,
    Integrity,
    ScriptInterpreter,
    ScriptPath,
    ScriptSha256,
    ScriptExcerpt,
    OriginUid,
    OriginInterpreter,
    OriginPath,
    OriginSha256,
    DlUrl,
    DlOriginUrl,
    DlAgent,
    DlDomain,
}

impl ProcField {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pid" => ProcField::Pid,
            "ppid" => ProcField::Ppid,
            "uid" => ProcField::Uid,
            "parent_uid" => ProcField::ParentUid,
            "name" => ProcField::Name,
            "path" => ProcField::Path,
            "cmd_line" => ProcField::CmdLine,
            "cwd" => ProcField::Cwd,
            "user" => ProcField::User,
            "sha256" => ProcField::Sha256,
            "signer" => ProcField::Signer,
            "start_time" => ProcField::StartTime,
            "lineage" => ProcField::Lineage,
            "integrity" => ProcField::Integrity,
            "script.interpreter" => ProcField::ScriptInterpreter,
            "script.path" => ProcField::ScriptPath,
            "script.content_sha256" => ProcField::ScriptSha256,
            "script.content_excerpt" => ProcField::ScriptExcerpt,
            "script_origin.uid" => ProcField::OriginUid,
            "script_origin.interpreter" => ProcField::OriginInterpreter,
            "script_origin.path" => ProcField::OriginPath,
            "script_origin.content_sha256" => ProcField::OriginSha256,
            "download_origin.url" => ProcField::DlUrl,
            "download_origin.origin_url" => ProcField::DlOriginUrl,
            "download_origin.agent" => ProcField::DlAgent,
            "download_origin.domain" => ProcField::DlDomain,
            _ => return None,
        })
    }

    fn get<'a>(&self, p: &'a Process) -> FieldValue<'a> {
        let s = |v: &'a str| FieldValue::Str(v);
        match self {
            ProcField::Pid => FieldValue::Int(p.pid as i64),
            ProcField::Ppid => FieldValue::Int(p.ppid as i64),
            ProcField::Uid => s(&p.uid),
            ProcField::ParentUid => s(&p.parent_uid),
            ProcField::Name => s(&p.name),
            ProcField::Path => s(&p.path),
            ProcField::CmdLine => s(&p.cmd_line),
            ProcField::Cwd => s(&p.cwd),
            ProcField::User => s(&p.user),
            ProcField::Sha256 => s(&p.sha256),
            ProcField::Signer => s(&p.signer),
            ProcField::StartTime => s(&p.start_time),
            ProcField::Lineage => FieldValue::List(&p.lineage),
            ProcField::Integrity => s(&p.integrity),
            ProcField::ScriptInterpreter => p.script.as_ref().map_or(FieldValue::Missing, |x| s(&x.interpreter)),
            ProcField::ScriptPath => p.script.as_ref().map_or(FieldValue::Missing, |x| s(&x.path)),
            ProcField::ScriptSha256 => p.script.as_ref().map_or(FieldValue::Missing, |x| s(&x.content_sha256)),
            ProcField::ScriptExcerpt => p.script.as_ref().map_or(FieldValue::Missing, |x| s(&x.content_excerpt)),
            ProcField::OriginUid => p.script_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.uid)),
            ProcField::OriginInterpreter => p.script_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.interpreter)),
            ProcField::OriginPath => p.script_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.path)),
            ProcField::OriginSha256 => p.script_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.content_sha256)),
            ProcField::DlUrl => p.download_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.url)),
            ProcField::DlOriginUrl => p.download_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.origin_url)),
            ProcField::DlAgent => p.download_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.agent)),
            ProcField::DlDomain => p.download_origin.as_ref().map_or(FieldValue::Missing, |x| s(&x.domain)),
        }
    }
}

impl FieldId {
    /// Resolve a dotted event path (after alias expansion) to a field id.
    pub fn parse(path: &str) -> Option<FieldId> {
        if let Some(rest) = path.strip_prefix("actor.process.") {
            return ProcField::parse(rest).map(FieldId::ActorProc);
        }
        if let Some(rest) = path.strip_prefix("process.") {
            return ProcField::parse(rest).map(FieldId::Proc);
        }
        Some(match path {
            "id" => FieldId::Id,
            "time" => FieldId::Time,
            "agent_id" => FieldId::AgentId,
            "hostname" => FieldId::Hostname,
            "os" => FieldId::Os,
            "class" => FieldId::Class,
            "activity" => FieldId::Activity,
            "severity" => FieldId::Severity,
            "actor.user" => FieldId::ActorUser,
            "file.path" => FieldId::FilePath,
            "file.target_path" => FieldId::FileTargetPath,
            "file.sha256" => FieldId::FileSha256,
            "file.size" => FieldId::FileSize,
            "network.direction" => FieldId::NetDirection,
            "network.protocol" => FieldId::NetProtocol,
            "network.src_ip" => FieldId::NetSrcIp,
            "network.src_port" => FieldId::NetSrcPort,
            "network.dst_ip" => FieldId::NetDstIp,
            "network.dst_port" => FieldId::NetDstPort,
            "network.hostname" => FieldId::NetHostname,
            "dns.query" => FieldId::DnsQuery,
            "dns.rtype" => FieldId::DnsRtype,
            "dns.answers" => FieldId::DnsAnswers,
            "registry.key" => FieldId::RegKey,
            "registry.value_name" => FieldId::RegValueName,
            "registry.data" => FieldId::RegData,
            "module.path" => FieldId::ModPath,
            "module.sha256" => FieldId::ModSha256,
            "module.signer" => FieldId::ModSigner,
            "browser.browser" => FieldId::BrBrowser,
            "browser.url" => FieldId::BrUrl,
            "browser.domain" => FieldId::BrDomain,
            "browser.tab_id" => FieldId::BrTabId,
            "browser.extension_id" => FieldId::BrExtensionId,
            "browser.extension_name" => FieldId::BrExtensionName,
            "browser.permissions" => FieldId::BrPermissions,
            "browser.change" => FieldId::BrChange,
            "browser.version" => FieldId::BrVersion,
            "browser.install_type" => FieldId::BrInstallType,
            "download.filename" => FieldId::DlFilename,
            "download.mime" => FieldId::DlMime,
            "download.danger" => FieldId::DlDanger,
            "download.state" => FieldId::DlState,
            "download.referrer" => FieldId::DlReferrer,
            "download.referrer_domain" => FieldId::DlReferrerDomain,
            "finding.rule_id" => FieldId::FindRuleId,
            "finding.rule_title" => FieldId::FindRuleTitle,
            "finding.rule_source" => FieldId::FindRuleSource,
            "finding.mitre" => FieldId::FindMitre,
            "finding.confidence" => FieldId::FindConfidence,
            "response.action" => FieldId::RespAction,
            "response.target" => FieldId::RespTarget,
            "response.status" => FieldId::RespStatus,
            "response.reason" => FieldId::RespReason,
            _ => return None,
        })
    }

    pub fn get<'a>(&self, e: &'a Event) -> FieldValue<'a> {
        use FieldValue::{Int, List, Missing, Str};
        macro_rules! opt {
            ($o:expr, |$x:ident| $body:expr) => {
                match &$o {
                    Some($x) => $body,
                    None => Missing,
                }
            };
        }
        match self {
            FieldId::Id => Str(&e.id),
            FieldId::Time => Str(&e.time),
            FieldId::AgentId => Str(&e.agent_id),
            FieldId::Hostname => Str(&e.hostname),
            FieldId::Os => Str(&e.os),
            FieldId::Class => Str(e.class.as_str()),
            FieldId::Activity => Str(e.activity.as_str()),
            FieldId::Severity => Int(e.severity as i64),
            FieldId::Proc(f) => opt!(e.process, |p| f.get(p)),
            FieldId::ActorProc(f) => match e.actor.as_ref().and_then(|a| a.process.as_ref()) {
                Some(p) => f.get(p),
                None => Missing,
            },
            FieldId::ActorUser => opt!(e.actor, |a| Str(&a.user)),
            FieldId::FilePath => opt!(e.file, |f| Str(&f.path)),
            FieldId::FileTargetPath => opt!(e.file, |f| Str(&f.target_path)),
            FieldId::FileSha256 => opt!(e.file, |f| Str(&f.sha256)),
            FieldId::FileSize => opt!(e.file, |f| Int(f.size as i64)),
            FieldId::NetDirection => opt!(e.network, |n| Str(&n.direction)),
            FieldId::NetProtocol => opt!(e.network, |n| Str(&n.protocol)),
            FieldId::NetSrcIp => opt!(e.network, |n| Str(&n.src_ip)),
            FieldId::NetSrcPort => opt!(e.network, |n| Int(n.src_port as i64)),
            FieldId::NetDstIp => opt!(e.network, |n| Str(&n.dst_ip)),
            FieldId::NetDstPort => opt!(e.network, |n| Int(n.dst_port as i64)),
            FieldId::NetHostname => opt!(e.network, |n| Str(&n.hostname)),
            FieldId::DnsQuery => opt!(e.dns, |d| Str(&d.query)),
            FieldId::DnsRtype => opt!(e.dns, |d| Str(&d.rtype)),
            FieldId::DnsAnswers => opt!(e.dns, |d| List(&d.answers)),
            FieldId::RegKey => opt!(e.registry, |r| Str(&r.key)),
            FieldId::RegValueName => opt!(e.registry, |r| Str(&r.value_name)),
            FieldId::RegData => opt!(e.registry, |r| Str(&r.data)),
            FieldId::ModPath => opt!(e.module, |m| Str(&m.path)),
            FieldId::ModSha256 => opt!(e.module, |m| Str(&m.sha256)),
            FieldId::ModSigner => opt!(e.module, |m| Str(&m.signer)),
            FieldId::BrBrowser => opt!(e.browser, |b| Str(&b.browser)),
            FieldId::BrUrl => opt!(e.browser, |b| Str(&b.url)),
            FieldId::BrDomain => opt!(e.browser, |b| Str(&b.domain)),
            FieldId::BrTabId => opt!(e.browser, |b| match &b.tab_id {
                serde_json::Value::Number(n) => n.as_i64().map_or(Missing, Int),
                serde_json::Value::String(s) => Str(s),
                _ => Missing,
            }),
            FieldId::BrExtensionId => opt!(e.browser, |b| Str(&b.extension_id)),
            FieldId::BrExtensionName => opt!(e.browser, |b| Str(&b.extension_name)),
            FieldId::BrPermissions => opt!(e.browser, |b| List(&b.permissions)),
            FieldId::BrChange => opt!(e.browser, |b| Str(&b.change)),
            FieldId::BrVersion => opt!(e.browser, |b| Str(&b.version)),
            FieldId::BrInstallType => opt!(e.browser, |b| Str(&b.install_type)),
            FieldId::DlFilename => opt!(e.download, |d| Str(&d.filename)),
            FieldId::DlMime => opt!(e.download, |d| Str(&d.mime)),
            FieldId::DlDanger => opt!(e.download, |d| Str(&d.danger)),
            FieldId::DlState => opt!(e.download, |d| Str(&d.state)),
            FieldId::DlReferrer => opt!(e.download, |d| Str(&d.referrer)),
            FieldId::DlReferrerDomain => opt!(e.download, |d| Str(&d.referrer_domain)),
            FieldId::FindRuleId => opt!(e.finding, |f| Str(&f.rule_id)),
            FieldId::FindRuleTitle => opt!(e.finding, |f| Str(&f.rule_title)),
            FieldId::FindRuleSource => opt!(e.finding, |f| Str(&f.rule_source)),
            FieldId::FindMitre => opt!(e.finding, |f| List(&f.mitre)),
            FieldId::FindConfidence => opt!(e.finding, |f| Int(f.confidence as i64)),
            FieldId::RespAction => opt!(e.response, |r| Str(&r.action)),
            FieldId::RespTarget => opt!(e.response, |r| Str(&r.target)),
            FieldId::RespStatus => opt!(e.response, |r| Str(&r.status)),
            FieldId::RespReason => opt!(e.response, |r| Str(&r.reason)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_enum_strings() {
        let mut e = Event::new(EventClass::ProcessActivity, Activity::Launch);
        e.process = Some(Process { pid: 5, name: "bash".into(), ..Default::default() });
        let line = e.to_ndjson_line();
        let s = std::str::from_utf8(&line).unwrap();
        assert!(s.contains("\"class\":\"process_activity\""));
        assert!(s.contains("\"activity\":\"launch\""));
        assert!(!s.contains("\"file\""));
        let back: Event = serde_json::from_slice(&line).unwrap();
        assert_eq!(back.process.unwrap().name, "bash");
        assert_eq!(Activity::parse("extension_install"), Some(Activity::ExtensionInstall));
    }

    #[test]
    fn browser_extras_survive_roundtrip() {
        let raw = r#"{"class":"browser_activity","activity":"extension_install","browser":{"browser":"chrome","change":"uninstall","version":"1.2","enabled":false,"install_type":"normal","extension_id":"abc"},"download":{"id":3,"filename":"a.exe","mime":"application/x-msdownload","danger":"file"},"navigation":{"transition_type":"typed"}}"#;
        let e: Event = serde_json::from_str(raw).unwrap();
        assert_eq!(e.browser.as_ref().unwrap().change, "uninstall");
        assert_eq!(FieldId::parse("download.danger").unwrap().get(&e), FieldValue::Str("file"));
        let out = String::from_utf8(e.to_ndjson_line()).unwrap();
        for needle in ["\"change\":\"uninstall\"", "\"enabled\":false", "\"filename\":\"a.exe\"", "\"transition_type\":\"typed\"", "\"id\":3"] {
            assert!(out.contains(needle), "{needle} missing in {out}");
        }
    }

    #[test]
    fn field_lookup() {
        let mut e = Event::new(EventClass::NetworkActivity, Activity::Connect);
        e.network = Some(Network { dst_port: 4444, ..Default::default() });
        assert_eq!(FieldId::parse("network.dst_port").unwrap().get(&e), FieldValue::Int(4444));
        assert_eq!(FieldId::parse("process.cmd_line").unwrap().get(&e), FieldValue::Missing);
        assert!(FieldId::parse("nope.x").is_none());
    }

    #[test]
    fn macos_extras_roundtrip_and_lookup() {
        let raw = r#"{"class":"process_activity","activity":"launch","process":{"pid":9,"path":"/Users/a/Downloads/x","download_origin":{"url":"https://evil.example/x.dmg","origin_url":"https://evil.example/","agent":"Safari","domain":"evil.example"}}}"#;
        let e: Event = serde_json::from_str(raw).unwrap();
        assert_eq!(FieldId::parse("process.download_origin.domain").unwrap().get(&e), FieldValue::Str("evil.example"));
        let back: Event = serde_json::from_slice(&e.to_ndjson_line()).unwrap();
        assert_eq!(back.process.unwrap().download_origin.unwrap().agent, "Safari");

        let raw = r#"{"class":"detection_finding","activity":"execute","agent_status":{"mode":"standard","reason":"not entitled"}}"#;
        let e: Event = serde_json::from_str(raw).unwrap();
        assert_eq!(e.agent_status.as_ref().unwrap().mode, "standard");
        let plain = Event::new(EventClass::ProcessActivity, Activity::Launch);
        let line = String::from_utf8(plain.to_ndjson_line()).unwrap();
        assert!(!line.contains("agent_status") && !line.contains("download_origin"));
    }
}

#[cfg(test)]
mod size_tests {
    /// Channels and queues hold events by value, so keep the struct small.
    #[test]
    fn event_struct_stays_small() {
        let n = std::mem::size_of::<super::Event>();
        assert!(n <= 4096, "Event grew to {n} bytes; box large optional fields");
    }
}
