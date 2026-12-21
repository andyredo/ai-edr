# Component contracts (v0)

This file is the source of truth that every component must follow. Change it first, then change code.

## 1. Repository layout

| Path | Language | Owner component |
|---|---|---|
| `agent/` | Rust (Cargo workspace) | Endpoint agent ("sentinel") for Linux, Windows, macOS |
| `server/` | Go 1.24 module `github.com/andyredo/ai-edr/server` | Control plane, ingest, detections, export, AI |
| `rules/sigma/` | YAML | Detection rules (Sigma subset, section 4) |
| `rules/yara/` | YARA | File signatures |
| `browser/` | TypeScript/JS, Manifest V3 | Browser sensor extension |
| `deploy/` | YAML, shell | docker-compose, packaging, MDM profiles |
| `docs/` | Markdown | Plan, contracts, runbooks |

## 2. Event schema (agent to server)

Events are JSON objects, one per line (NDJSON), aligned with OCSF 1.x class names. Field names are snake_case.

Common fields (all events):

```json
{
  "id": "uuidv7 string",
  "time": "RFC3339Nano UTC",
  "agent_id": "uuid string, assigned at enrollment",
  "hostname": "string",
  "os": "linux | windows | macos",
  "class": "process_activity | file_activity | network_activity | dns_activity | module_activity | registry_activity | script_activity | authentication | browser_activity | detection_finding | response_action",
  "activity": "launch | terminate | create | modify | delete | rename | read | open | connect | accept | query | load | set | execute | logon | navigate | download | extension_install | block | kill | quarantine | isolate",
  "severity": 0,
  "process": { "...Process object, see below" },
  "actor":   { "process": { "...Process object of the parent/actor" }, "user": "string" }
}
```

Process object:

```json
{
  "pid": 1234, "ppid": 1,
  "uid": "stable process GUID string (host-unique, survives pid reuse)",
  "parent_uid": "string",
  "name": "bash", "path": "/usr/bin/bash",
  "cmd_line": "bash -c ...", "cwd": "/home/x",
  "user": "alice", "sha256": "hex or empty",
  "signer": "string or empty",
  "start_time": "RFC3339Nano",
  "lineage": ["uid of root", "...", "uid of parent"],
  "script": { "interpreter": "powershell|bash|sh|zsh|python|node|osascript|wscript|cscript|perl|ruby|php", "path": "script file path or empty", "content_sha256": "hex", "content_excerpt": "first 4096 bytes, may be empty" },
  "integrity": "low|medium|high|system or empty"
}
```

Class-specific objects: `file` {path, target_path, sha256, size}, `network` {direction, protocol, src_ip, src_port, dst_ip, dst_port, hostname}, `dns` {query, rtype, answers[]}, `registry` {key, value_name, data}, `module` {path, sha256, signer}, `browser` {browser, url, domain, tab_id, extension_id, extension_name, permissions[]}, `finding` {rule_id, rule_title, rule_source: "sigma|yara|ml|ai|ioc", mitre: ["T1059.001"], confidence: 0-100, related_event_ids: []}, `response` {action, target, status: "success|failed|pending", reason}.

Severity: 0 info, 1 low, 2 medium, 3 high, 4 critical.

## 3. Agent to server API (HTTPS, mTLS after enrollment)

Base path `/api/v1`. All bodies JSON unless noted. Bodies over 1 KiB SHOULD be `Content-Encoding: zstd` (server MUST also accept gzip and identity).

| Method and path | Auth | Request | Response |
|---|---|---|---|
| `POST /enroll` | Header `Authorization: Bearer <enrollment token>` | `{hostname, os, os_version, arch, agent_version, csr_pem}` | `{agent_id, cert_pem, ca_pem, policy}` |
| `POST /events` | Client cert (dev: header `X-Agent-Id` + `X-Agent-Key`) | NDJSON of events | `{accepted: n}` |
| `POST /heartbeat` | same | `{agent_id, agent_version, rules_version, uptime_s, queue_depth, cpu_pct, rss_bytes}` | `{policy_version, rules_version, commands: [Command]}` |
| `GET /rules/bundle?current=<version>` | same | none | `204` if current, else `{version, signed_at, sigma: [{id, yaml}], yara: [{id, source}], ioc: {sha256: [], domains: [], ips: []}, signature: "base64 ed25519 over canonical JSON of the other fields"}` |
| `POST /commands/{id}/result` | same | `{status, output}` | `{}` |

Command object: `{id, type: "kill_process|quarantine_file|isolate_host|release_host|collect_file|run_query|update_rules", args: {}, issued_at, expires_at}`.

Policy object: `{version, mode: "detect|prevent", upload_interval_s: 5, max_queue_mb: 256, script_capture: true, excerpt_bytes: 4096, exclusions: {paths: [], process_names: []}, isolation_allowlist: ["server host:port"]}`.

## 4. Rule format (Sigma subset, used by agent and server)

Supported: `title`, `id`, `status`, `level` (informational|low|medium|high|critical mapped to severity 0-4), `tags` (attack.tXXXX), `logsource` {category: process_creation|file_event|network_connection|dns_query|registry_set|script|browser, product: linux|windows|macos optional}, `detection` with named selections and a `condition`.

Selection: map of `field|modifier[|modifier]: value or [values]` (list = OR). Fields are dotted paths into the event (`process.cmd_line`), plus Sigma aliases: `Image`=process.path, `CommandLine`=process.cmd_line, `ParentImage`=actor.process.path, `ParentCommandLine`=actor.process.cmd_line, `User`=process.user, `TargetFilename`=file.path, `DestinationIp`=network.dst_ip, `DestinationPort`=network.dst_port, `DestinationHostname`=network.hostname, `QueryName`=dns.query, `ScriptBlockText`=process.script.content_excerpt, `TargetObject`=registry.key, `Hashes`/`sha256`=process.sha256.
Modifiers: `contains`, `startswith`, `endswith`, `re`, `all`, `cased` (default case-insensitive), `exists`, `gt`, `lt`.
Condition grammar: `and`, `or`, `not`, parentheses, `1 of sel*`, `all of sel*`, `1 of them`, `all of them`.
Extension `response:` (optional, ours): `{action: kill_process|quarantine_file|block_network, min_mode: prevent}`. The agent only acts when policy mode is `prevent`.

## 5. Process GUID

`uid = hex(sha256(agent_id || pid || start_time_ns))[:32]`. Lineage holds at most 16 ancestors.

## 6. Signatures and updates

Rule bundles and agent binaries are signed with Ed25519. Agents pin the public key at install time (`/etc/sentinel/rules.pub` or OS equivalent). Agents reject bundles with an invalid signature or with a version lower than the installed one (rollback protection).

## 7. Agent crate layout and sensor trait

Cargo workspace at `agent/` with crates:

- `crates/edr-core`: event model (serde types for section 2), process table and script following, Sigma engine (section 4), IOC matcher, local response executor trait, disk-backed queue, HTTP transport, policy, signed bundle verification.
- `crates/sensor-linux`: Linux telemetry (netlink proc connector plus `/proc` enrichment, fanotify where available; eBPF via aya is phase 2 behind feature `ebpf`).
- `crates/sensor-windows`: Windows telemetry (ETW via `ferrisetw`, AMSI/PowerShell ScriptBlock event 4104 via ETW provider Microsoft-Windows-PowerShell). Compiles only on `cfg(windows)`; on other targets it is an empty crate.
- `crates/sensor-macos`: macOS telemetry (Endpoint Security framework via FFI to `libEndpointSecurity.tbd`). Compiles only on `cfg(target_os = "macos")`; empty elsewhere.
- `crates/sentinel`: the binary. Runs as a systemd service, Windows service, or launchd daemon. No UI. Picks the sensor by `cfg`.

Sensor trait (in `edr-core::sensor`):

```rust
pub trait Sensor: Send {
    /// Start producing raw events into `tx`. Must return quickly; spawn threads as needed.
    fn start(&mut self, tx: crossbeam_channel::Sender<crate::event::Event>) -> anyhow::Result<()>;
    fn stop(&mut self);
    fn name(&self) -> &'static str;
}

pub trait Responder: Send + Sync {
    fn kill_process(&self, pid: u32) -> anyhow::Result<()>;
    fn quarantine_file(&self, path: &std::path::Path, vault: &std::path::Path) -> anyhow::Result<std::path::PathBuf>;
    fn isolate_host(&self, allow: &[String]) -> anyhow::Result<()>;
    fn release_host(&self) -> anyhow::Result<()>;
}
```

`edr-core` must not depend on any OS-specific crate. Sensors depend on `edr-core`.
