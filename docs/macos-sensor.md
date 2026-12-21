# macOS sensor (`agent/crates/sensor-macos`)

## Modes: full (Endpoint Security) and standard (no entitlement)

`MacSensor` picks its backend at start (`MacSensorConfig.mode`, default `Auto`):

1. `Auto` / `EndpointSecurity`: try `es_new_client`. On success the mode is **full**.
2. `Auto` only: when `es_new_client` returns `ERR_NOT_ENTITLED` or `ERR_NOT_PERMITTED`, fall back to **standard** mode (a warning is logged). Any other failure (not root, too many clients, internal) is returned as an error.
3. `Standard` forces standard mode without trying ES. `EndpointSecurity` never falls back.

The chosen mode is reported two ways so that the heartbeat and the console can show it: `MacSensor::mode()` / `mode_handle()` (`SensorMode::EndpointSecurity` = `"full"`, `Standard` = `"standard"`), and an informational `detection_finding` event at start with `rule_id` `sentinel.agent.mode`, severity 1, whose title carries the mode and, for standard mode, why ES was unavailable. (The same event carries an additive `agent_status: {mode, reason}` object that the current `edr-core::Event` ignores.)

| Capability | Full (ES) | Standard (this document, below) |
|---|---|---|
| Requires | restricted entitlement `com.apple.developer.endpoint-security.client`, Developer ID profile, Full Disk Access | root launchd daemon, Full Disk Access (PPPC); no Apple approval |
| Process launch | every exec, synchronously, with exact start time, ppid, signing id, team id, cdhash | kqueue plus 250 ms `proc_listallpids` diff; launches shorter than the poll interval are only seen through process accounting (best effort, no pid, no argv) |
| Process exit | every exit | kqueue `NOTE_EXIT` for known pids, poll otherwise |
| Command line, cwd | from the exec message / libproc | `KERN_PROCARGS2` and libproc at discovery time (can be wrong or empty for processes that exec right after fork); signer is not populated |
| Blocking before execution | yes (`AUTH_EXEC`, prevent mode) | **no**; kill after the fact only |
| File events | create, close-modified, rename, unlink with the acting process | FSEvents on user homes, `/Applications`, `/Library/Launch*`, `/tmp`, `/private/var/tmp`: path and flags only, **no pid**, coalesced with 1 s latency |
| Network | not provided by ES (Network Extension needed) | libproc socket table every 2 s: established TCP connections with owning pid; short connections can be missed; replaced by Network Extension flows when it is connected |
| DNS | Network Extension only | Network Extension only |
| Authentication / Gatekeeper / XProtect | not provided | unified log (`log stream`): sudo, authd, loginwindow, tccd, syspolicyd, XProtect |
| Persistence | CREATE/WRITE events on launchd paths | scanners every 5 min and on FSEvents hits: LaunchAgents/Daemons (plist ProgramArguments), cron, `/etc/periodic`, `authorized_keys`, SecurityAgentPlugins, configuration profiles, Background Task Management, TCC grants with signature state |
| Download provenance | not provided | `com.apple.quarantine` xattr plus LSQuarantine DB: `process.download_origin` on launches, supplemental `browser_activity` execute event |
| Ransomware | file events with process | hidden decoys in Documents/Desktop: any change raises a critical finding (`sentinel.decoy.touched`, T1486), kills the best-effort attributed process in prevent mode, requests host isolation |
| Interactive shell | process telemetry | plus zsh `preexec` hook (`deploy/macos/zsh-sentinel-hook.zsh`) as `script_activity` |
| Kernel extension loads, mmap | yes | no |
| Tamper resistance | same | same (root can stop a launchd daemon; see system extension notes) |

Standard mode is a weaker sensor, not a different product: the same rules run, but expect gaps for very short-lived processes, no pre-exec blocking, and file events without attribution. Everything in the full-mode sections below (prevent mode, muting, entitlement) applies to full mode only; `MacResponder` and the Network Extension hub work in both.

## What it does (full mode)

`MacSensor` is an Endpoint Security (ES) client created with `es_new_client` through hand-written FFI (`src/ffi.rs`, links `libEndpointSecurity` and `bsm`). The handler runs on ES dispatch queues and only copies data out of the message; a worker thread enriches and builds events.

| ES event | Emitted as |
|---|---|
| `NOTIFY_EXEC` | `process_activity` launch (path, argv as `cmd_line`, cwd, user, sha256, signer = `Apple` for platform binaries else `TEAMID:signing_id`; interpreter execs carry `process.script`) |
| `NOTIFY_FORK` / `NOTIFY_EXIT` | process table upkeep / `process_activity` terminate |
| `NOTIFY_CREATE`, `NOTIFY_CLOSE` (modified only), `NOTIFY_WRITE` (optional, deduplicated), `NOTIFY_RENAME`, `NOTIFY_UNLINK` | `file_activity` create / modify / rename (with `target_path`) / delete, filtered to persistence, temp, download, startup-file and code-like paths (`filter::file_interesting`) |
| `NOTIFY_KEXTLOAD` | `module_activity` load, severity 2 |
| `NOTIFY_MMAP` (optional) | `module_activity` load for executable mappings from user-writable locations |
| `AUTH_EXEC` (prevent mode) | verdict, plus `response_action` block event when denied |

Script capture: when the exec target is an interpreter (`bash sh zsh dash ksh python* node perl ruby php osascript pwsh`), the sensor finds the script in argv (`filter::script_source`): the file argument (read up to 4 MiB: sha256 over that, first `excerpt_bytes` as `content_excerpt`) or inline `-c`/`-e`/`-Command` code. Relative paths are resolved against the process cwd read with `proc_pidinfo(PROC_PIDVNODEPATHINFO)`. The launch event carries `process.script`; the core's Sigma `script` scope matches process launches that have script context (`ScriptBlockText` = `process.script.content_excerpt`), so no separate `script_activity` event is emitted. Scripts that are piped on stdin or fetched later are not covered.

Events are built as contract JSON and converted to `edr_core::event::Event` in one place (`common::to_event`). The sensor emits raw events (no `uid`, `lineage` or `actor` except the parent on launch/terminate); `edr-core`'s `ProcessTable` assigns uids per contract section 5, so `MacSensorConfig.agent_id` is optional.

### Prevent mode: AUTH_EXEC

* `AUTH_EXEC` is subscribed only when `prevent` is on (`MacSensorConfig.prevent` or `MacSensor::set_prevent(true)` at runtime, driven by policy mode). Detect mode adds zero exec latency.
* The verdict (`blocklist::BlockLists::verdict`) is a pure in-memory lookup: cdhash set, exact path, path prefix, signing id, team id, and a sha256 set that is consulted through a path-to-sha256 cache filled by the NOTIFY path (so the first exec of a never-seen blocked hash is allowed and logged, subsequent ones are denied; the agent never hashes inside the handler). Platform binaries and `/System/`, `/usr/libexec/`, `/usr/sbin/`, `/sbin/` and the agent's own directories are exempt from path/team rules; only an exact cdhash match can deny a platform binary.
* Deadlines: every AUTH message must be answered before `message->deadline` (mach absolute time) or ES kills the client. The handler answers synchronously; if `now + deadline_margin (3 ms default) >= deadline` it answers ALLOW without looking at the rules, and any lock contention (`try_read`) also falls through to ALLOW. Responses are not cached (`cache=false`) so list updates take effect immediately; with large exec volume, switch to caching plus `es_clear_cache` on list change.
* `MacSensor::blocklists()` returns the shared `Arc<RwLock<BlockLists>>`; the agent updates it from the rule bundle IOC section (`ioc.sha256`) and from `response:` rule hits that carry a cdhash.

### Muting

ES muting is done inside the kernel before delivery (cheap): the agent's own executable (`ES_MUTE_PATH_TYPE_LITERAL`), noisy process prefixes (Spotlight metadata workers, `diskarbitrationd`) and noisy target prefixes (`/private/var/db/`, `/private/var/log/`, `/dev/`, `/Library/Logs/`, ...) are configurable in `MacSensorConfig`. Events with the agent's pid are dropped again in the handler as a safety net. Tighten muting before widening subscriptions; `NOTIFY_WRITE` and `NOTIFY_MMAP` are off by default for this reason.

### MacResponder

* `kill_process`: `SIGKILL` (refuses pid <= 1 and itself; ESRCH counts as success).
* `quarantine_file`: moves the file into the vault (default `/Library/Application Support/Sentinel/Quarantine`, mode 0700) as `<utc>_<sha16>.quarantine`, `chmod 000`, sets xattr `com.sentinel.quarantine.origin` to the original path, writes a `.json` sidecar (0600) with sha256 and original path.
* `isolate_host`: resolves the allow-list (`host:port`), loads pf rules into anchor `com.apple/sentinel` (default `block drop all`, `pass quick` for loopback, DHCP, IPv6 neighbor discovery and each allowed `ip:port`), enables pf with `pfctl -E` (reference-counted token stored in `pf.token`) and flushes states. `release_host` flushes the anchor and releases the token. The stock `/etc/pf.conf` evaluates `anchor "com.apple/*"`, so no system file is edited. Refuses an empty allow-list. Caveat: if another tool replaced the main pf ruleset without the `com.apple/*` anchor, isolation silently has no effect; the agent should verify with a connectivity probe after isolating. Phase 2 replaces this with a Network Extension content filter that can also be tamper protected.

## Standard mode details

Source: `src/standard/{mod,procs,fsev,scan}.rs`, parsers in `src/parse.rs` (portable, unit tested on Linux).

**Process (`procs.rs`).** One thread loops on `kevent` (250 ms timeout) with `EVFILT_PROC` (`NOTE_EXEC|NOTE_EXIT|NOTE_FORK`) registered for every pid discovered, and diffs `proc_listallpids` at most every 250 ms. The first pass is a silent baseline. A new pid is snapshotted (`proc_pidinfo PROC_PIDTBSDINFO` for ppid, uid, start time; `proc_pidpath`; `sysctl KERN_PROCARGS2` for argv; cwd) and emitted as `process_activity` launch with `process.script` for interpreters. `NOTE_EXEC` on a known pid re-snapshots and emits a second launch for the new image. A pid forked and only then exec'd can be reported once with the parent's image before the exec event; posix_spawn launches (most of macOS) do not have this window.

**Accounting (`run_acct_loop`).** Runs `accton /var/account/acct` at start (root) and tails the file once a second without replaying history. Records are written when the process exits and hold command name (10 chars), uid and start time but **no pid and no arguments**. A record is dropped if polling already reported the same (name, uid, start second); otherwise a launch is emitted with `pid` 0, empty path and `cmd_line` `"[acct] <comm>"`, the `btime` as event time: this is the "best effort" marker for rules. Fork-only records (`AFORK`) are skipped. Accounting is global state: if another tool turns it off, the thread keeps tailing a silent file. Record layout (48 bytes with 64-bit `time_t`, or 40 bytes) is auto-detected and has not been verified on hardware.

**Network.** Every 2 s each process's fd table is read (`PROC_PIDLISTFDS`), socket fds are decoded with `PROC_PIDFDSOCKETINFO` into `network_activity` connect for new established TCP connections to non-loopback addresses. Cost is proportional to the number of processes times open fds; budget about 1 to 3 % of one core on a busy laptop. The struct offsets used for `socket_fdinfo` are hand derived from `sys/proc_info.h` and **unverified**. The loop pauses while the Network Extension is connected.

**Files (`fsev.rs`).** FSEvents (`kFSEventStreamCreateFlagFileEvents|NoDefer`, latency 1 s, delivered on a private dispatch queue) on `/Users`, `/Applications`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/Library/Security/SecurityAgentPlugins`, `/private/tmp`, `/private/var/tmp`, `/private/etc/periodic`, `/private/var/at/tabs`. Paths pass `filter::file_interesting`; events have no `process`. Persistence paths wake the scanners immediately (debounced to 10 s).

**Unified log (`scan::run_ulog_loop`).** `log stream --style ndjson --predicate ...` for `sudo`, `authd`, `loginwindow`, `tccd`, `syspolicyd`, XProtect, and the shell hook. Mapping (`parse::map_log_line`): sudo `COMMAND=` and failed passwords become `authentication` events; XProtect/Gatekeeper messages become findings (`apple.xprotect`, `apple.gatekeeper`, medium confidence, matching is string based and will need tuning per macOS version); TCC grants seen in `tccd` become `registry_activity` `TCC/<service>`; shell hook lines become `script_activity`. The child is restarted with backoff. Message formats differ between macOS releases: treat this as best effort.

**Scanners (`scan::run_scan_loop`).** Every 5 minutes and on FSEvents hits, diffed against the previous run (first run is a silent baseline, except launchd items that already run from `/tmp`, `/Downloads` etc.; state is not persisted across restarts):

| Source | Emitted as |
|---|---|
| `/Library/Launch{Agents,Daemons}`, `~/Library/LaunchAgents` | `file_activity` create/modify/delete for the plist, `registry_activity` set, key `launchd/<plist path>`, data = `ProgramArguments` (via `plutil -convert json`) |
| `/etc/crontab`, `/var/at/tabs/*`, `/etc/periodic/*` | `file_activity` |
| `~/.ssh/authorized_keys`, `/var/root/.ssh/authorized_keys` | `file_activity` |
| `/Library/Security/SecurityAgentPlugins/*` | `file_activity` |
| `profiles -C -o stdout-xml` | `registry_activity` key `ConfigurationProfile/<id>` |
| `sfltool dumpbtm` (macOS 13+) | `registry_activity` key `BTM/<id>`, data `name= developer= type= exec= url=` |
| TCC.db (system and every user), `sqlite3 -readonly`, grants (`auth_value=2`) for ScreenCapture, Accessibility, SystemPolicyAllFiles, ListenEvent, PostEvent, Camera, Microphone | `registry_activity` key `TCC/<service>`, value_name = client, data `signed=true|false|unknown client_type= auth_reason= scope=`. `signed=false` means no signature or an ad hoc signature (`codesign -dv`), resolved via `mdfind` for bundle ids, cached, at most 12 new lookups per scan |
| `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | no event; feeds download origin (below) |

TCC.db, BTM and other users' homes need Full Disk Access; without it the scanners silently return nothing for those sources.

**Download origin.** On launch, the script path (for interpreters) or executable path is checked for the `com.apple.quarantine` xattr (`flags;time;agent;UUID`). The UUID is resolved against the LSQuarantine DB (cache refreshed by the scanner, live lookup on a miss). Result: additive `process.download_origin = {url, origin_url, agent, domain}` on the launch event (the core's `Process` does not have this field yet, so it is currently dropped on deserialization), and a supplemental `browser_activity` / `execute` event carrying `browser.url`, `browser.domain`, `browser.browser` (agent name) and `file.path`, which the rule `mac_std_exec_quarantine_ip_origin` uses today. Known gaps: files fetched by `curl`, `wget`, `scp`, AirDrop-less copies and many CLI tools carry no quarantine attribute.

**Ransomware decoys.** `MacSensorConfig.decoys` (default on) plants three hidden files (`UF_HIDDEN`, names starting with `!_`, about 4 KB) in every user's `Documents` and `Desktop`: `!_Q3_Financial_Records.xlsx`, `!_Passwords_Backup.docx`, `!_Customer_List.csv`. They are re-checked every hour and ignored for 10 s after planting. A modify, rename or delete seen by FSEvents (reads do not generate events) raises: a `file_activity` event (so the Sigma rule `mac_std_decoy_touched` and its `kill_process` response fire), a critical `detection_finding` `sentinel.decoy.touched` (T1486), a `response_action` kill event and a `response_action` isolate event. The process is attributed by scanning the owner's newest 200 processes for a cwd inside the folder or an open file there; if none matches the finding has no process and the kill is skipped. The kill is executed only in prevent mode (otherwise `status: pending`); isolation is always only a **request** (`status: pending`): the agent core must act on it (`isolate_host`). Decoys cost the user nothing visible but a backup tool that rewrites hidden files could trigger them: exclude them there. Writing into Documents/Desktop needs Full Disk Access.

**Shell hook.** `deploy/macos/zsh-sentinel-hook.zsh` logs each interactive zsh command with `logger -t sentinel-shell`. Install by appending to `/etc/zshrc`.

**Installation.** Same LaunchDaemon and profile as full mode; `deploy/macos/sentinel-pppc.mobileconfig` grants Full Disk Access to the daemon. No entitlement or provisioning profile is needed for the daemon itself, but sign it with a Developer ID (hardened runtime) and notarize so that the PPPC code requirement is stable.

**Config knobs** (`MacSensorConfig`): `mode`, `decoys`, `netext_socket` (default `/var/run/sentinel/netext.sock`, `None` disables the hub), `state_dir`, plus the existing `script_capture`, `excerpt_bytes`, `prevent`.

### Network Extension hub (both modes)

`MacSensor::start` opens a unix socket (root only, 0600; the peer must be uid 0 per `getpeereid`) for the system extension in `agent/macos-netext`. The extension sends NDJSON `flow` and `dns` records that become `network_activity` (activity `connect`, or `block` when dropped) and `dns_activity`. The agent pushes the blocklist with `MacSensor::set_net_blocklist(domains, ips)` or the cloneable `NetControl` from `MacSensor::net_control()` (can be called before `start`; replayed on every extension reconnect). See `agent/macos-netext/README.md`.

## Entitlement: `com.apple.developer.endpoint-security.client`

* It is a restricted entitlement. Request it at <https://developer.apple.com/contact/request/endpoint-security> (a paid Apple Developer Program account in the legal entity's name; explain the product, show it is a shipped security tool; approval takes days to weeks and may be refused for tools that are not clearly security software).
* Once granted, enable the capability on an explicit App ID (for example `com.sentinel.agent`) and create a **Developer ID** provisioning profile that includes it. Restricted entitlements must be backed by an embedded provisioning profile, so the signed code has to be a bundle (`Sentinel.app/Contents/MacOS/sentinel` with `Contents/embedded.provisionprofile`); a bare command line binary cannot carry the profile. The launchd plist points at the binary inside the bundle.
* Entitlements file for the daemon: `com.apple.developer.endpoint-security.client = true` (plus `com.apple.developer.team-identifier`, `com.apple.application-identifier` from the profile). Sign with hardened runtime: `codesign --force --options runtime --timestamp --entitlements sentinel.entitlements --sign "Developer ID Application: ORG (TEAMID)" Sentinel.app`.
* The process must run as root and have Full Disk Access (TCC `SystemPolicyAllFiles`), otherwise `es_new_client` fails with `ERR_NOT_ENTITLED`, `ERR_NOT_PERMITTED` or `ERR_NOT_PRIVILEGED`. The sensor reports which one.
* Development before approval: on a lab VM with SIP disabled, root processes can create ES clients without the entitlement. Never ship that way.

## System extension vs launchd daemon

| | LaunchDaemon in an app bundle (v1) | System extension (phase 2) |
|---|---|---|
| Install | pkg drops bundle plus `/Library/LaunchDaemons/com.sentinel.agent.plist`, `launchctl bootstrap system` | container app calls `OSSystemExtensionRequest`; needs user approval or MDM allow-list (`com.apple.system-extension-policy`) |
| Entitlements | ES client only | ES client plus `com.apple.developer.system-extension.install` in the container app |
| Silent deploy | easy (pkg + PPPC + background-items profile) | needs MDM profile; unmanaged Macs show approval UI |
| Tamper resistance | root can `launchctl bootout` / `kill -9` it; mitigate with KeepAlive, watchdog, and `AUTH_SIGNAL` denying signals aimed at our pid (phase 2) | MDM `NonRemovableSystemExtensions` stops removal by users and admins without MDM; Apple's recommended model for security products |
| Network Extension | not possible (NE providers must be app extensions or system extensions) | yes |
| Complexity | low; same Rust code | Swift/Obj-C shell around the Rust core (XPC to the Rust daemon, or link Rust as a static lib), Xcode project, extra provisioning profiles |

Decision: ship v1 as a LaunchDaemon so that the existing Rust code is the product, move to a system extension when the Network Extension is added (the ES code stays identical; only the process wrapper changes).

## Network Extension

Implemented as a scaffold in `agent/macos-netext` (Swift package, not compiled yet) with the agent-side hub described above.

* **Content filter** (`NEFilterDataProvider`): per-flow visibility with the owning process audit token (pid, signing id) for TCP/UDP flows, hostname for flows started via `NWConnection`/URLSession, and the ability to drop flows. Gives `network_activity` with process attribution that ES alone does not have (ES has no network events). It is also the per-process isolation mechanism that replaces pf.
* **DNS proxy** (`NEDNSProxyProvider`): sees every DNS query with the source process; gives `dns_activity`, enables sinkholing known-bad domains from `ioc.domains`. Only one DNS proxy is allowed system-wide; coexistence with VPN/zero-trust clients must be tested.
* Both run as system extensions, are configured by the profile payload in `sentinel-pppc.mobileconfig` (`com.apple.webcontent-filter`, `com.apple.dnsProxy.managed`), and report to the Rust daemon over XPC or a unix socket. Keep them allocation-free on the hot path; the filter is in the data path of all traffic.

## MDM: silent installation

Deliver, in this order, through the MDM (Jamf, Kandji, Intune, Mosyle, JumpCloud): (1) `deploy/macos/sentinel-pppc.mobileconfig` (Full Disk Access via PPPC, system extension allow-list and non-removable flag, network filter auto-approval, background item approval on macOS 13+, notification suppression), (2) the signed and notarized `.pkg` (MDM `InstallEnterpriseApplication`), (3) a configuration file or managed preference with the enrollment token and server URL (`/Library/Managed Preferences/com.sentinel.agent.plist`).

Notes:
* PPPC can grant Full Disk Access only from an MDM-delivered profile; a manually installed profile or the user dialog is the only alternative on unmanaged Macs.
* Without the background-items payload, macOS 13+ shows "Background Items Added" notifications for the LaunchDaemon.
* PPPC `Authorization: Allow` replaced the deprecated `Allowed` key; the `CodeRequirement` in the template must be replaced with the output of `codesign -d -r- <binary>`.
* Replace every `TEAMID` and bundle id placeholder, regenerate the UUIDs, and sign the profile if your MDM requires it.

## Notarization

1. Build universal binary: `cargo build --release --target aarch64-apple-darwin` and `--target x86_64-apple-darwin`, then `lipo -create -output sentinel ...`.
2. Assemble the bundle, embed the profile, sign with hardened runtime and timestamp (above).
3. Build the installer: `pkgbuild --root payload --identifier com.sentinel.agent --scripts scripts --install-location / sentinel.pkg`, `productbuild --sign "Developer ID Installer: ORG (TEAMID)" ...`.
4. `xcrun notarytool submit Sentinel.pkg --keychain-profile sentinel-notary --wait`, then `xcrun stapler staple Sentinel.pkg`.
5. Verify: `spctl -a -vv -t install Sentinel.pkg`, `codesign --verify --deep --strict --verbose=2 Sentinel.app`, `codesign -d --entitlements - Sentinel.app`.
Update binaries and rule bundles also carry Ed25519 signatures (contract section 6); notarization is Gatekeeper trust only.

## Build and test

```
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo test -p sensor-macos                                  # portable unit tests, any OS
cargo check -p sensor-macos --target aarch64-apple-darwin    # type check from Linux (no linking)
```

## Validation checklist (requires a Mac with the entitlement or a SIP-disabled VM)

The ES layout declarations were written from the SDK headers without a Mac and have never run. Before trusting them:

1. Compare `ffi.rs` against `EndpointSecurity/ESMessage.h` / `ESTypes.h` of the SDK in use: field order of `es_process_t` and `es_message_t`, event type numbers (`ES_EVENT_TYPE_*`), `es_new_client_result_t` values. Add `const _: () = assert!(size_of::<es_process_t>() == N)` with N taken from a C `printf(sizeof)` on the same SDK.
2. Run the sensor as root with Full Disk Access, execute `/bin/echo hi`, check one launch event with correct pid, ppid, path, argv, start time.
3. Verify `cwd_of` (`PROC_PIDVNODEPATHINFO` layout: cdir path at offset 152) with a relative script path.
4. In prevent mode, block a test cdhash and confirm `exec` fails with a permission error and a `response_action` event appears; confirm ALLOW under CPU saturation (no ES client kill in `log stream --predicate 'subsystem == "com.apple.endpointsecurity"'`).
5. Isolation: confirm the control-plane connection survives `isolate_host`, everything else is cut, and `release_host` restores connectivity. pf anchor rules do not survive a reboot, so `sentinel` must persist an "isolated" flag and call `isolate_host` again at start.

### Standard mode checklist (needs a Mac, no entitlement)

6. Run as root with Full Disk Access and no ES entitlement: the log shows the fallback warning and a `sentinel.agent.mode` finding says `standard`.
7. `PROC_PIDFDSOCKETINFO` offsets: open a TCP connection with `nc example.com 80` and confirm one `network_activity` with the right remote ip/port. If not, dump the buffer and fix `parse::parse_socket_fdinfo` (`SOI` 24; `soi_protocol` +156, `soi_family` +160, `soi_kind` +232, `in_sockinfo` at +240).
8. Process accounting: `accton` succeeds, `/var/account/acct` grows, `ls` produces a record; check the layout autodetect and that `[acct]` launches are not duplicated for processes polling saw.
9. `PROC_PIDFDVNODEPATHINFO` (path at offset 176 of the 1200 byte buffer) for decoy attribution: `touch`-style test with `python3 -c "open('!_Passwords_Backup.docx','a')"` inside Documents.
10. `sfltool dumpbtm` output format varies by macOS version: compare `parse::parse_btm` against real output. Same for `profiles -C -o stdout-xml` and the `log stream` message texts for tccd, syspolicyd and XProtect.
11. Quarantine: download a file in Safari, run it, confirm `process.download_origin` data and the `browser_activity` event.
