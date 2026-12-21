# Windows sensor (`agent/crates/sensor-windows`)

## What it does

`WindowsSensor` opens one real-time ETW session (`SentinelEtw`, user mode, via the `ferrisetw` crate) and enables:

| Provider | Events used | Emitted as |
|---|---|---|
| Microsoft-Windows-Kernel-Process | 1 ProcessStart, 2 ProcessStop, 5 ImageLoad | `process_activity` launch/terminate, `module_activity` load (non-system paths only) |
| Microsoft-Windows-Kernel-File | 12 Create (tracking only), 16 Write, 26 DeletePath, 27 RenamePath, 30 CreateNewFile | `file_activity` create/modify/delete/rename, filtered to executable/script extensions and persistence/temp directories (`filter::file_interesting`) |
| Microsoft-Windows-Kernel-Network | 12/28 TCP connect, 15/31 TCP accept, 42/58 UDP send | `network_activity` connect/accept (UDP deduplicated per pid/ip/port; DNS port 53 skipped) |
| Microsoft-Windows-DNS-Client | 3008 query completed | `dns_activity` query with answers |
| Microsoft-Windows-Kernel-Registry | 5 SetValueKey | `registry_activity` set, only Run/RunOnce, IFEO, Winlogon, AppInit, services ImagePath/ServiceDll, LSA, Defender exclusions and similar (`filter::registry_interesting`) |
| Microsoft-Windows-PowerShell | 4104 ScriptBlock | `script_activity` execute with `process.script` (interpreter, path, sha256 of the full text, first `excerpt_bytes` of text); multi-part blocks are reassembled |

`process.cmd_line`, `user`, `start_time` and the image path are read from the live process (`NtQueryInformationProcess(ProcessCommandLineInformation)`, token, `QueryFullProcessImageNameW`, `GetProcessTimes`) when a process starts, because the Kernel-Process start event does not carry a command line. Very short-lived processes can exit before the lookup; the event is still emitted with the NT image name from the ETW payload and an empty command line. The sensor keeps a small bounded pid cache (seeded from a Toolhelp snapshot at start) only so PID-only events (file, network, DNS, registry, script) can carry path/user/command line for processes the core has not seen.

The sensor emits raw events: it does not set `uid`, `parent_uid`, `lineage` or `actor` (except the parent process on launch/terminate). `edr-core`'s `ProcessTable` assigns the contract section 5 uid from `start_time`, builds lineage and stamps `actor`. `WindowsSensorConfig.agent_id` is therefore optional and normally left empty.

Events are built as contract JSON and converted with `serde_json::from_value::<edr_core::event::Event>` in one place (`common::to_event`), so the crate only depends on `Event` being serde-compatible with contract section 2.

`WindowsResponder`:

* `kill_process`: `TerminateProcess` (refuses pid <= 4 and the agent itself).
* `quarantine_file`: moves to the vault (default `%ProgramData%\Sentinel\Quarantine`) as `<utc>_<sha16>.quarantine` plus a `.json` sidecar (original path, sha256). The vault is created with `icacls /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F` (SYSTEM and Administrators only, locale independent). Files in use must be released by killing the owner first.
* `isolate_host`: resolves the allow-list (`host:port`) first, exports the current firewall policy to `%ProgramData%\Sentinel\firewall-pre-isolation.wfw`, adds `Sentinel Isolation Allow N` rules (in and out, TCP, to the resolved addresses/ports) and a DHCP rule, then sets all profiles to `blockinbound,blockoutbound`. Allow rules are added before the block so the control channel never drops. Refuses an empty allow-list. `release_host` deletes the rules and re-imports the backup (falls back to `blockinbound,allowoutbound`).

Known limitation of the netsh version: a domain GPO or a local administrator can change firewall policy back, and the allow rules are IP-based (a rotated server IP needs a re-isolate). See "WFP upgrade path".

## Why user-mode ETW first

Microsoft's Windows Resiliency Initiative (post July 2024 CrowdStrike outage) is moving security products out of kernel mode: new user-mode APIs and a "Windows endpoint security platform" are planned so AV/EDR vendors can run without kernel drivers, and driver compatibility requirements (safe deployment, Microsoft-gated updates) are tightening. A kernel driver crash blue-screens the box, needs WHQL attestation signing and an EV certificate, and is the hardest part of the product to ship and update. ETW is the supported telemetry channel, needs no driver, and covers process, image, file name, network, DNS, registry and PowerShell telemetry well enough for a detection-first v1. Trade-offs we accept for now:

* ETW is observe-only and asynchronous. Killing after the fact (`response:` rules) is possible, blocking before execution is not. Races: a fast malicious process can run for tens of milliseconds before we react.
* Events can be dropped under extreme load (ETW buffer overflows); the session uses default buffers; tune via `TraceProperties` if lost-event counters rise.
* Tamper resistance is weaker: an administrator can stop the ETW session or the service. Mitigated by service recovery options, a watchdog thread and session health heartbeats (to do in `sentinel`).

## What needs a kernel minifilter, ELAM and PPL later

* Pre-execution blocking and file-system prevention (deny open/exec of a hash, inline ransomware rollback): needs a file-system minifilter (and `PsSetCreateProcessNotifyRoutineEx` to veto process creation). Phase 3.
* Tamper protection of the agent process and service: needs the agent to run as a Protected Process Light (PPL) at the antimalware level. That requires an ELAM (Early Launch Antimalware) driver, signed by Microsoft (hardware dev center + the ELAM certificate), with the service's certificate hash embedded in the driver resources; the service is then started with `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`. Phase 3.
* Microsoft-Windows-Threat-Intelligence ETW provider (remote memory allocation/protection changes, APC injection, `NtReadVirtualMemory` on lsass, ...): the kernel only delivers it to consumers running as PPL with the Antimalware signer. Not available to a normal service; arrives with the ELAM/PPL work. Until then, injection is covered indirectly (image loads from unusual paths, process access via future driver callbacks).
* Process access/handle callbacks (`ObRegisterCallbacks`) for lsass credential-dump prevention also need the driver.

## AMSI provider plan

AMSI (`amsi.h`) lets security products inspect script content (PowerShell, VBScript/JScript, Office VBA macros, .NET `Assembly.Load`, WMI) after de-obfuscation, immediately before execution. The ETW 4104 events in v1 only cover PowerShell. The plan:

1. A small in-proc COM DLL `sentinel_amsi.dll` implementing `IAntimalwareProvider` (`Scan`, `CloseSession`, `DisplayName`), registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{CLSID}` plus `HKCR\CLSID`. It must be tiny and crash-proof, since it loads into every scanning process: no allocation heavy work, a bounded copy of the buffer, named-pipe handoff to the agent, a hard 50 ms timeout, and always return `AMSI_RESULT_NOT_DETECTED` in v1 (telemetry only).
2. The agent receives `{pid, app_name, content_name, session, buffer}` over `\\.\pipe\sentinel-amsi` (ACL: SYSTEM and Administrators write), produces `script_activity` events (interpreters: `powershell`, `wscript`, `cscript`, `vba` as `script.interpreter`), and runs the same Sigma `script` rules.
3. Phase 2b: return `AMSI_RESULT_DETECTED` when a `response:` rule matches in prevent mode (the script host then refuses to run the content). Because AMSI providers can be unregistered by an admin or bypassed with in-memory patching, treat AMSI as an additional signal, not the only one; the AMSI bypass strings rule watches for the common patches.
4. AMSI providers do not need to be signed by Microsoft, but the DLL should be Authenticode signed to avoid being blocked by WDAC/AppLocker.

Written in Rust as a `cdylib` crate (`agent/crates/amsi-provider`, not created yet) with the `windows` crate COM macros.

## Service install with sc.exe

Run elevated. The binary path argument has a space after `binPath=` by design (sc.exe quirk).

```bat
sc.exe create SentinelAgent binPath= "\"C:\Program Files\Sentinel\sentinel.exe\" service" start= auto obj= LocalSystem DisplayName= "Sentinel Endpoint Agent"
sc.exe description SentinelAgent "Sentinel EDR agent"
sc.exe config SentinelAgent depend= Winmgmt/EventLog
sc.exe failure SentinelAgent reset= 86400 actions= restart/5000/restart/5000/restart/60000
sc.exe failureflag SentinelAgent 1
sc.exe sdset SentinelAgent "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
sc.exe start SentinelAgent
```

The `sdset` above removes `Stop`/`Delete` rights from everyone except Administrators/SYSTEM (stop remains admin-only; non-admin users cannot stop it). Silent MSI deployment (Intune/SCCM/GPO): `msiexec /i sentinel.msi /qn ENROLL_TOKEN=... SERVER=https://edr.example.com`. Install the data directory `%ProgramData%\Sentinel` with the same restricted ACL as the quarantine vault, and the rule-signing public key at `%ProgramData%\Sentinel\rules.pub` (contract section 6). Uninstall protection: require an uninstall token (policy) before `sentinel uninstall` proceeds.

## Code signing

* Agent binaries and installer: Authenticode with an EV code-signing certificate (hardware token or cloud HSM such as Azure Trusted Signing), timestamped (`signtool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /a`). Needed for SmartScreen reputation, WDAC/AppLocker allow rules, and PPL later.
* Kernel components (phase 3): WHQL/attestation signing through the Windows Hardware Dev Center on top of the EV certificate; ELAM needs the separate Microsoft ELAM certificate flow.
* Update integrity is separate from Authenticode: agent updates and rule bundles carry Ed25519 signatures pinned at install time (contract section 6). The updater verifies both.
* Sign the AMSI provider DLL too.

## WFP upgrade path for isolation

Replace the netsh implementation with the Windows Filtering Platform (`windows` crate feature `Win32_NetworkManagement_WindowsFilteringPlatform`):

1. `FwpmEngineOpen0` with a session flagged `FWPM_SESSION_FLAG_DYNAMIC` (filters vanish if the agent dies: fail-open, safe default) or a persistent session with a boot-time provider for hard isolation.
2. `FwpmProviderAdd0` with provider "Sentinel", `FwpmSubLayerAdd0` with a high-weight sublayer.
3. Block filters (`FwpmFilterAdd0`, action `FWP_ACTION_BLOCK`, weight low) on `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6`; permit filters (higher weight, `FWP_ACTION_PERMIT`) for the resolved control-plane IPs/ports, loopback, DHCP, and optionally the agent's own `FWPM_CONDITION_ALE_APP_ID` (by `FwpmGetAppIdFromFileName0`), which survives server IP rotation.
4. Benefits over netsh: not overridden by GPO firewall settings, atomic transaction (`FwpmTransactionBegin0`), app-id based allow rules, no console process spawn, tamper-evident via the provider key. Keep the netsh path as fallback.

## Build and test

```
rustup target add x86_64-pc-windows-msvc          # production target (needs MSVC build tools or cargo-xwin)
cargo test -p sensor-windows                      # runs the portable unit tests on any OS
cargo check -p sensor-windows --target x86_64-pc-windows-gnu   # type check from Linux
```

## Validation checklist (requires a Windows lab VM)

The Windows-specific code compiles but has never run. On a lab VM (elevated):

1. `wevtutil gp Microsoft-Windows-Kernel-Registry /ge /gm` and the same for Kernel-File, Kernel-Network, DNS-Client: confirm event ids and field names used in `etw.rs` (`KeyName` vs `RelativeName`, `FilePath` vs `FileName`, `PID`, `saddr/daddr`, `sport/dport`).
2. Confirm byte order of `sport/dport` (the code assumes network order and applies `from_be`) and that `daddr/saddr` parse as IPv4/IPv6.
3. Enable PowerShell Script Block Logging (`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging=1`); without it, only blocks the engine marks suspicious are logged at Warning level. Run `iex ('1+1')`, check a `script_activity` event arrives.
4. Check CPU at idle and under `robocopy` of 100k small files; adjust filters/keywords if the callback thread lags.
5. Isolation: from an RDP/management session confirm the control-plane connection survives `isolate_host` and everything else is cut; run `release_host` and compare `netsh advfirewall show allprofiles` before and after.
6. Kill, quarantine and ACL: `icacls %ProgramData%\Sentinel\Quarantine` should list only SYSTEM and Administrators.
