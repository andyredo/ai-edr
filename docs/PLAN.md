# Sentinel EDR: architecture and delivery plan

Status: draft v1, 2026-12-21. Owner: Andy Roberts.

## 1. Goal

Build a lightweight, open, cross-platform endpoint detection and response (EDR) platform with:

- Silent agents for Windows, macOS and Linux that collect telemetry, run detections locally, and stop malicious activity.
- Logging, search and export to SIEMs and databases.
- Real-time detections with signed, staged rule and signature updates.
- Script following: track scripts and every process that a script starts.
- AI analysis: alert triage, script intent scoring ("sentiment"), and natural-language hunting.
- Browser coverage for Chrome, Edge, Firefox and (later) Safari.

Targets for the agent: under 1 % average CPU, under 60 MB RSS, under 15 MB binary, no kernel driver in phase 1.

## 2. What we learned from current systems

Full notes are in [research/](research/). The key points:

| System | Keep | Avoid |
|---|---|---|
| Velociraptor, osquery | Capability shipped as data (queries, rules), not code. CPU throttling. Differential results. | No prevention. |
| Elastic Defend | Open rules with ATT&CK tags and tests. BYOVD driver blocklist from YARA. | Kernel driver memory bugs (2025 advisory). Heavy Elasticsearch stack. |
| Wazuh | Light agent, broad OS support. | Script-based, blunt response. Heavy OpenSearch server. |
| Falco, Tetragon, Tracee | eBPF first on Linux. Declarative in-kernel enforcement. | Hard kernel version cliffs. |
| CrowdStrike, MDE, SentinelOne | eBPF user-mode sensors on Linux with a kernel denylist. Local behavioral scoring. Rollback. | Unstaged content pushes (CrowdStrike July 2024 outage). |
| Charlotte AI, Security Copilot, Purple AI | LLM for triage, summaries and NL hunting. Containment stays opt-in. | LLM in the blocking path. |
| Chrome Enterprise, Prisma Browser | Browser telemetry feeds the EDR and SIEM. | Full browser replacement is out of scope. |

Two 2026 facts change the design:

1. **Microsoft Windows Endpoint Security Platform (WESP) is generally available on Windows 11** (announced 2026-11-17). It gives user-mode filter and block APIs for file, process, registry and Object Manager. Major vendors adopt it from Q4 2026 to H1 2027. We target ETW now and WESP next, and do not build a kernel driver unless a gap requires it.
2. **YARA-X 1.x is stable and pure Rust.** Classic YARA is in maintenance mode. The agent embeds YARA-X.

## 3. Architecture

```
 Endpoint (silent service)                          Server (Go, single binary)
+-------------------------------------+            +----------------------------------+
| Sensors (per OS)                    |            | Ingest API (HTTPS, mTLS, zstd)   |
|  Linux: netlink proc, fanotify,     |  events    |  -> validation, rate limit       |
|         eBPF + BPF LSM (phase 2)    | ---------> |  -> server-side Sigma + correlate|
|  Windows: ETW, PowerShell 4104,     |            |  -> alerts (SQLite/Postgres)     |
|         AMSI, WFP; WESP (phase 2)   | <--------- |  -> telemetry (ClickHouse / file)|
|  macOS: Endpoint Security (AUTH +   |  commands, |  -> exporters (Splunk, Sentinel, |
|         NOTIFY), pf, NE (phase 2)   |  rules,    |     Kafka, syslog CEF, Elastic,  |
|  Browser: MV3 extension -> native   |  policy    |     S3, webhook, OCSF)           |
|         messaging host              |            | Rules service (signed bundles,   |
| Core (Rust, no async runtime)       |            |  staged rings)                   |
|  process table + script following   |            | AI service (triage, script       |
|  Sigma engine, IOC, YARA-X          |            |  intent, NL hunt; read-only)     |
|  response: kill, quarantine,        |            | Console (web) + REST + MCP       |
|   isolate                           |            +----------------------------------+
|  disk queue, uploader, signed rules |
+-------------------------------------+
```

Contracts between components are in [CONTRACTS.md](CONTRACTS.md).

### 3.1 Agent ("sentinel")

- **Language: Rust.** Memory safety for code that parses attacker data, small static binaries, and one codebase for three OSes. Threads and channels, no async runtime.
- **Silent operation:** systemd service, Windows service, or launchd daemon / System Extension. No UI, no tray icon, no user notifications. Logs go to a size-capped file.
- **Telemetry per OS:**

| Data | Linux | Windows | macOS |
|---|---|---|---|
| Process start, exit, fork | netlink proc connector, then eBPF tracepoints | ETW Kernel-Process | ES NOTIFY_EXEC / FORK / EXIT |
| File create, write, rename, delete | fanotify, then eBPF | ETW Kernel-File | ES NOTIFY_CREATE / WRITE / RENAME / UNLINK |
| Network connections | /proc/net poll, then eBPF cgroup hooks | ETW Kernel-Network | ES + Network Extension (phase 2) |
| DNS | eBPF (phase 2) | ETW DNS-Client | NE DNS proxy (phase 2) |
| Registry | n/a | ETW Kernel-Registry | n/a |
| Script content | argv + script file read | PowerShell 4104, AMSI provider | argv + script file read |
| Module load | eBPF mmap (phase 2) | ETW image load | ES NOTIFY_MMAP |

- **Prevention per OS:**

| Action | Linux | Windows | macOS |
|---|---|---|---|
| Block exec before it runs | BPF LSM `bprm_check_security`, else fanotify `FAN_OPEN_EXEC_PERM` | WESP (phase 2) | ES AUTH_EXEC |
| Kill process | SIGKILL | TerminateProcess | SIGKILL |
| Quarantine file | move to 0700 vault, chmod 000 | move to ACL-locked vault | move, chmod 000, xattr |
| Isolate host | nftables table with allow-list | WFP filters (netsh first) | pf anchor |

- **Script following:** the process table is keyed by a process GUID (hash of agent id, pid and start time) so PID reuse cannot confuse lineage. When an interpreter starts (PowerShell, cmd, wscript, cscript, mshta, bash, sh, zsh, python, node, osascript, perl, ruby, php), the agent records the script path, SHA-256 and a bounded excerpt. Every descendant inherits that script context, so a rule can match "curl started by a script that was downloaded from the browser". Phase 2 adds write-then-execute links and persistence links (cron, systemd, launchd, Run keys, scheduled tasks) back to the originating script.
- **Detection engine:** a Sigma subset compiled at load time (modifiers, aliases, full condition grammar). IOC sets for hashes, domains and IPs. YARA-X for files on write and on demand. Phase 3 adds an ONNX LightGBM file classifier trained on EMBER2024 as an extra signal, never as the only blocker.
- **Resource control:** bounded process table with LRU eviction, bounded disk queue that drops the oldest low-value telemetry first and never drops findings, per-rule evaluation cost budget, CPU throttling for scans.
- **Anti-tamper:** service restart policy, protected install directory, signed config and rules, server alert when an agent goes silent. Phase 2: Windows AM-PPL via ELAM, macOS System Extension (SIP protected), Linux BPF LSM rules that deny ptrace, kill and unlink against the agent.

### 3.2 Server

- **Language: Go**, single binary, standard-library HTTP. Fast to build, easy to deploy, strong ClickHouse and Kafka clients.
- **Transport:** HTTPS with TLS 1.3 and mTLS. Enrollment token is exchanged for a client certificate from an internal CA (agent sends a CSR). Bodies are zstd-compressed NDJSON. Phase 2 adds a gRPC stream for low-latency commands.
- **Storage:** ClickHouse for telemetry (daily partitions, 30 days hot, TTL to S3/Parquet for 90-365 days cold). SQLite for metadata in small installs, PostgreSQL for large ones. A file sink for development.
- **Detection:** agent findings become alerts directly. The server re-runs selected Sigma rules and runs correlation (burst of findings on one host, same hash on many hosts). Phase 2 adopts Sigma v2.1 correlation rules (event_count, value_count, temporal, temporal_ordered).
- **Response:** commands (kill, quarantine, isolate, release, collect file, live query, update rules) queue per agent and return on heartbeat. Every command is audited.

### 3.3 Logging and export

One mapping layer, many outputs. Each exporter has its own bounded queue, batching, retry with backoff and a dead-letter file, and filters by event class and minimum severity.

| Destination | Method | Format |
|---|---|---|
| Splunk | HEC | JSON |
| Microsoft Sentinel | Logs Ingestion API (DCE + DCR, Entra token) | JSON to custom table |
| Google SecOps | Ingestion API | UDM (phase 2) |
| Amazon Security Lake | S3 custom source | OCSF Parquet (phase 2) |
| Elastic, OpenSearch | `_bulk` | ECS-style JSON |
| Kafka | franz-go producer | JSON |
| QRadar, ArcSight, others | syslog over TLS | CEF / LEEF |
| Any | Signed webhook (HMAC-SHA256) | JSON |
| Data lake | S3-compatible object storage | NDJSON.gz, Parquet later |

Vector can run as an optional sidecar for long-tail destinations.

### 3.4 Signature and rule updates

- Rules live in git (`rules/`), with ATT&CK tags and test fixtures, and CI runs every rule against sample events.
- The server builds a bundle (Sigma, YARA, IOCs) and signs it with Ed25519. The agent pins the public key at install, rejects a bad signature, and rejects a lower version (rollback protection).
- **Staged rings** (lesson from CrowdStrike 2024): internal, canary 1 %, 10 %, 100 %. Promotion is automatic only if crash rate, CPU and false-positive rate stay inside limits. New rules start in audit mode (log only) before they may block.
- The agent keeps the last known good bundle and reverts after repeated crashes at start.
- Phase 3 moves to TUF (go-tuf v2) metadata with offline root keys and cosign-signed agent binaries.

### 3.5 AI analysis

| Feature | Input | Output |
|---|---|---|
| Alert triage | Alert, process lineage, related events | Verdict, confidence, summary, ATT&CK, recommended actions |
| Script intent ("sentiment") | Script excerpt or command line, after deterministic decoding | Malicious-intent score with reasons and deobfuscation notes |
| Natural-language hunting | Analyst question | A structured search filter (never raw SQL) |
| MCP server (phase 2) | Any MCP client | Read-only tools: search events, get alert, get process tree |

Rules for safe AI:

- A local heuristic scorer (entropy, base64 blobs, LOLBin flags, `-enc`, `IEX`, `curl | sh`) runs first and works without any model.
- Endpoint data is attacker-controlled. It goes into clearly delimited untrusted-data blocks, with size caps and control characters removed. Output must pass a strict JSON schema.
- The AI never triggers a response action by itself. It recommends; a human or an explicit policy executes.
- Providers: Anthropic API (default), any OpenAI-compatible endpoint for local models (Ollama, vLLM) when data must stay on premises, or none.
- Results are cached by content hash; every prompt and response is logged for audit.

### 3.6 Browser coverage

- A Manifest V3 extension for Chrome and Edge (force-installed by policy), plus a Firefox build. It reports navigation, downloads, and extension install, uninstall and permissions.
- It talks to the local agent through a native messaging host, so no data leaves the device except through the agent.
- Privacy: URL mode is `full`, `domain` or `hash`, set by managed policy.
- The agent also reads extension inventory from browser profile files, which needs no extension.
- Safari follows in phase 3 as a Safari Web Extension inside the signed macOS app.

## 4. Security of the platform itself

- mTLS everywhere, TLS 1.3 minimum, short-lived agent certificates with rotation and revocation.
- Signed rules, signed config, and signed agent binaries.
- Least privilege: the server never needs inbound access to endpoints; agents poll.
- The analyst console uses API keys in phase 1, then OIDC SSO with roles (viewer, analyst, responder, admin) and an audit log of every action.
- Rust in the agent, fuzz tests for all parsers (rules, bundles, native messaging).
- Host isolation always keeps the server reachable, so an isolated host can be released.

## 5. Delivery plan

| Phase | Weeks | Scope | Exit criteria |
|---|---|---|---|
| 0. Foundations | 1 | Contracts, repo, CI (build, test, lint for Rust and Go), rule test harness | CI green on three OSes |
| 1. MVP vertical slice | 2-6 | Linux agent (netlink, fanotify, /proc), Windows agent (ETW, PowerShell 4104), macOS agent (ES), Sigma engine, script following, kill and quarantine, server ingest, SQLite + file sink + ClickHouse, Splunk / syslog / webhook / Kafka export, console, AI triage | Detect and kill a reverse shell, an encoded PowerShell cradle and an osascript credential prompt on lab hosts; events visible in Splunk |
| 2. Prevention and depth | 7-12 | eBPF sensor (aya) + BPF LSM blocking, macOS AUTH_EXEC blocking, WESP integration, host isolation on all OSes, YARA-X, Sentinel and Elastic exporters, gRPC command stream, staged rings, browser extension GA, MCP server | Block before execution on all three OSes; 1 % canary ring works with auto-halt |
| 3. Scale and hardening | 13-20 | Sigma correlation rules, TUF updates, PostgreSQL, ClickHouse cluster + S3 tiering, OCSF Parquet for Security Lake, Google SecOps, OIDC + RBAC, AM-PPL / System Extension anti-tamper, ONNX file classifier, Safari | 10k-agent load test; third-party penetration test |
| 4. Operations | ongoing | Rule content team process, detection coverage dashboard (ATT&CK), packaging (MSI, pkg, deb, rpm), MDM templates | Documented release and rollback runbooks |

## 6. Long-lead items (start now)

1. **Apple Endpoint Security entitlement** (`com.apple.developer.endpoint-security.client`) for Developer ID distribution. Approval takes months. Without it the macOS agent runs only on test machines with SIP changes.
2. **Apple Developer ID and notarization**, plus Network Extension entitlements for phase 2.
3. **Windows code signing certificate** (Authenticode). Decide by phase 2 whether a kernel driver is needed at all; if yes, start EV certificate, attestation signing, minifilter altitude, and ELAM (for AM-PPL and Threat-Intelligence ETW).
4. **WESP developer access and API documentation** from Microsoft.
5. **Lab:** one VM per supported OS version (Windows 10, 11, Server 2022/2025; macOS 14-26; Ubuntu 20.04-24.04, RHEL 8-9, Debian 12, Amazon Linux 2023).

## 7. Supported platforms (phase 1)

- Linux: kernel 4.18+ (degraded: netlink and /proc), 5.8+ with BTF for eBPF, 5.7+ with `bpf` in the LSM list for blocking.
- Windows: 10 22H2, 11, Server 2019+. x64 first, ARM64 in phase 2.
- macOS: 13 and later, Apple silicon and Intel.

## 8. Risks

| Risk | Mitigation |
|---|---|
| Apple entitlement delay | Apply now; develop on SIP-disabled test Macs |
| WESP API immaturity or Windows 10 gap | ETW path stays first-class; driver is an option, not a plan |
| eBPF kernel incompatibilities | Runtime feature detection, kernel denylist, netlink fallback |
| Bad rule or update causes outage | Rust user-mode parsing, staged rings, audit mode, last-known-good revert |
| Alert fatigue | ATT&CK-mapped rules with tests, correlation, AI triage, per-rule false-positive tracking |
| Prompt injection through endpoint data | Delimited untrusted data, schema-validated output, no AI-driven actions |
| Telemetry cost at scale | Agent-side filtering and exclusions, ClickHouse compression, tiered retention |

## 9. Open decisions

1. License: Apache-2.0 for everything is recommended (avoids the open-core friction seen with Fleet and Elastic).
2. Product name: "Sentinel" is a placeholder and collides with Microsoft Sentinel. Pick a name before public release.
3. Cloud-hosted service, self-hosted only, or both.
