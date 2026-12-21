# Detection rules

```
rules/sigma/{windows,linux,macos,browser,script}/*.yml   34 Sigma-subset rules
rules/yara/*.yar                                         5 files, 6 YARA rules
rules/tools/validate.py                                  linter
```

## Sigma subset (summary of docs/CONTRACTS.md section 4)

- Top level: `title`, `id` (UUID), `status`, `description`, `level` (informational|low|medium|high|critical -> severity 0-4), `tags` (`attack.tXXXX[.YYY]`), `logsource`, `detection`.
- `logsource.category`: `process_creation | file_event | network_connection | dns_query | registry_set | script | browser`; `product`: `linux | windows | macos` (optional; omit for cross-platform).
- `detection`: named selections plus `condition`. A selection is a map of `field|modifier|modifier: value-or-list`. Lists are OR. Multiple keys in one selection are AND.
- Modifiers: `contains startswith endswith re all cased exists gt lt`. Matching is case-insensitive unless `cased`. `all` turns a list into AND.
- Condition grammar: `and or not ( )`, `1 of sel*`, `all of sel*`, `1 of them`, `all of them`.
- Field aliases: `Image CommandLine ParentImage ParentCommandLine User TargetFilename DestinationIp DestinationPort DestinationHostname QueryName ScriptBlockText TargetObject Hashes sha256`, or any dotted path into the event JSON (`process.cmd_line`, `browser.permissions`, `activity`, `file.path`).
- Extension `response: {action: kill_process|quarantine_file|block_network, min_mode: prevent}`. Only acted on when policy mode is `prevent`. Only used on high-confidence rules (encoded/download-cradle PowerShell, Office spawning shell, LOLBin remote execution, LSASS dump, shadow copy deletion, reverse shells, osascript password prompt, AMSI bypass).
- Windows path separators: single-quoted YAML scalars are literal, so `'\powershell.exe'` is a plain backslash. Rules use `endswith '\x.exe'` style to anchor on the image name. `\\\\` in `rundll32` rule means a UNC prefix as written literally (four backslashes); adjust to engine semantics if the engine treats backslash as escape in non-regex modifiers.

Notes on engine semantics the rules assume: for a list on a dotted field that is itself an array (`browser.permissions`), the selection matches if any array element matches any list value. Rules for `browser` category use `activity` (event field) to distinguish install vs download events.

Rule IDs are UUIDv5 over the title, so they are stable.

## YARA

Plain YARA 4.x, no external modules, so any scanner that embeds libyara or `yara-x` can load them. Each rule has `meta.severity` and `meta.mitre`. Size limits are set in conditions to keep scans cheap. UPX packing is `low` severity by design (legitimate software is sometimes packed); correlate with path and signer.

## Testing

1. Lint: `python3 -I rules/tools/validate.py` (needs `pyyaml`; `yara-python` optional for compiling YARA). Checks required fields, duplicate IDs, unknown modifiers, condition references, ATT&CK tags, `response` actions.
2. Engine tests (agent, `edr-core`): feed fixture events (NDJSON, one per rule, one positive and one benign negative) through the Sigma engine and assert on `rule_id`. Suggested layout: `rules/tests/<rule-file>.positive.json` / `.negative.json`.
3. YARA: `yara -r rules/yara/ <sample dir>`; for negative testing run against a clean OS install's `System32`, `/usr/bin`, `/Applications` and track false positives. Benign test strings can be placed in a text file wrapped with an MZ or ELF header to exercise the conditions without real malware.
4. Replay: use `server/` ingest with recorded telemetry from a lab host and review `detection_finding` volume per rule per day; tune or add exclusions before enabling `response:` in prevent mode.
5. Safe simulation on a lab VM only: e.g. `powershell -enc <base64 of 'echo hi'>`, `certutil -urlcache -f http://127.0.0.1/x x`, `xattr -c file`, `bash -c 'echo > /dev/tcp/127.0.0.1/9'`.
