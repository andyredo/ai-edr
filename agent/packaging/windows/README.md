# Sentinel on Windows

Layout:

| Path | Purpose |
|---|---|
| `C:\Program Files\Sentinel\sentinel.exe` | agent binary (also the browser native-messaging host) |
| `%ProgramData%\Sentinel\config.json` | config |
| `%ProgramData%\Sentinel\rules.pub` | rule-signing public key (base64 of the 32-byte Ed25519 key) |
| `%ProgramData%\Sentinel\data\` | identity, queue, rules, quarantine, policy cache (SYSTEM + Administrators only) |
| `%ProgramData%\Sentinel\logs\` | size-capped rotating log |
| `%ProgramData%\Sentinel\spool\browser\` | browser host drop box (see below) |

## Install (elevated PowerShell)

```powershell
$dir = "$env:ProgramFiles\Sentinel"
New-Item -ItemType Directory -Force $dir, "$env:ProgramData\Sentinel" | Out-Null
Copy-Item .\sentinel.exe $dir
Copy-Item .\config.json, .\rules.pub "$env:ProgramData\Sentinel\"

# Lock down ProgramData\Sentinel: SYSTEM and Administrators only.
icacls "$env:ProgramData\Sentinel" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

# Browser spool: users may create files but not list or read others' files.
$spool = "$env:ProgramData\Sentinel\spool\browser"
New-Item -ItemType Directory -Force $spool | Out-Null
icacls $spool /grant "Users:(WD,AD,S)"

& "$dir\sentinel.exe" enroll --server https://edr.example.com:8443 --token <TOKEN>

sc.exe create Sentinel binPath= "\"$dir\sentinel.exe\" service" start= auto DisplayName= "Sentinel EDR Agent"
sc.exe description Sentinel "Sentinel endpoint detection and response agent"
# Restart on every failure (5 s), reset the failure counter daily.
sc.exe failure Sentinel reset= 86400 actions= restart/5000/restart/5000/restart/5000
sc.exe failureflag Sentinel 1
# Optional: protect against non-admin stop/config changes (default SDDL is already admin-only).
sc.exe start Sentinel
```

The service runs as LocalSystem with no console window. `sentinel run
--foreground` is for debugging in an elevated console.

## Uninstall

```powershell
sc.exe stop Sentinel; sc.exe delete Sentinel
# Release network isolation first if the host is isolated: `sentinel` re-applies
# isolation at start from data\isolation.json, so delete that file too.
```

## Browser extension host

Register the native-messaging host manifest (see `browser/README.md`) with
`"path": "C:\\Program Files\\Sentinel\\sentinel.exe"`; the browser starts it
as `sentinel.exe chrome-extension://...` which the binary detects and runs as
`native-host`. On Windows the host writes one frame per file into the spool
directory and the service polls it, because the host runs as the user and the
service as SYSTEM. Frames are size-capped (1 MiB), sanitized and rate-limited
by the agent; the spool ACL above only lets users add files.
