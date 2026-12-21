# Sentinel Browser Sensor

Manifest V3 extension for Chrome, Edge and Firefox. It reports browser-level telemetry that is invisible to process/file sensors and sends it to the **local agent only**, through native messaging host `com.sentinel.browser`. It makes no network requests, loads no remote code, and has no content scripts or host permissions.

| Collected | API | Event |
|---|---|---|
| Top-frame navigations | `webNavigation.onCommitted` | `class: browser_activity, activity: navigate` |
| Completed/interrupted downloads (url, filename, mime, danger, referrer) | `downloads` | `activity: download` |
| Extension inventory (hourly) and install / uninstall / enable / disable | `management` | message `type: inventory`; events `activity: extension_install` with `browser.change` in `install|uninstall|enable|disable` |

Incognito/private windows are not observed (`"incognito": "not_allowed"`).

## Files

- `manifest.json` Chrome/Edge. `manifest.firefox.json` Firefox (event page, gecko id `sentinel-browser@sentinel.local`). Build a Firefox package by copying the sources and renaming `manifest.firefox.json` to `manifest.json`.
- `background.js` the whole extension (plain JS, no build step).
- `schema.json` managed storage schema for enterprise policy (Chromium `storage.managed_schema`).
- `native-host/` host manifests, wrapper scripts, Windows registry file. `policy/` example enterprise policies.

## Privacy controls (managed storage, `schema.json`)

| Key | Values | Effect |
|---|---|---|
| `enabled` | bool (default true) | master switch |
| `url_mode` | `full` \| `domain` (default) \| `hash` | `full`: complete URL. `domain`: `scheme://host` only (no path/query/fragment). `hash`: `url = "sha256:<hex of salt+URL>"`; `browser.domain` still carries the host name so domain reputation and first-seen-domain rules work |
| `hash_salt` | string | prepended before hashing |
| `report_navigation`, `report_downloads`, `report_extensions` | bool | per-collector switches |

Without any managed policy the extension runs with defaults (`domain`), which is the privacy-preserving choice. Policy changes apply live (`storage.onChanged`). Download `file.path` is the local path and `download.referrer` follows `url_mode`.

## Wire protocol (extension <-> agent)

Chrome framing: each message is a 4-byte unsigned length in **native byte order** followed by that many bytes of UTF-8 JSON. Max message from the browser to the host is 64 MiB (host to browser: 1 MiB). The browser starts the host process when the extension calls `connectNative`, and closes stdin when the port closes. The extension reconnects with exponential backoff (1s to 60s) and buffers up to 500 events while disconnected (oldest dropped).

Extension to agent:

```json
{"type":"hello","v":1,"browser":"chrome|edge|firefox","browser_version":"126.0","ext_version":"0.1.0","ext_id":"..."}
{"type":"event","v":1,"event":{
  "time":"RFC3339 ms","class":"browser_activity","activity":"navigate|download|extension_install","severity":0,
  "browser":{"browser":"chrome","url":"https://example.com","domain":"example.com","tab_id":12,
             "extension_id":"","extension_name":"","permissions":[],"version":"","enabled":true,"install_type":"","change":""},
  "file":{"path":"/home/u/Downloads/a.exe","size":1234},
  "download":{"id":3,"mime":"application/x-msdownload","danger":"safe","state":"complete","referrer":"","referrer_domain":"","error":""},
  "navigation":{"transition_type":"typed","transition_qualifiers":[]}}}
{"type":"inventory","v":1,"time":"...","browser":"chrome","extensions":[{"extension_id":"","extension_name":"","permissions":[],"version":"","enabled":true,"install_type":"normal","may_disable":true}]}
{"type":"pong","v":1}
```

Agent to extension (optional): `{"type":"ping"}`, `{"type":"inventory_request"}`. Unknown types are ignored on both sides.

The `browser`, `file`, `navigation`, `download` keys follow contract section 2 where defined (`browser`, `file`); `navigation` and `download` plus `browser.version/enabled/install_type/change` are additive extras (agent should pass them through unmodified). Open contract item: `activity` has no `uninstall`; the extension reuses `extension_install` with `browser.change = "uninstall"`.

### Agent engineer: implementing `native-host`

`sentinel native-host` (subcommand of the agent binary):

1. Read stdin frames in a loop (`u32` native endian length, then JSON). EOF means the browser closed the port: exit 0.
2. For `type:"event"`, take `.event`, fill common fields (`id`, `agent_id`, `hostname`, `os`), fill `process` and `actor.process` with the browser process (parent PID of the host process) and the user, then enqueue into the same disk-backed queue as the sensors. Because the host is a separate short-lived process, either (a) forward frames over the agent's local IPC socket (preferred: unix socket `/run/sentinel/browser.sock`, named pipe `\\.\pipe\sentinel-browser`, macOS `/var/run/sentinel/browser.sock`, mode 0666 but only accept frames, rate-limited, no commands accepted), or (b) write to a spool directory watched by the agent. Do **not** let the host process talk to the server directly.
3. Validate: cap `url` at 4096 bytes, reject non-UTF-8, rate-limit (for example 200 events/s). Treat every field as untrusted: an extension, or a page that compromised one, can send arbitrary data. Never execute anything based on content.
4. Optionally write replies (same framing) such as `{"type":"ping"}`.
5. Native messaging manifests cannot hold arguments, so the manifests point at wrapper scripts (`native-host/sentinel-native-host`, `.cmd`) that exec `sentinel native-host`. The agent may also detect host mode when `argv[1]` starts with `chrome-extension://` or `moz-extension://`. On Windows set stdin/stdout to binary mode.

The agent also needs to compute `file.sha256` for downloaded files lazily (not in the host).

## Install the host manifest

Replace `EXTENSION_ID` in the Chrome/Edge manifest with the real ID. To get a stable ID before publishing, generate a key pair, put the base64 public key in `manifest.json` as `"key"`, and derive the ID (first 128 bits of SHA-256 of the DER public key, hex mapped a-p). Firefox uses the fixed gecko id.

| OS | Chrome | Edge | Firefox |
|---|---|---|---|
| Windows (registry, default value = manifest path) | `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.sentinel.browser` | `HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.sentinel.browser` | `HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\com.sentinel.browser` |
| macOS | `/Library/Google/Chrome/NativeMessagingHosts/com.sentinel.browser.json` | `/Library/Microsoft/Edge/NativeMessagingHosts/com.sentinel.browser.json` | `/Library/Application Support/Mozilla/NativeMessagingHosts/com.sentinel.browser.json` |
| Linux | `/etc/opt/chrome/native-messaging-hosts/` (Chromium: `/etc/chromium/native-messaging-hosts/`) | `/etc/opt/edge/native-messaging-hosts/` | `/usr/lib/mozilla/native-messaging-hosts/` (or `/usr/lib64/...`) |

`native-host/install-windows.reg` has the Windows values. Manifest `path` must be absolute. Edge on Windows/macOS/Linux also reads the Chrome locations as a fallback.

## Silent deployment (enterprise policy)

Chrome: policy `ExtensionInstallForcelist` = `["<id>;<update_url>"]`. Windows: `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist` (REG_SZ values `1`, `2`, ...); managed config under `HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<id>\policy` (see `policy/chrome-managed.json` for the JSON equivalent). macOS: configuration profile (`com.google.Chrome` payload) or `/Library/Managed Preferences/com.google.Chrome.plist`. Linux: `/etc/opt/chrome/policies/managed/sentinel.json`.

Edge: same with `HKLM\SOFTWARE\Policies\Microsoft\Edge\...`, `/Library/Managed Preferences/com.microsoft.Edge.plist`, `/etc/opt/edge/policies/managed/`. Update URL for store-hosted: `https://edge.microsoft.com/extensionwebstorebase/v1/crx`. Self-hosted CRX updates need an update manifest XML and, on unmanaged Windows/macOS, Chrome only accepts off-store force-installs on managed (domain-joined/MDM-enrolled) devices.

Firefox: `distribution/policies.json` in the Firefox install dir (Windows `C:\Program Files\Mozilla Firefox\distribution\`, macOS `Firefox.app/Contents/Resources/distribution/`, Linux `/etc/firefox/policies/` or `/usr/lib/firefox/distribution/`), or GPO/ADMX, or macOS profile `org.mozilla.firefox`. See `policy/firefox-policies.json`. Firefox needs a signed XPI (Mozilla unlisted signing); `3rdparty.Extensions` supplies `storage.managed` values. Firefox does not use `managed_schema`.

Safari: not covered. Safari Web Extensions must be packaged inside a signed, notarized macOS app (Xcode "Safari Web Extension Converter"), cannot use the Chrome-style native messaging host manifests (they talk to their containing app via `nativeMessaging` / app extension), and users or an MDM Safari-extension management profile must enable them. Plan: phase 2 via the macOS Network Extension plus ES events, which cover Safari downloads and connections without an extension.

## Testing

`node --check background.js`; load unpacked at `chrome://extensions` (Developer mode) or `about:debugging` (Firefox, temporary add-on); run a mock host: a 20-line script that reads frames from stdin and prints them, referenced from a host manifest, to verify framing end to end.
