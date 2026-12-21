# Sentinel macOS network sensor (system extension)

Scaffold for per-process network and DNS visibility with a drop capability. It works with both sensor
modes (full ES and standard) and replaces the polling socket scan in standard mode while connected.

**Status: compiles (Swift 6.4, macOS 27.3 SDK), never signed, activated or run.** API usage follows Apple's
documented NetworkExtension and SystemExtensions interfaces, but expect compile fixes and behavioural
verification on a Mac before relying on it. The agent side (`crates/sensor-macos/src/netext.rs`) is type-checked.

## Design

```
 apps -> sockets/DNS
          |  NEFilterDataProvider (all outbound socket flows)      -> handleNewFlow: verdict from blocklist, report flow
          |  NEDNSProxyProvider   (UDP DNS flows, transparent)     -> parse question, NXDOMAIN if blocked, else forward + report
 SentinelNetExt.systemextension (root)
          |  NDJSON over unix socket /var/run/sentinel/netext.sock  (extension = client, agent = server, peer uid must be 0)
 sentinel daemon (MacSensor / NetExtHub)  -> network_activity, dns_activity events; pushes the blocklist back
```

* One system extension binary hosts both providers (`NEProviderClasses` in Info.plist).
* `Sentinel.app` (container, `SentinelHost`) exists only because a system extension can be activated solely by the
  app that embeds it: `SentinelHost --activate` submits the `OSSystemExtensionRequest`. `--configure` also enables
  the filter and DNS proxy through `NEFilterManager` / `NEDNSProxyManager` (shows prompts unless MDM profiles do it).
* The filter decides at `handleNewFlow` from metadata only (remote host name or IP, process): no payload inspection,
  so the data path cost is one set lookup and one non-blocking socket write per new flow.
* Process attribution: pid from the flow's `sourceAppAuditToken` (audit_token_t word 5, byte offset 20), path via
  `proc_pidpath`, signing id from `sourceAppSigningIdentifier`.
* The agent keeps the latest blocklist and replays it on every (re)connect. Records are dropped while disconnected.

### Wire protocol (NDJSON, one object per line)

| Direction | Record |
|---|---|
| extension to agent | `{"t":"flow","pid":1,"path":"/usr/bin/curl","signing_id":"com.apple.curl","proto":"tcp","dir":"out","dst_ip":"1.2.3.4","dst_port":443,"host":"example.com","verdict":"allow"}` |
| extension to agent | `{"t":"dns","pid":1,"path":"...","q":"example.com","rtype":"A","answers":["93.184.216.34"],"verdict":"allow"}` |
| agent to extension | `{"t":"blocklist","version":3,"domains":["evil.example"],"ips":["203.0.113.9"]}` (domains match subdomains) |

The agent maps `flow` to `network_activity` (`connect`, or `block` when `verdict` is `block`) and `dns` to
`dns_activity` `query` (severity 2 when blocked). Update the lists from the rule bundle IOC section with
`MacSensor::set_net_blocklist(domains, ips)`.

## Entitlements and approvals

Per the coordinator's brief the two Network Extension values below are not review-gated (any paid developer
account can enable them on an App ID). **Verify this in your Apple Developer account before committing to the
plan**; if either needs Apple approval this component moves to the same footing as the Endpoint Security entitlement.

| Where | Entitlement |
|---|---|
| extension and app | `com.apple.developer.networking.networkextension` = `content-filter-provider-systemextension`, `dns-proxy-systemextension` |
| app | `com.apple.developer.system-extension.install` = true |
| both | `com.apple.security.application-groups` = `TEAMID.com.sentinel.agent` (the `NEMachServiceName` must live in this group) |

Do **not** enable App Sandbox on the extension: it must reach `/var/run/sentinel/netext.sock`. If you sandbox it
later, replace the unix socket with an XPC mach service in the shared app group.

Both bundles need Developer ID provisioning profiles that include these capabilities (embedded as
`embedded.provisionprofile`), hardened runtime, and notarization. `build.sh` does the assembly and signing:

```
TEAM_ID=ABCDE12345 SIGN_ID="Developer ID Application: Example Corp (ABCDE12345)" \
APP_PROFILE=App.provisionprofile EXT_PROFILE=Ext.provisionprofile NOTARY_PROFILE=notary ./build.sh 0.1.0
```

## MDM payloads (silent install)

All three are in `deploy/macos/sentinel-pppc.mobileconfig`:

1. `com.apple.system-extension-policy`: allow team id and `com.sentinel.agent.networkextension`, type `NetworkExtension`
   (optionally non-removable). Without it macOS asks the user to approve in System Settings.
2. `com.apple.webcontent-filter`: `FilterType` `Plugin`, `FilterGrade` `firewall`, `FilterSockets` true,
   `PluginBundleID` = the container app (`com.sentinel.agent`), `FilterDataProviderBundleIdentifier` = the extension.
   This auto-approves the "allow network content" prompt.
3. `com.apple.dnsProxy.managed`: container app id and provider bundle id. Key names should be checked against the
   current Apple profile reference.

Then deploy `Sentinel.app` to `/Applications` and run `/Applications/Sentinel.app/Contents/MacOS/SentinelHost --activate`
once from a root script (the sensor package postinstall is a good place).

## Known gaps

* UDP DNS only. DNS over TCP, DoH, DoT and mDNS are not proxied; a content-filter flow still reports the connection
  to the DoH server by host name. TCP DNS flows are declined (`handleNewFlow` returns false): verify what macOS
  does with declined flows on your target versions.
* Only one DNS proxy can be active system-wide; test alongside VPN and zero-trust clients (Zscaler, WARP, Tailscale).
* `NWHostEndpoint` (used for the remote address) is deprecated on macOS 15 in favour of `remoteFlowEndpoint`.
* Flows from other system extensions and some system daemons may bypass content filters.
* Blocked flows are dropped silently; there is no user notification.
