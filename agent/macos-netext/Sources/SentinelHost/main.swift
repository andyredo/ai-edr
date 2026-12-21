import Foundation
import NetworkExtension
import SystemExtensions

// Container app executable (Sentinel.app/Contents/MacOS/SentinelHost). A system extension can only
// be activated by an app that embeds it, so this exists solely to submit the activation request.
//
//   SentinelHost --activate     install/upgrade the extension (silent when MDM pre-approved it)
//   SentinelHost --configure    additionally enable the content filter and DNS proxy (prompts the
//                               user unless the com.apple.webcontent-filter / com.apple.dnsProxy.managed
//                               profile payloads are installed)
//   SentinelHost --deactivate   remove the extension (needs the same approval as activation)

let extensionID = "com.sentinel.agent.networkextension"
let args = Set(CommandLine.arguments.dropFirst())

final class Delegate: NSObject, OSSystemExtensionRequestDelegate {
    var configure = false
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        print("extension request finished: \(result.rawValue)")
        if configure { configureProviders() } else { exit(0) }
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        FileHandle.standardError.write(Data("extension request failed: \(error)\n".utf8))
        exit(1)
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        print("waiting for approval in System Settings > Privacy & Security (deploy the system-extension-policy profile to skip this)")
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties, withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }
}

func configureProviders() {
    let fm = NEFilterManager.shared()
    fm.loadFromPreferences { _ in
        let cfg = NEFilterProviderConfiguration()
        cfg.filterSockets = true
        cfg.filterPackets = false
        fm.providerConfiguration = cfg
        fm.localizedDescription = "Sentinel Network Sensor"
        fm.isEnabled = true
        fm.saveToPreferences { err in
            if let err = err { print("filter config error: \(err)") }
            let dm = NEDNSProxyManager.shared()
            dm.loadFromPreferences { _ in
                let p = NEDNSProxyProviderProtocol()
                p.providerBundleIdentifier = extensionID
                dm.providerProtocol = p
                dm.localizedDescription = "Sentinel DNS Sensor"
                dm.isEnabled = true
                dm.saveToPreferences { err in
                    if let err = err { print("dns proxy config error: \(err)") }
                    exit(0)
                }
            }
        }
    }
}

let delegate = Delegate()
delegate.configure = args.contains("--configure")
let req: OSSystemExtensionRequest
if args.contains("--deactivate") {
    req = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
} else if args.contains("--activate") || args.contains("--configure") {
    req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
} else {
    print("usage: SentinelHost --activate | --configure | --deactivate")
    exit(2)
}
req.delegate = delegate
OSSystemExtensionManager.shared.submitRequest(req)
RunLoop.main.run()
