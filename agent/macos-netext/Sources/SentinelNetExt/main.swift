import Foundation
import NetworkExtension

// Entry point of the system extension process. NEProvider.startSystemExtensionMode() instantiates
// the provider classes named under NetworkExtension/NEProviderClasses in Info.plist.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
AgentLink.shared.start()
dispatchMain()
