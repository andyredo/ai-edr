// swift-tools-version:5.7
// Scaffold: Xcode-free SwiftPM package for the Sentinel network sensor.
//
//   SentinelNetExt  system extension executable (NEFilterDataProvider + NEDNSProxyProvider)
//   SentinelHost    tiny container app executable that activates the extension and (optionally)
//                   configures the filter / DNS proxy when no MDM profile does it
//
// `build.sh` assembles and signs the bundles. SwiftPM alone only produces the two executables.
// UNVERIFIED: this scaffold has not been compiled (no Swift toolchain on the authoring machine).
import PackageDescription

let package = Package(
    name: "SentinelNetExt",
    platforms: [.macOS(.v12)],
    targets: [
        .executableTarget(
            name: "SentinelNetExt",
            path: "Sources/SentinelNetExt",
            linkerSettings: [.linkedFramework("NetworkExtension"), .linkedFramework("Network")]
        ),
        .executableTarget(
            name: "SentinelHost",
            path: "Sources/SentinelHost",
            linkerSettings: [.linkedFramework("SystemExtensions"), .linkedFramework("NetworkExtension")]
        ),
    ]
)
