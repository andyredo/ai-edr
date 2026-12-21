import Foundation
import NetworkExtension

/// Socket-level flow visibility (TCP and UDP) with per-flow process attribution, plus drop of
/// flows to blocklisted hosts or IPs. Only `handleNewFlow` is used: the verdict is decided from
/// the flow metadata (remote host / IP, process) before any payload moves, so no per-packet
/// work is done. Allowed flows are never inspected again.
final class FilterDataProvider: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        // All outbound socket flows; inbound listening sockets are not interesting for EDR here.
        let rule = NENetworkRule(remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0, protocol: .any, direction: .outbound)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: rule, action: .filterData)], defaultAction: .allow)
        apply(settings) { error in completionHandler(error) }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let sock = flow as? NEFilterSocketFlow else { return .allow() }
        let pid = ProcInfo.pid(fromAuditToken: flow.sourceAppAuditToken)
        var ip = ""
        var port = 0
        if let ep = sock.remoteEndpoint as? NWHostEndpoint {  // deprecated on macOS 15 but still populated
            ip = ep.hostname
            port = Int(ep.port) ?? 0
        }
        let host = sock.remoteHostname ?? ""
        let blocked = Blocklist.shared.blocksHost(host) || Blocklist.shared.blocksIP(ip)
        let proto: String
        switch sock.socketProtocol {
        case 6: proto = "tcp"
        case 17: proto = "udp"
        default: proto = String(sock.socketProtocol)
        }
        AgentLink.shared.send([
            "t": "flow",
            "pid": Int(pid),
            "path": ProcInfo.path(pid: pid),
            "signing_id": ProcInfo.signingID(fromAuditToken: flow.sourceAppAuditToken),
            "proto": proto,
            "dir": flow.direction == .inbound ? "in" : "out",
            "dst_ip": ip,
            "dst_port": port,
            "host": host,
            "verdict": blocked ? "block" : "allow",
        ])
        return blocked ? .drop() : .allow()
    }
}
