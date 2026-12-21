import Foundation
import Network
import NetworkExtension

/// Transparent DNS proxy: logs every query (name, type, answers) with the asking process, answers
/// blocklisted names with NXDOMAIN and forwards everything else, unchanged, to the resolver the
/// flow was originally addressed to (the flow's remote endpoint). UDP only; DNS over TCP and DoH
/// are not handled (see README: coverage gaps). UNVERIFIED on hardware.
final class DNSProxyProvider: NEDNSProxyProvider {
    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let udp = flow as? NEAppProxyUDPFlow else { return false }
        let pid = ProcInfo.pid(fromAuditToken: flow.metaData.sourceAppAuditToken)
        let path = ProcInfo.path(pid: pid)
        udp.open(withLocalEndpoint: nil) { [weak self] error in
            if error != nil { return }
            self?.pump(udp, pid: pid, path: path, upstreams: [:])
        }
        return true
    }

    /// Read datagrams from the app, forward each to its original destination, relay the answer.
    private func pump(_ flow: NEAppProxyUDPFlow, pid: Int32, path: String, upstreams: [String: NWConnection]) {
        flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self = self, error == nil, let datagrams = datagrams, let endpoints = endpoints, !datagrams.isEmpty else {
                flow.closeReadWithError(nil); flow.closeWriteWithError(nil)
                return
            }
            for (i, query) in datagrams.enumerated() {
                // The macOS 12 API hands out NetworkExtension endpoints; DNS resolvers are always host + port.
                guard let endpoint = endpoints[i] as? NWHostEndpoint else { continue }
                self.handleQuery(flow, query: query, endpoint: endpoint, pid: pid, path: path)
            }
            self.pump(flow, pid: pid, path: path, upstreams: upstreams)
        }
    }

    private func handleQuery(_ flow: NEAppProxyUDPFlow, query: Data, endpoint: NWHostEndpoint, pid: Int32, path: String) {
        let q = DNSPacket.parseQuestion(query)
        let name = q?.name ?? ""
        let blocked = Blocklist.shared.blocksHost(name)
        if blocked {
            AgentLink.shared.send(["t": "dns", "pid": Int(pid), "path": path, "q": name, "rtype": q?.typeName ?? "", "answers": [String](), "verdict": "block"])
            if let nx = DNSPacket.nxdomain(for: query) { flow.writeDatagrams([nx], sentBy: [endpoint]) { _ in } }
            return
        }
        guard let port = Network.NWEndpoint.Port(endpoint.port) else { return }
        let conn = NWConnection(host: Network.NWEndpoint.Host(endpoint.hostname), port: port, using: .udp)
        conn.stateUpdateHandler = { state in
            if case .ready = state {
                conn.send(content: query, completion: .contentProcessed { _ in })
                conn.receiveMessage { data, _, _, _ in
                    if let data = data {
                        let answers = DNSPacket.parseAnswers(data)
                        AgentLink.shared.send(["t": "dns", "pid": Int(pid), "path": path, "q": name, "rtype": q?.typeName ?? "", "answers": answers, "verdict": "allow"])
                        flow.writeDatagrams([data], sentBy: [endpoint]) { _ in }
                    }
                    conn.cancel()
                }
            } else if case .failed = state {
                conn.cancel()
            }
        }
        conn.start(queue: .global(qos: .userInitiated))
        // Hard timeout so that dead resolvers do not leak connections.
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) { conn.cancel() }
    }
}

/// Just enough DNS wire parsing: first question, A/AAAA/CNAME answers, NXDOMAIN synthesis.
enum DNSPacket {
    struct Question { let name: String; let type: UInt16; var typeName: String {
        switch type { case 1: return "A"; case 28: return "AAAA"; case 5: return "CNAME"; case 15: return "MX"; case 16: return "TXT"; case 12: return "PTR"; case 33: return "SRV"; case 65: return "HTTPS"; default: return String(type) }
    } }

    static func readName(_ d: [UInt8], _ start: Int) -> (String, Int)? {
        var labels: [String] = []
        var i = start
        var next = -1
        var hops = 0
        while i < d.count {
            let len = Int(d[i])
            if len == 0 { i += 1; break }
            if len & 0xC0 == 0xC0 {
                guard i + 1 < d.count else { return nil }
                if next < 0 { next = i + 2 }
                i = ((len & 0x3F) << 8) | Int(d[i + 1])
                hops += 1
                if hops > 16 { return nil }
                continue
            }
            guard i + 1 + len <= d.count else { return nil }
            labels.append(String(decoding: d[(i + 1)..<(i + 1 + len)], as: UTF8.self))
            i += 1 + len
        }
        return (labels.joined(separator: "."), next >= 0 ? next : i)
    }

    static func parseQuestion(_ data: Data) -> Question? {
        let d = [UInt8](data)
        guard d.count > 12, (UInt16(d[4]) << 8 | UInt16(d[5])) >= 1, let (name, end) = readName(d, 12), end + 4 <= d.count else { return nil }
        return Question(name: name, type: UInt16(d[end]) << 8 | UInt16(d[end + 1]))
    }

    static func parseAnswers(_ data: Data) -> [String] {
        let d = [UInt8](data)
        guard d.count > 12 else { return [] }
        let qd = Int(UInt16(d[4]) << 8 | UInt16(d[5]))
        let an = Int(UInt16(d[6]) << 8 | UInt16(d[7]))
        var i = 12
        for _ in 0..<qd { guard let (_, e) = readName(d, i) else { return [] }; i = e + 4 }
        var out: [String] = []
        for _ in 0..<min(an, 32) {
            guard let (_, e) = readName(d, i), e + 10 <= d.count else { break }
            let type = UInt16(d[e]) << 8 | UInt16(d[e + 1])
            let rdlen = Int(UInt16(d[e + 8]) << 8 | UInt16(d[e + 9]))
            let r = e + 10
            guard r + rdlen <= d.count else { break }
            if type == 1 && rdlen == 4 { out.append(d[r..<r + 4].map { String($0) }.joined(separator: ".")) }
            else if type == 28 && rdlen == 16 {
                out.append(stride(from: r, to: r + 16, by: 2).map { String(format: "%x", UInt16(d[$0]) << 8 | UInt16(d[$0 + 1])) }.joined(separator: ":"))
            } else if type == 5, let (cn, _) = readName(d, r) { out.append(cn) }
            i = r + rdlen
        }
        return out
    }

    static func nxdomain(for query: Data) -> Data? {
        var d = [UInt8](query)
        guard d.count > 12 else { return nil }
        d[2] |= 0x80                       // QR=1 (response), keep opcode and RD
        d[3] = 0x83                        // RA=1, RCODE=3 (NXDOMAIN)
        d[6] = 0; d[7] = 0; d[8] = 0; d[9] = 0; d[10] = 0; d[11] = 0
        return Data(d)
    }
}
