import Foundation
import Darwin
import Security

/// NDJSON link to the Sentinel agent over a root-only unix socket (the agent verifies the peer
/// is uid 0 with getpeereid). Extension -> agent: flow and dns records. Agent -> extension:
/// blocklist updates. Reconnects forever; records are dropped while disconnected (telemetry is
/// best effort, the blocklist is replayed by the agent on every connect).
final class AgentLink {
    static let shared = AgentLink()
    static let socketPath = "/var/run/sentinel/netext.sock"

    private let q = DispatchQueue(label: "com.sentinel.netext.link")
    private var fd: Int32 = -1

    func start() {
        Thread.detachNewThread { [self] in
            var delay: UInt32 = 1
            while true {
                if connectOnce() { delay = 1 }
                sleep(delay)
                delay = min(delay * 2, 30)
            }
        }
    }

    private func connectOnce() -> Bool {
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        if s < 0 { return false }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let path = AgentLink.socketPath
        withUnsafeMutablePointer(to: &addr.sun_path) {
            $0.withMemoryRebound(to: CChar.self, capacity: 104) { p in _ = strlcpy(p, path, 104) }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        if rc != 0 { close(s); return false }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        q.sync { fd = s }
        readLoop(s)
        q.sync { if fd == s { fd = -1 } }
        close(s)
        return true
    }

    private func readLoop(_ s: Int32) {
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        var pending = Data()
        while true {
            let n = read(s, &buf, buf.count)
            if n <= 0 { return }
            pending.append(buf, count: n)
            while let nl = pending.firstIndex(of: 0x0a) {
                let line = pending.subdata(in: pending.startIndex..<nl)
                pending.removeSubrange(pending.startIndex...nl)
                handle(line)
            }
            if pending.count > 1 << 20 { return }
        }
    }

    private func handle(_ line: Data) {
        guard let o = try? JSONSerialization.jsonObject(with: line) as? [String: Any], (o["t"] as? String) == "blocklist" else { return }
        Blocklist.shared.update(version: o["version"] as? Int ?? 0, domains: o["domains"] as? [String] ?? [], ips: o["ips"] as? [String] ?? [])
    }

    /// Fire and forget. Never blocks the flow path for long: the send happens on a private queue.
    func send(_ obj: [String: Any]) {
        q.async { [self] in
            guard fd >= 0, var data = try? JSONSerialization.data(withJSONObject: obj) else { return }
            data.append(0x0a)
            let ok = data.withUnsafeBytes { write(fd, $0.baseAddress, data.count) } == data.count
            if !ok { close(fd); fd = -1 }
        }
    }
}

/// Process attribution helpers shared by both providers.
enum ProcInfo {
    /// `audit_token_t` is 8 x UInt32: [auid, euid, egid, ruid, rgid, pid, asid, pidversion].
    static func pid(fromAuditToken data: Data?) -> Int32 {
        guard let d = data, d.count >= 32 else { return 0 }
        return d.withUnsafeBytes { Int32(bitPattern: $0.load(fromByteOffset: 20, as: UInt32.self)) }
    }

    static func path(pid: Int32) -> String {
        if pid <= 0 { return "" }
        var buf = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(cString: buf) : ""
    }

    private static let signingLock = NSLock()
    private static var signingCache: [Data: String] = [:]

    /// Code signing identifier of the running process behind an audit token ("" when unsigned or
    /// gone). NEFilterFlow has no such property on macOS. Cached per token (pid + pidversion).
    static func signingID(fromAuditToken data: Data?) -> String {
        guard let token = data, token.count >= 32 else { return "" }
        signingLock.lock()
        let hit = signingCache[token]
        signingLock.unlock()
        if let hit = hit { return hit }

        var id = ""
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        let attrs = [kSecGuestAttributeAudit: token] as CFDictionary
        if SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code = code,
           SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode = staticCode,
           SecCodeCopySigningInformation(staticCode, [], &info) == errSecSuccess {
            id = (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String ?? ""
        }
        signingLock.lock()
        if signingCache.count > 4096 { signingCache.removeAll() }
        signingCache[token] = id
        signingLock.unlock()
        return id
    }
}
