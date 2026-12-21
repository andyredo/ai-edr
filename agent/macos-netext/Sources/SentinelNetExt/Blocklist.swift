import Foundation

/// Domains and IP literals pushed by the agent (`{"t":"blocklist","version":N,"domains":[],"ips":[]}`).
/// Domain entries match the name itself and any subdomain. Thread safe.
final class Blocklist {
    static let shared = Blocklist()
    private let lock = NSLock()
    private var domains = Set<String>()
    private var ips = Set<String>()
    private(set) var version = 0

    func update(version: Int, domains: [String], ips: [String]) {
        lock.lock(); defer { lock.unlock() }
        self.version = version
        self.domains = Set(domains.map { $0.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) })
        self.ips = Set(ips)
    }

    func blocksHost(_ host: String?) -> Bool {
        guard var h = host?.lowercased(), !h.isEmpty else { return false }
        if h.hasSuffix(".") { h.removeLast() }
        lock.lock(); defer { lock.unlock() }
        if domains.isEmpty { return false }
        var candidate = Substring(h)
        while true {
            if domains.contains(String(candidate)) { return true }
            guard let dot = candidate.firstIndex(of: ".") else { return false }
            candidate = candidate[candidate.index(after: dot)...]
        }
    }

    func blocksIP(_ ip: String?) -> Bool {
        guard let ip = ip, !ip.isEmpty else { return false }
        lock.lock(); defer { lock.unlock() }
        return ips.contains(ip)
    }
}
