import Foundation

/// Optional approval guardrails. Nil allows any valid request; an empty list allows none.
public enum RequestedAccess {
    public static func validate(account: String, principal: String, sources: String,
                                allowedAccounts: [String]? = nil, allowedSourceCIDRs: [String]? = nil) throws {
        let userBytes = Array(account.utf8)
        guard !userBytes.isEmpty, userBytes.count <= 32,
              userBytes[0] != 45, userBytes.allSatisfy({ (97...122).contains($0) || (65...90).contains($0) || (48...57).contains($0) || [45, 95, 46].contains($0) }),
              !principal.isEmpty, principal.utf8.count <= 256,
              principal.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || ":@._-".unicodeScalars.contains($0) }) else {
            throw CertificateError.invalidInput
        }
        if let allowedAccounts, !allowedAccounts.contains(account) { throw CertificateError.invalidInput }
        let requested = try parseSources(sources)
        if let allowedSourceCIDRs {
            let allowed = try allowedSourceCIDRs.map { try CIDR($0) }
            guard requested.allSatisfy({ request in allowed.contains { $0.contains(request) } }) else {
                throw CertificateError.invalidInput
            }
        }
    }
    public static func validSources(_ sources: String) -> Bool { (try? parseSources(sources)) != nil }
    private static func parseSources(_ sources: String) throws -> [CIDR] {
        let parts = sources.split(separator: ",", omittingEmptySubsequences: false)
        guard !parts.isEmpty, parts.count <= 32 else { throw CertificateError.invalidInput }
        return try parts.map { try CIDR(String($0)) }
    }
    private struct CIDR {
        let network: UInt32
        let prefix: Int
        init(_ text: String) throws {
            let parts = text.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, let prefix = Int(parts[1]), String(prefix) == parts[1], (0...32).contains(prefix) else {
                throw CertificateError.invalidInput
            }
            let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
            guard octets.count == 4 else { throw CertificateError.invalidInput }
            var address: UInt32 = 0
            for octet in octets {
                guard let byte = UInt8(octet), String(byte) == octet else { throw CertificateError.invalidInput }
                address = (address << 8) | UInt32(byte)
            }
            let mask = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
            guard address & mask == address else { throw CertificateError.invalidInput }
            self.network = address; self.prefix = prefix
        }
        func contains(_ other: CIDR) -> Bool {
            let mask = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
            return other.prefix >= prefix && other.network & mask == network
        }
    }
}
