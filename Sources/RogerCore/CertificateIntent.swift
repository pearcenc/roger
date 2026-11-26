import Foundation

/// A validated SSH login name (PRO-004).
public struct SSHAccount: Sendable {
    public let value: String
    public init(_ value: String) throws {
        guard value.wholeMatch(of: /[a-z_][a-z0-9_-]{0,31}/) != nil else { throw WireError.invalid }
        self.value = value
    }
}

/// Canonical IPv4 networks in the exact order signed and put in a certificate.
/// Overlap is allowed. Input is never sorted, deduplicated, or repaired.
public struct SourceAddresses: Sendable {
    public let values: [String]
    public var joined: String { values.joined(separator: ",") }
    public init(_ values: [String]) throws {
        guard (1...32).contains(values.count) else { throw WireError.invalid }
        var previous: (UInt32, Int)?
        for value in values {
            let current = try Self.network(value)
            if let previous {
                guard current.0 > previous.0 || (current.0 == previous.0 && current.1 > previous.1)
                else { throw WireError.invalid }
            }
            previous = current
        }
        self.values = values
    }
    /// Count the union so overlaps and adjacent networks do not hide the scope.
    public var coveredAddressCount: UInt64 {
        var covered: UInt64 = 0
        var end: UInt64 = 0
        for value in values {
            guard let (address, bits) = try? Self.network(value) else { continue }
            let start = UInt64(address)
            let limit = start + (1 << (32 - bits))
            if limit > end { covered += limit - max(start, end); end = limit }
        }
        return covered
    }
    static func network(_ value: String) throws -> (UInt32, Int) {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let bits = decimal(parts[1]), bits <= 32 else { throw WireError.invalid }
        let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { throw WireError.invalid }
        var address: UInt32 = 0
        for octet in octets {
            guard let number = decimal(octet), number <= 255 else { throw WireError.invalid }
            address = (address << 8) | UInt32(number)
        }
        let mask = bits == 0 ? UInt32(0) : UInt32.max << (32 - bits)
        guard address & mask == address else { throw WireError.invalid }
        return (address, bits)
    }
    private static func decimal(_ text: Substring) -> Int? {
        guard !text.isEmpty, text.count == 1 || text.first != "0",
              text.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return Int(text)
    }
}

/// Unvalidated input, distinct from an accepted request. The leaf key contains
/// exactly the raw 32 public bytes; an SSH public-key blob is built locally.
public struct CertificateIntentFields: Codable, Sendable {
    public var requestId: String
    public var audience: String
    public var requesterId: String
    public var createdAt: UInt64
    public var expiresAt: UInt64
    public var reason: String
    public var leafKey: Data
    public var hostId: String
    public var account: String
    public var sourceAddresses: [String]
    public var durationSeconds: UInt32

    public init(requestId: String, audience: String, requesterId: String,
                createdAt: UInt64, expiresAt: UInt64, reason: String, leafKey: Data,
                hostId: String, account: String, sourceAddresses: [String], durationSeconds: UInt32) {
        self.requestId = requestId; self.audience = audience; self.requesterId = requesterId
        self.createdAt = createdAt; self.expiresAt = expiresAt; self.reason = reason
        self.leafKey = leafKey; self.hostId = hostId; self.account = account
        self.sourceAddresses = sourceAddresses
        self.durationSeconds = durationSeconds
    }
}

/// Canonical PRO-024 signing bytes after field validation. The caller still
/// checks clock skew, enrollment, the configured host kind, and authorization.
public struct CertificateIntent: Sendable {
    static let durationRange: ClosedRange<UInt32> = 300...21_600
    public let message: Data
    public init(_ fields: CertificateIntentFields) throws {
        guard fields.requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil,
              Self.identifier(fields.hostId), Self.identifier(fields.requesterId),
              Self.audience(fields.audience), fields.leafKey.count == 32,
              fields.expiresAt >= fields.createdAt,
              (30...300).contains(fields.expiresAt - fields.createdAt),
              Self.durationRange.contains(fields.durationSeconds),
              Self.reason(fields.reason) else { throw WireError.invalid }
        let account = try SSHAccount(fields.account)
        let sources = try SourceAddresses(fields.sourceAddresses)
        var key = SSHWireEncoder()
        try key.string("ssh-ed25519")
        try key.string(fields.leafKey)
        var wire = SSHWireEncoder()
        for value in ["roger.request-intent.v2", fields.requestId, fields.audience, fields.requesterId] {
            try wire.string(value)
        }
        wire.uint64(fields.createdAt)
        wire.uint64(fields.expiresAt)
        try wire.string(fields.reason)
        try wire.string(key.data)
        for value in [fields.hostId, account.value, sources.joined] { try wire.string(value) }
        wire.uint32(fields.durationSeconds)
        message = wire.data
    }
    static func reason(_ value: String) -> Bool {
        value.utf8.count <= 256 && value.unicodeScalars.allSatisfy {
            $0.properties.generalCategory != .control && $0.value != 0x2028 && $0.value != 0x2029
        }
    }
    static func identifier(_ value: String) -> Bool {
        value.wholeMatch(of: /[a-z0-9][a-z0-9._-]{0,62}/) != nil
    }
    static func audience(_ value: String) -> Bool {
        if value == "offline" { return true }
        guard let url = URLComponents(string: value), url.scheme == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.path.isEmpty, url.query == nil, url.fragment == nil,
              url.string == value else { return false }
        return true
    }
}
