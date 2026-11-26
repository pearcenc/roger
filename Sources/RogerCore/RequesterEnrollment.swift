import Foundation

/// The requester identity reviewed and stored locally.
public struct RequesterIdentity: Codable, Sendable, Identifiable {
    public let id: String
    public let label: String
    public let publicKey: String

    init(id: String, label: String, publicKey: String) {
        self.id = id; self.label = label; self.publicKey = publicKey
    }

    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, ["id", "label", "publicKey"])
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decode(String.self, forKey: .id),
                  label: try c.decode(String.self, forKey: .label),
                  publicKey: try c.decode(String.self, forKey: .publicKey))
    }

    enum CodingKeys: String, CodingKey { case id, label, publicKey }
}

/// A broker-proposed identity is untrusted until an explicit local decision.
public struct RequesterEnrollment: Codable, Sendable, Identifiable, Equatable {
    public let v: Int
    public let id: String
    public let label: String
    public let publicKey: String
    public let fingerprint: String
    public let state: String
    public let expiresAt: UInt64
    public var identity: RequesterIdentity { .init(id: id, label: label, publicKey: publicKey) }
    public func validate() throws {
        let key = try SSHPublicKey(text: publicKey)
        guard v == 1, CertificateIntent.identifier(id), !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              label.utf8.count <= 256, key.algorithm == "ssh-ed25519", key.fingerprint == fingerprint,
              ["pending", "approved", "denied"].contains(state), expiresAt > 0 else { throw WireError.invalid }
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, ["v", "id", "label", "publicKey", "fingerprint", "state", "expiresAt"])
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v); id = try c.decode(String.self, forKey: .id)
        label = try c.decode(String.self, forKey: .label); publicKey = try c.decode(String.self, forKey: .publicKey)
        fingerprint = try c.decode(String.self, forKey: .fingerprint); state = try c.decode(String.self, forKey: .state)
        expiresAt = try c.decode(UInt64.self, forKey: .expiresAt)
        try validate()
    }
    enum CodingKeys: String, CodingKey { case v, id, label, publicKey, fingerprint, state, expiresAt }
}

public struct RequesterTrust: Codable, Sendable {
    public let origin: String
    public let enrollment: RequesterEnrollment
    public let decision: String
    public var acknowledged: Bool
    public var revoked: Bool?
    public var isActive: Bool { decision == "approved" && revoked != true }
    public init(origin: String, enrollment: RequesterEnrollment, decision: String) throws {
        try enrollment.validate()
        guard ["approved", "denied"].contains(decision), enrollment.state == "pending",
              origin != "offline", CertificateIntent.audience(origin) else { throw WireError.invalid }
        self.origin = origin; self.enrollment = enrollment; self.decision = decision; acknowledged = false
    }

    public mutating func revoke() {
        revoked = true
        acknowledged = false
    }
}


/// The phone restores and validates this registry before using any stored key.
public enum RequesterRegistry {
    public static func validate(_ records: [RequesterTrust]) throws {
        for entries in Dictionary(grouping: records, by: \.origin).values {
            guard Set(entries.map { $0.enrollment.id }).count == entries.count,
                  Set(entries.map { $0.enrollment.fingerprint }).count == entries.count
            else { throw WireError.invalid }
            for entry in entries {
                _ = try RequesterTrust(origin: entry.origin, enrollment: entry.enrollment, decision: entry.decision)
                guard entry.revoked != true || entry.decision == "approved" else { throw WireError.invalid }
            }
        }
    }

    public static func active(_ records: [RequesterTrust], origin: String?) -> [RequesterEnrollment] {
        records.filter { $0.origin == origin && $0.isActive }.map(\.enrollment)
    }
}
