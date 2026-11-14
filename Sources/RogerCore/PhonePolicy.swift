import CryptoKit
import Foundation

public struct PhonePolicy: Codable, Sendable {
    public let v: Int
    public let requesters: [Requester]
    public let hosts: [Host]
    public struct Requester: Codable, Sendable {
        public let id: String
        public let label: String
        public let publicKey: String
        public init(from decoder: Decoder) throws {
            try rejectUnknown(decoder, ["id", "label", "publicKey"])
            let c = try decoder.container(keyedBy: JSONKey.self)
            id = try c.decode(String.self, forKey: JSONKey(stringValue: "id")!)
            label = try c.decode(String.self, forKey: JSONKey(stringValue: "label")!)
            publicKey = try c.decode(String.self, forKey: JSONKey(stringValue: "publicKey")!)
        }
        enum CodingKeys: String, CodingKey { case id, label, publicKey }
    }
    public struct Access: Codable, Sendable {
        public let id: String
        public let allowedAccounts: [String]?
        public let allowedSourceCIDRs: [String]?
        let hasGuardrail: Bool
        public init(from decoder: Decoder) throws {
            try rejectUnknown(decoder, ["id", "allowedAccounts", "allowedSourceCIDRs"])
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            allowedAccounts = try c.decodeIfPresent([String].self, forKey: .allowedAccounts)
            allowedSourceCIDRs = try c.decodeIfPresent([String].self, forKey: .allowedSourceCIDRs)
            hasGuardrail = c.contains(.allowedAccounts) || c.contains(.allowedSourceCIDRs)
        }
        enum CodingKeys: String, CodingKey { case id, allowedAccounts, allowedSourceCIDRs }
    }
    public struct Host: Codable, Sendable {
        public let id: String
        public let name: String
        public let kind: String
        public let vaultId: String?
        public let requesters: [Access]
        let hasVault: Bool
        public init(from decoder: Decoder) throws {
            try rejectUnknown(decoder, ["id", "name", "kind", "vaultId", "requesters"])
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id); name = try c.decode(String.self, forKey: .name)
            kind = try c.decode(String.self, forKey: .kind)
            vaultId = try c.decodeIfPresent(String.self, forKey: .vaultId)
            requesters = try c.decode([Access].self, forKey: .requesters)
            hasVault = c.contains(.vaultId)
        }
        enum CodingKeys: String, CodingKey { case id, name, kind, vaultId, requesters }
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, ["v", "requesters", "hosts"])
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        requesters = try c.decode([Requester].self, forKey: .requesters)
        hosts = try c.decode([Host].self, forKey: .hosts)
    }
    enum CodingKeys: String, CodingKey { case v, requesters, hosts }

    public static func load(_ data: Data) throws -> PhonePolicy {
        let p = try StrictJSON.decode(Self.self, from: data)
        guard p.v == 1, Set(p.requesters.map(\.id)).count == p.requesters.count,
              Set(p.hosts.map(\.id)).count == p.hosts.count else { throw WireError.invalid }
        for r in p.requesters {
            guard CertificateIntent.identifier(r.id), r.label.utf8.count <= 256,
                  try SSHPublicKey(text: r.publicKey).algorithm == "ssh-ed25519" else { throw WireError.invalid }
        }
        for h in p.hosts {
            guard CertificateIntent.identifier(h.id), h.name.utf8.count <= 256,
                  Set(h.requesters.map(\.id)).count == h.requesters.count else { throw WireError.invalid }
            switch h.kind {
            case "ssh":
                guard !h.hasVault else { throw WireError.invalid }
            case "vault":
                guard let id = h.vaultId,
                      id.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,63}/) != nil else { throw WireError.invalid }
            default: throw WireError.invalid
            }
            for a in h.requesters {
                guard p.requesters.contains(where: { $0.id == a.id }), h.kind == "ssh" || !a.hasGuardrail else { throw WireError.invalid }
                if let accounts = a.allowedAccounts {
                    guard Set(accounts).count == accounts.count else { throw WireError.invalid }
                    for account in accounts { _ = try SSHAccount(account) }
                }
                if let sources = a.allowedSourceCIDRs {
                    guard Set(sources).count == sources.count else { throw WireError.invalid }
                    for source in sources { _ = try SourceAddresses([source]) }
                }
            }
        }
        return p
    }
    public static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
}

extension SourceAddresses {
    public static func contains(_ guardrail: String, _ requested: String) throws -> Bool {
        let (outer, bits) = try network(guardrail)
        let (inner, innerBits) = try network(requested)
        let mask = bits == 0 ? UInt32(0) : UInt32.max << (32 - bits)
        return innerBits >= bits && inner & mask == outer
    }
}
