import CryptoKit
import Foundation

public struct AWSLocalGeneration: Codable, Sendable {
    public let id: String
    public let origin: String
    public let profile: AWSProfileFields
    public let trustSequence: UInt64
    public var state: State
    public var plan: AWSCertificatePlan?
    public var caCertificate: Data?
    public var leafCertificate: Data?
    public enum State: String, Codable, Sendable { case creating, staged, deleting }
    public init(id: String, origin: String, profile: AWSProfileFields, trustSequence: UInt64, state: State) {
        self.id = id; self.origin = origin; self.profile = profile; self.trustSequence = trustSequence; self.state = state
    }
    public var fingerprint: String? { caCertificate.map { Data(SHA256.hash(data: $0)).base64EncodedString() } }
    // There is deliberately no usable/active state in this local-only slice.
}
public struct AWSGenerationArchive: Codable, Sendable {
    public let v: Int
    public var generations: [AWSLocalGeneration]
    public init() { v = 1; generations = [] }
    public static func load(_ data: Data) throws -> Self {
        let archive = try StrictJSON.decodeBounded(Self.self, from: data, maximumBytes: 1_048_576, root: 123)
        // StrictJSON catches duplicate keys; re-encoding equality of JSON keys is
        // checked recursively so synthesized decoders cannot ignore additions.
        let source = try JSONSerialization.jsonObject(with: data)
        let output = try JSONSerialization.jsonObject(with: JSONEncoder().encode(archive))
        guard Self.sameKeys(source, output) else { throw WireError.invalid }
        try archive.validate(); return archive
    }
    private static func sameKeys(_ lhs: Any, _ rhs: Any) -> Bool {
        if let a = lhs as? [String: Any], let b = rhs as? [String: Any] {
            return Set(a.keys) == Set(b.keys) && a.allSatisfy { key, value in sameKeys(value, b[key]!) }
        }
        if let a = lhs as? [Any], let b = rhs as? [Any] {
            return a.count == b.count && zip(a, b).allSatisfy { sameKeys($0, $1) }
        }
        return true
    }
    public func encoded() throws -> Data {
        try validate()
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]
        let data = try e.encode(self)
        guard data.count <= 1_048_576 else { throw WireError.invalid }
        return data
    }
    public func validate() throws {
        guard v == 1, generations.count <= 64, Set(generations.map(\.id)).count == generations.count else { throw WireError.invalid }
        for g in generations {
            guard g.id.wholeMatch(of: /[0-9a-f]{32}/) != nil,
                  g.origin.utf8.count <= 512, g.origin != "offline", CertificateIntent.audience(g.origin) else { throw WireError.invalid }
            _ = try AWSProfile(g.profile)
            switch g.state {
            case .creating:
                guard g.plan == nil, g.caCertificate == nil, g.leafCertificate == nil else { throw WireError.invalid }
            case .staged, .deleting:
                if let plan = g.plan {
                    guard plan.generation == g.id, plan.ou == g.profile.certificateOu,
                          let ca = g.caCertificate, let leaf = g.leafCertificate else { throw WireError.invalid }
                    try plan.validateCertificate(ca, ca: true); try plan.validateCertificate(leaf, ca: false)
                } else {
                    guard g.state == .deleting, g.caCertificate == nil, g.leafCertificate == nil else { throw WireError.invalid }
                }
            }
        }
    }
}
