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
    public var enrollment: AWSRemoteEnrollment?
    public var lastEnrollmentFailure: EnrollmentFailure?
    public enum EnrollmentFailure: String, Codable, Sendable {
        case configuration, cancelled, timedOut, browserCallback, signInRejected
        case signInResponse, network, bootstrapRejected, bootstrapResponse
        case providerRejected, providerResponse, identityMismatch, localState
    }
    public enum State: String, Codable, Sendable {
        case creating, staged, enrolling, uncertain, enrolled, deleting
    }
    public init(id: String, origin: String, profile: AWSProfileFields, trustSequence: UInt64, state: State) {
        self.id = id; self.origin = origin; self.profile = profile; self.trustSequence = trustSequence; self.state = state
    }
    public var fingerprint: String? { caCertificate.map { Data(SHA256.hash(data: $0)).base64EncodedString() } }
}

/// Public, durable progress for one explicit remote enrollment attempt. It never
/// contains OIDC material, bootstrap credentials, authorization codes or AWS
/// session credentials.
public struct AWSRemoteEnrollment: Codable, Sendable {
    public let attemptId: String
    public let startedAt: UInt64
    public let localFingerprint: String
    public var phase: Phase
    public var lastRemoteFingerprint: String?
    public var anchorEnabled: Bool?
    public enum Phase: String, Codable, Sendable {
        case authorizing, disablingAnchor, updatingAnchor, enablingAnchor
        case readingBack, verifyingAuthentication, usable, uncertain
    }
    public init(attemptId: String, startedAt: UInt64, localFingerprint: String, phase: Phase) {
        self.attemptId = attemptId; self.startedAt = startedAt
        self.localFingerprint = localFingerprint; self.phase = phase
    }
}

public struct AWSGenerationArchive: Codable, Sendable {
    public let v: Int
    public var generations: [AWSLocalGeneration]
    public init() { v = 2; generations = [] }
    public var hasRemoteAuthorityRisk: Bool {
        generations.contains { [.enrolling, .uncertain, .enrolled].contains($0.state) }
    }
    public static func load(_ data: Data) throws -> Self {
        guard data.count <= 1_048_576,
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let version = root["v"] as? Int else { throw WireError.invalid }
        if version == 1 {
            let legacy = try StrictJSON.decodeBounded(LegacyArchive.self, from: data, maximumBytes: 1_048_576, root: 123)
            let output = try JSONSerialization.jsonObject(with: JSONEncoder().encode(legacy))
            guard Self.sameKeys(root, output) else { throw WireError.invalid }
            var migrated = Self()
            migrated.generations = legacy.generations.map {
                var generation = AWSLocalGeneration(id: $0.id, origin: $0.origin, profile: $0.profile,
                    trustSequence: $0.trustSequence, state: $0.state)
                generation.plan = $0.plan; generation.caCertificate = $0.caCertificate
                generation.leafCertificate = $0.leafCertificate
                return generation
            }
            try migrated.validate()
            return migrated
        }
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
        func fingerprint(_ value: String) -> Bool {
            guard let bytes = Data(base64Encoded: value), bytes.count == 32 else { return false }
            return bytes.base64EncodedString() == value
        }
        guard v == 2, generations.count <= 64, Set(generations.map(\.id)).count == generations.count else { throw WireError.invalid }
        for g in generations {
            guard g.id.wholeMatch(of: /[0-9a-f]{32}/) != nil,
                  (g.lastEnrollmentFailure == nil || [.staged, .uncertain, .deleting].contains(g.state)),
                  g.origin.utf8.count <= 512, g.origin != "offline", CertificateIntent.audience(g.origin) else { throw WireError.invalid }
            _ = try AWSProfile(g.profile)
            switch g.state {
            case .creating:
                guard g.plan == nil, g.caCertificate == nil, g.leafCertificate == nil,
                      g.enrollment == nil else { throw WireError.invalid }
            case .staged, .deleting:
                guard g.enrollment == nil else { throw WireError.invalid }
                if let plan = g.plan {
                    guard plan.generation == g.id, plan.ou == g.profile.certificateOu,
                          let ca = g.caCertificate, let leaf = g.leafCertificate else { throw WireError.invalid }
                    try plan.validateCertificate(ca, ca: true); try plan.validateCertificate(leaf, ca: false)
                } else {
                    guard g.state == .deleting, g.caCertificate == nil, g.leafCertificate == nil else { throw WireError.invalid }
                }
            case .enrolling, .uncertain, .enrolled:
                guard let plan = g.plan, plan.generation == g.id, plan.ou == g.profile.certificateOu,
                      let ca = g.caCertificate, let leaf = g.leafCertificate,
                      let enrollment = g.enrollment,
                      enrollment.attemptId.wholeMatch(of: /[0-9a-f]{32}/) != nil,
                      enrollment.startedAt >= 1_577_837_100, enrollment.startedAt < 250_000_000_000,
                      enrollment.localFingerprint == g.fingerprint,
                      fingerprint(enrollment.localFingerprint),
                      enrollment.lastRemoteFingerprint == nil ||
                        fingerprint(enrollment.lastRemoteFingerprint!)
                else { throw WireError.invalid }
                try plan.validateCertificate(ca, ca: true); try plan.validateCertificate(leaf, ca: false)
                switch (g.state, enrollment.phase) {
                case (.enrolling, .authorizing), (.enrolling, .disablingAnchor),
                     (.enrolling, .updatingAnchor), (.enrolling, .enablingAnchor),
                     (.enrolling, .readingBack), (.enrolling, .verifyingAuthentication),
                     (.uncertain, .uncertain), (.enrolled, .usable): break
                default: throw WireError.invalid
                }
            }
        }
    }

    private struct LegacyGeneration: Codable {
        let id: String
        let origin: String
        let profile: AWSProfileFields
        let trustSequence: UInt64
        var state: AWSLocalGeneration.State
        var plan: AWSCertificatePlan?
        var caCertificate: Data?
        var leafCertificate: Data?
    }
    private struct LegacyArchive: Codable {
        let v: Int
        var generations: [LegacyGeneration]
    }
}
