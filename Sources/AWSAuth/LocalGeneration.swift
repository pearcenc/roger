import CryptoKit
import Foundation
import RogerCore

public enum AWSGenerationError: Error { case unavailable, staleReview, invalidArchive, interrupted, limit }
public enum AWSKeyPurpose: String, Sendable { case ca, authentication }

/// Adapters may expose only public points, never private key material. A new
/// biometric context must be bound to every individual sign operation.
public protocol AWSGenerationKeys: Sendable {
    func create(generation: String, purpose: AWSKeyPurpose) async throws -> Data
    func publicPoint(generation: String, purpose: AWSKeyPurpose) async throws -> Data
    func sign(generation: String, purpose: AWSKeyPurpose, message: Data) async throws -> Data
    func delete(generation: String, purpose: AWSKeyPurpose) async throws
}
public protocol AWSGenerationStorage: Sendable {
    func save(_ archive: AWSGenerationArchive) async throws
}
/// Reservations are durable before key creation. Interrupted attempts cannot
/// resume signing or become usable. Explicit discard only deletes their own keys.
public actor AWSGenerationLedger {
    private var archive: AWSGenerationArchive
    private var pending: AWSGenerationArchive?
    private var busy = false
    private let storage: any AWSGenerationStorage
    private let keys: any AWSGenerationKeys
    public init(archive: AWSGenerationArchive, storage: any AWSGenerationStorage, keys: any AWSGenerationKeys) throws {
        try archive.validate(); self.archive = archive; self.storage = storage; self.keys = keys
    }
    public func snapshot() -> AWSGenerationArchive { archive }
    public var hasPendingWrite: Bool { pending != nil }
    private func save(_ candidate: AWSGenerationArchive) async throws {
        _ = try candidate.encoded(); pending = candidate
        try await storage.save(candidate)
        archive = candidate; pending = nil
    }
    public func retrySave() async throws {
        guard !busy, let pending else { throw AWSGenerationError.unavailable }
        busy = true; defer { busy = false }
        try await save(pending)
    }
    private func current(_ trust: AWSTrustLedger, profile: AWSProfile, origin: String, sequence: UInt64) async throws {
        let accepted = try await trust.profileForLocalStaging(profile.fields.profileId, origin: origin, expectedSequence: sequence)
        guard accepted.revision == profile.revision else { throw AWSGenerationError.staleReview }
    }
    public func stage(profile: AWSProfile, origin: String, sequence: UInt64, trust: AWSTrustLedger,
                      now: UInt64) async throws {
        guard !busy, pending == nil else { throw AWSGenerationError.unavailable }
        busy = true; defer { busy = false }
        try await current(trust, profile: profile, origin: origin, sequence: sequence)
        guard archive.generations.count < 64, now >= 1_577_837_100, now < 250_000_000_000 else { throw AWSGenerationError.limit }
        let id = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        var candidate = archive
        candidate.generations.append(.init(id: id, origin: origin, profile: profile.fields, trustSequence: sequence, state: .creating))
        try await save(candidate) // Never create keys after uncertain reservation.
        try Task.checkCancellation()
        try await current(trust, profile: profile, origin: origin, sequence: sequence)
        let ca = try await keys.create(generation: id, purpose: .ca)
        let authentication = try await keys.create(generation: id, purpose: .authentication)
        // 5 x 365 days / 90 days, with five minutes of local clock skew.
        var caSerial = try SSHCertificatePrefix.systemRandomBytes(16)
        var leafSerial = try SSHCertificatePrefix.systemRandomBytes(16)
        caSerial[0] |= 1; leafSerial[0] |= 1 // Nonzero, minimal positive magnitudes.
        let plan = try AWSCertificatePlan(generation: id, ou: profile.fields.certificateOu,
            caPoint: ca, authenticationPoint: authentication,
            caSerial: caSerial, leafSerial: leafSerial,
            notBefore: now - 300, caNotAfter: now + 5 * 365 * 86400, leafNotAfter: now + 90 * 86400 - 300)
        try Task.checkCancellation()
        let caSignature = try await keys.sign(generation: id, purpose: .ca, message: plan.tbs(ca: true))
        try Task.checkCancellation()
        let leafSignature = try await keys.sign(generation: id, purpose: .ca, message: plan.tbs(ca: false))
        // Prove the authentication key can sign with fresh biometric authorization.
        // This domain-separated local challenge never leaves the phone.
        try Task.checkCancellation()
        let challenge = Data(("roger.aws-local-key-check.v1:" + id).utf8) + profile.revision
        let proof = try await keys.sign(generation: id, purpose: .authentication, message: challenge)
        guard try P256Signature(der: proof).verify(message: challenge, publicKey: SSHPublicKey(p256: authentication)) else { throw AWSGenerationError.unavailable }
        try Task.checkCancellation()
        try await current(trust, profile: profile, origin: origin, sequence: sequence)
        var staged = archive
        let index = staged.generations.count - 1
        staged.generations[index].plan = plan
        staged.generations[index].caCertificate = try plan.certificate(ca: true, signature: caSignature)
        staged.generations[index].leafCertificate = try plan.certificate(ca: false, signature: leafSignature)
        staged.generations[index].state = .staged
        try await save(staged)
    }
    public func checkKeys(_ id: String) async throws {
        guard !busy, pending == nil, let g = archive.generations.first(where: { $0.id == id }),
              g.state == .staged, let plan = g.plan else { throw AWSGenerationError.interrupted }
        busy = true; defer { busy = false }
        guard try await keys.publicPoint(generation: id, purpose: .ca) == plan.caPoint,
              try await keys.publicPoint(generation: id, purpose: .authentication) == plan.authenticationPoint
        else { throw AWSGenerationError.unavailable }
    }
    public func discard(_ id: String) async throws {
        guard !busy, pending == nil, let index = archive.generations.firstIndex(where: { $0.id == id }) else { throw AWSGenerationError.unavailable }
        busy = true; defer { busy = false }
        var deleting = archive; deleting.generations[index].state = .deleting
        try await save(deleting) // A deletion intent survives a partial key delete.
        for purpose in [AWSKeyPurpose.ca, .authentication] { try await keys.delete(generation: id, purpose: purpose) }
        var removed = archive; removed.generations.remove(at: index)
        try await save(removed)
    }
}
