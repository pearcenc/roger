import CryptoKit
import Foundation
import RogerCore

public enum AWSGenerationError: Error {
    case unavailable, staleReview, invalidArchive, interrupted, limit
    case remoteMismatch
}
public enum AWSKeyPurpose: String, Sendable { case ca, authentication }

public struct AWSAnchorObservation: Sendable, Equatable {
    /// Fingerprint of the anchor's single current certificate bundle. An
    /// UpdateTrustAnchor replacement does not retain an older Roger CA.
    public let fingerprint: String?
    public let enabled: Bool
    public init(fingerprint: String?, enabled: Bool) {
        self.fingerprint = fingerprint; self.enabled = enabled
    }
}

/// An authenticated, phone-local provider adapter. Implementations own all
/// ephemeral OIDC/bootstrap material and must discard it when asked. No
/// credential type crosses this boundary or enters the durable state machine.
public protocol AWSEnrollmentProvider: Sendable {
    func authorize(profile: AWSProfileFields) async throws
    func discardAuthorization() async
    func readAnchor(profile: AWSProfileFields) async throws -> AWSAnchorObservation
    func disableAnchor(profile: AWSProfileFields) async throws
    /// Replaces the anchor's one current certificate bundle in full. This is
    /// never an additive key operation.
    func updateAnchor(profile: AWSProfileFields, certificateBundlePEM: Data) async throws
    func enableAnchor(profile: AWSProfileFields) async throws
    func verifyAuthentication(generation: AWSLocalGeneration) async throws -> Bool
}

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
    private func keysMatch(_ generation: AWSLocalGeneration) async throws -> Bool {
        guard let plan = generation.plan else { return false }
        let ca = try await keys.publicPoint(generation: generation.id, purpose: .ca)
        let authentication = try await keys.publicPoint(generation: generation.id, purpose: .authentication)
        return ca == plan.caPoint && authentication == plan.authenticationPoint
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
    /// Verify the candidate before publishing it. Failed verification leaves the
    /// existing leaf intact and performs no management operation on the anchor.
    public func renewLeaf(_ id: String, trust: AWSTrustLedger, sequence: UInt64,
                          expectedLeaf: Data, now: UInt64,
                          verify: @Sendable (AWSLocalGeneration) async throws -> Bool) async throws {
        guard !busy, pending == nil,
              let index = archive.generations.firstIndex(where: { $0.id == id }),
              archive.generations[index].state == .enrolled,
              archive.generations[index].enrollment?.phase == .usable,
              archive.generations[index].leafCertificate == expectedLeaf,
              let oldPlan = archive.generations[index].plan else { throw AWSGenerationError.staleReview }
        busy = true; defer { busy = false }
        var renewed = archive.generations[index]
        let profile = try AWSProfile(renewed.profile)
        let origin = renewed.origin
        let status = AWSSetupStatus(profile: profile, origin: origin, sequence: sequence,
                                    hasGrant: true, archive: archive, now: now)
        guard status.active?.id == id, oldPlan.nextLeafExpiry(at: now) != nil else {
            throw AWSGenerationError.unavailable
        }
        try await current(trust, profile: profile, origin: origin, sequence: sequence)
        guard try await keysMatch(renewed) else { throw AWSGenerationError.unavailable }
        var serial = try SSHCertificatePrefix.systemRandomBytes(16)
        serial[0] |= 1
        let plan = try oldPlan.renewingLeaf(serial: serial, at: now)
        try Task.checkCancellation()
        let signature = try await keys.sign(generation: id, purpose: .ca, message: plan.tbs(ca: false))
        try Task.checkCancellation()
        try await current(trust, profile: profile, origin: origin, sequence: sequence)
        renewed.plan = plan
        renewed.leafCertificate = try plan.certificate(ca: false, signature: signature)
        var verification = renewed
        verification.state = .enrolling
        verification.enrollment?.phase = .verifyingAuthentication
        guard try await keysMatch(verification), try await verify(verification) else {
            throw AWSGenerationError.remoteMismatch
        }
        try Task.checkCancellation()
        try await current(trust, profile: profile, origin: origin, sequence: sequence)
        var candidate = archive
        candidate.generations[index] = renewed
        try await save(candidate)
    }

    public func checkKeys(_ id: String) async throws {
        guard !busy, pending == nil, let g = archive.generations.first(where: { $0.id == id }),
              ![.creating, .deleting].contains(g.state), g.plan != nil else { throw AWSGenerationError.interrupted }
        busy = true; defer { busy = false }
        guard try await keysMatch(g) else { throw AWSGenerationError.unavailable }
    }
    public func discard(_ id: String) async throws {
        guard !busy, pending == nil, let index = archive.generations.firstIndex(where: { $0.id == id }),
              [.creating, .staged, .deleting].contains(archive.generations[index].state)
        else { throw AWSGenerationError.unavailable }
        busy = true; defer { busy = false }
        var deleting = archive; deleting.generations[index].state = .deleting
        try await save(deleting) // A deletion intent survives a partial key delete.
        for purpose in [AWSKeyPurpose.ca, .authentication] { try await keys.delete(generation: id, purpose: purpose) }
        var removed = archive; removed.generations.remove(at: index)
        try await save(removed)
    }

    private func setEnrollment(_ index: Int, state: AWSLocalGeneration.State,
                               phase: AWSRemoteEnrollment.Phase,
                               observation: AWSAnchorObservation? = nil,
                               failure: AWSLocalGeneration.EnrollmentFailure? = nil) async throws {
        var candidate = archive
        candidate.generations[index].state = state
        candidate.generations[index].lastEnrollmentFailure = failure
        candidate.generations[index].enrollment?.phase = phase
        if let observation {
            let fingerprint = observation.fingerprint.flatMap { value -> String? in
                guard let bytes = Data(base64Encoded: value), bytes.count == 32,
                      bytes.base64EncodedString() == value else { return nil }
                return value
            }
            candidate.generations[index].enrollment?.lastRemoteFingerprint = fingerprint
            candidate.generations[index].enrollment?.anchorEnabled = observation.enabled
        }
        try await save(candidate)
    }

    private func pem(_ certificate: Data) -> Data {
        let base64 = certificate.base64EncodedString()
        var lines = ["-----BEGIN CERTIFICATE-----"]
        var start = base64.startIndex
        while start < base64.endIndex {
            let end = base64.index(start, offsetBy: 64, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[start..<end])); start = end
        }
        lines.append("-----END CERTIFICATE-----")
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    /// Runs only after an explicit operator review. The provider keeps bootstrap
    /// credentials in memory; durable progress contains public identity only.
    public func enroll(_ id: String, trust: AWSTrustLedger, provider: any AWSEnrollmentProvider,
                       now: UInt64) async throws {
        guard !busy, pending == nil,
              let index = archive.generations.firstIndex(where: { $0.id == id }),
              archive.generations[index].state == .staged,
              let certificate = archive.generations[index].caCertificate,
              let fingerprint = archive.generations[index].fingerprint,
              now >= 1_577_837_100, now < 250_000_000_000
        else { throw AWSGenerationError.interrupted }
        busy = true; defer { busy = false }
        let generation = archive.generations[index]
        let profile = try AWSProfile(generation.profile)
        do {
            try await current(trust, profile: profile, origin: generation.origin, sequence: generation.trustSequence)
            guard try await keysMatch(generation) else { throw AWSGenerationError.unavailable }
        } catch {
            var failed = archive
            failed.generations[index].lastEnrollmentFailure = .localState
            try await save(failed)
            throw error
        }
        var candidate = archive
        candidate.generations[index].state = .enrolling
        candidate.generations[index].lastEnrollmentFailure = nil
        candidate.generations[index].enrollment = AWSRemoteEnrollment(
            attemptId: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            startedAt: now, localFingerprint: fingerprint, phase: .authorizing)
        try await save(candidate)
        do {
            try await provider.authorize(profile: generation.profile)
        } catch {
            await provider.discardAuthorization()
            if pending == nil {
                var restored = archive; restored.generations[index].state = .staged
                restored.generations[index].enrollment = nil
                restored.generations[index].lastEnrollmentFailure = enrollmentFailure(error, authorizing: true)
                try await save(restored)
            }
            throw error
        }
        do {
            try await enrollmentStep(index, phase: .disablingAnchor, trust: trust, provider: provider) {
                try await provider.disableAnchor(profile: generation.profile)
            }
            try await enrollmentStep(index, phase: .updatingAnchor, trust: trust, provider: provider) {
                try await provider.updateAnchor(profile: generation.profile, certificateBundlePEM: pem(certificate))
            }
            try await enrollmentStep(index, phase: .enablingAnchor, trust: trust, provider: provider) {
                try await provider.enableAnchor(profile: generation.profile)
            }
            try await setEnrollment(index, state: .enrolling, phase: .readingBack)
            let observation = try await provider.readAnchor(profile: generation.profile)
            guard observation.enabled, observation.fingerprint == fingerprint else { throw AWSGenerationError.remoteMismatch }
            try await verifyEnrollment(index, observation: observation, trust: trust, provider: provider)
            await provider.discardAuthorization()
        } catch {
            if pending == nil { try? await markRemoteUncertain(index, generation: generation, provider: provider, error: error) }
            await provider.discardAuthorization()
            throw error
        }
    }

    private func verifyEnrollment(_ index: Int, observation: AWSAnchorObservation,
                                  trust: AWSTrustLedger, provider: any AWSEnrollmentProvider) async throws {
        try await setEnrollment(index, state: .enrolling, phase: .verifyingAuthentication, observation: observation)
        let generation = archive.generations[index]
        try await current(trust, profile: AWSProfile(generation.profile), origin: generation.origin,
                          sequence: generation.trustSequence)
        guard try await keysMatch(generation), try await provider.verifyAuthentication(generation: generation)
        else { throw AWSGenerationError.remoteMismatch }
        try await setEnrollment(index, state: .enrolled, phase: .usable, observation: observation)
    }

    private func enrollmentStep(_ index: Int, phase: AWSRemoteEnrollment.Phase,
                                trust: AWSTrustLedger, provider: any AWSEnrollmentProvider,
                                operation: () async throws -> Void) async throws {
        let generation = archive.generations[index]
        try await current(trust, profile: AWSProfile(generation.profile), origin: generation.origin,
                          sequence: generation.trustSequence)
        guard try await keysMatch(generation) else { throw AWSGenerationError.unavailable }
        try await setEnrollment(index, state: .enrolling, phase: phase)
        try await operation()
    }

    private func markRemoteUncertain(_ index: Int, generation: AWSLocalGeneration,
                                     provider: any AWSEnrollmentProvider, error: any Error) async throws {
        try? await provider.disableAnchor(profile: generation.profile)
        let observation = try? await provider.readAnchor(profile: generation.profile)
        try await setEnrollment(index, state: .uncertain, phase: .uncertain, observation: observation,
                                failure: enrollmentFailure(error, authorizing: false))
    }

    /// The authorizing phase is saved before OIDC sign-in, and every anchor
    /// mutation has its own later durable phase. Only this interrupted phase
    /// can return to staged without contacting AWS.
    public func recoverInterruptedAuthorization(_ id: String) async throws {
        guard !busy, pending == nil,
              let index = archive.generations.firstIndex(where: { $0.id == id }),
              archive.generations[index].state == .enrolling,
              archive.generations[index].enrollment?.phase == .authorizing
        else { throw AWSGenerationError.interrupted }
        busy = true; defer { busy = false }
        var recovered = archive
        recovered.generations[index].state = .staged
        recovered.generations[index].enrollment = nil
        recovered.generations[index].lastEnrollmentFailure = .cancelled
        try await save(recovered)
    }

    /// Reconciliation is explicit and authorized. It never repeats an update or
    /// credential acquisition automatically; it only proves the already stored
    /// local identity or fails closed and attempts to disable the exact anchor.
    public func reconcile(_ id: String, trust: AWSTrustLedger,
                          provider: any AWSEnrollmentProvider) async throws {
        guard !busy, pending == nil,
              let index = archive.generations.firstIndex(where: { $0.id == id }),
              [.enrolling, .uncertain, .enrolled].contains(archive.generations[index].state),
              archive.generations[index].enrollment != nil
        else { throw AWSGenerationError.interrupted }
        busy = true; defer { busy = false }
        let generation = archive.generations[index]
        let profile = try AWSProfile(generation.profile)
        var matchingAnchorObserved = false
        do {
            try await current(trust, profile: profile, origin: generation.origin, sequence: generation.trustSequence)
            guard try await keysMatch(generation) else { throw AWSGenerationError.unavailable }
            try await provider.authorize(profile: generation.profile)
            var observation = try await provider.readAnchor(profile: generation.profile)
            guard observation.fingerprint == generation.fingerprint else { throw AWSGenerationError.remoteMismatch }
            matchingAnchorObserved = true
            if !observation.enabled {
                try await enrollmentStep(index, phase: .enablingAnchor, trust: trust, provider: provider) {
                    try await provider.enableAnchor(profile: generation.profile)
                }
                observation = try await provider.readAnchor(profile: generation.profile)
                matchingAnchorObserved = observation.fingerprint == generation.fingerprint
            }
            guard matchingAnchorObserved, observation.enabled else { throw AWSGenerationError.remoteMismatch }
            try await verifyEnrollment(index, observation: observation, trust: trust, provider: provider)
            await provider.discardAuthorization()
        } catch {
            if pending == nil {
                if matchingAnchorObserved {
                    try? await markRemoteUncertain(index, generation: generation, provider: provider, error: error)
                } else {
                    try? await setEnrollment(index, state: .uncertain, phase: .uncertain,
                                             failure: enrollmentFailure(error, authorizing: false))
                }
            }
            await provider.discardAuthorization()
            throw error
        }
    }
}

private func enrollmentFailure(_ error: any Error, authorizing: Bool) -> AWSLocalGeneration.EnrollmentFailure {
    if error is CancellationError { return .cancelled }
    if let failure = error as? AWSAuthorizationFailure {
        switch failure {
        case .invalidIssuer, .invalidRegion, .endpointRejected: return .configuration
        case .invalidRedirect, .invalidCallback: return .browserCallback
        case .cancelled: return .cancelled
        case .timedOut: return .timedOut
        case .registrationRejected, .tokenRejected, .denied: return .signInRejected
        case .invalidResponse, .malformedTokenResponse, .invalidAccessToken,
             .unsupportedTokenType, .invalidTokenExpiration: return .signInResponse
        case .network: return .network
        }
    }
    if let failure = error as? AWSProviderFailure {
        switch failure {
        case .invalidConfiguration: return .configuration
        case .expired: return .timedOut
        case .unavailable: return .network
        case .rejected: return authorizing ? .bootstrapRejected : .providerRejected
        case .invalidResponse: return authorizing ? .bootstrapResponse : .providerResponse
        }
    }
    if let failure = error as? AWSGenerationError, case .remoteMismatch = failure { return .identityMismatch }
    return .localState
}
