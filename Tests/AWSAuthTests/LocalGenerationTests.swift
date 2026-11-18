import AWSAuth
import CryptoKit
import Foundation
import RogerCore
import Testing

private actor GenerationDisk: AWSGenerationStorage {
    var archive = AWSGenerationArchive()
    var writes: [Data] = []
    var failAt = 0
    func fail(_ write: Int) { failAt = write }
    func save(_ candidate: AWSGenerationArchive) throws {
        writes.append(try candidate.encoded())
        // Simulate post-replacement uncertainty.
        archive = candidate
        if writes.count == failAt { throw AWSGenerationError.unavailable }
    }
    func count() -> Int { writes.count }
    func identicalRetry() -> Bool { writes.count >= 2 && writes[writes.count - 1] == writes[writes.count - 2] }
}
private actor TrustDisk: AWSTrustStorage { func save(_ archive: AWSTrustArchive) {} }
private actor GenerationKeys: AWSGenerationKeys {
    var keys: [String: P256.Signing.PrivateKey] = [:]
    var signs = 0
    var creates = 0
    var deletes = 0
    var failCreate = 0
    var failSign = 0
    var failDelete = 0
    var onSign: (@Sendable () async throws -> Void)?
    func configure(create: Int = 0, sign: Int = 0, delete: Int = 0, action: (@Sendable () async throws -> Void)? = nil) {
        failCreate = create; failSign = sign; failDelete = delete; onSign = action
    }
    func create(generation: String, purpose: AWSKeyPurpose) throws -> Data {
        creates += 1
        if creates == failCreate { throw AWSGenerationError.unavailable }
        let id = generation + purpose.rawValue
        guard keys[id] == nil else { throw AWSGenerationError.unavailable }
        let key = P256.Signing.PrivateKey(); keys[id] = key
        return key.publicKey.x963Representation
    }
    func publicPoint(generation: String, purpose: AWSKeyPurpose) throws -> Data {
        guard let key = keys[generation + purpose.rawValue] else { throw AWSGenerationError.unavailable }
        return key.publicKey.x963Representation
    }
    func sign(generation: String, purpose: AWSKeyPurpose, message: Data) async throws -> Data {
        signs += 1
        if signs == failSign { throw AWSGenerationError.unavailable }
        let action = onSign; onSign = nil
        try await action?()
        guard let key = keys[generation + purpose.rawValue] else { throw AWSGenerationError.unavailable }
        return try key.signature(for: message).derRepresentation
    }
    func delete(generation: String, purpose: AWSKeyPurpose) throws {
        deletes += 1
        if deletes == failDelete { throw AWSGenerationError.unavailable }
        keys.removeValue(forKey: generation + purpose.rawValue)
    }
    func counts() -> (Int, Int, Int) { (creates, signs, keys.count) }
}
private actor EnrollmentProvider: AWSEnrollmentProvider {
    var operations: [String] = []
    var observation = AWSAnchorObservation(fingerprint: nil, enabled: false)
    var expectedFingerprint: String?
    var fail: String?
    var verification = true
    var afterDisable: (@Sendable () async throws -> Void)?
    func configure(fingerprint: String? = nil, remoteFingerprint: String? = nil,
                   enabled: Bool = false, fail: String? = nil,
                   verification: Bool = true,
                   afterDisable: (@Sendable () async throws -> Void)? = nil) {
        expectedFingerprint = fingerprint
        observation = AWSAnchorObservation(fingerprint: remoteFingerprint ?? fingerprint, enabled: enabled)
        self.fail = fail; self.verification = verification; self.afterDisable = afterDisable
    }
    private func failing(_ step: String) throws {
        if fail == step { fail = nil; throw AWSGenerationError.unavailable }
    }
    func authorize(profile: AWSProfileFields) throws {
        operations.append("authorize"); try failing("authorize")
    }
    func discardAuthorization() { operations.append("discardAuthorization") }
    func readAnchor(profile: AWSProfileFields) throws -> AWSAnchorObservation {
        operations.append("readAnchor"); try failing("readAnchor"); return observation
    }
    func disableAnchor(profile: AWSProfileFields) async throws {
        operations.append("disableAnchor"); try failing("disableAnchor")
        observation = .init(fingerprint: observation.fingerprint, enabled: false)
        let action = afterDisable; afterDisable = nil
        try await action?()
    }
    func updateAnchor(profile: AWSProfileFields, certificateBundlePEM: Data) throws {
        operations.append("updateAnchor")
        let pem = String(decoding: certificateBundlePEM, as: UTF8.self)
        #expect(pem.hasPrefix("-----BEGIN CERTIFICATE-----\n"))
        #expect(pem.components(separatedBy: "-----BEGIN CERTIFICATE-----").count == 2)
        #expect(pem.components(separatedBy: "-----END CERTIFICATE-----").count == 2)
        try failing("updateAnchor")
        observation = .init(fingerprint: expectedFingerprint, enabled: false)
        try failing("updateAnchorAfter")
    }
    func enableAnchor(profile: AWSProfileFields) throws {
        operations.append("enableAnchor"); try failing("enableAnchor")
        observation = .init(fingerprint: observation.fingerprint, enabled: true)
        try failing("enableAnchorAfter")
    }
    func verifyAuthentication(generation: AWSLocalGeneration) throws -> Bool {
        operations.append("verifyAuthentication"); try failing("verifyAuthentication")
        return verification
    }
    func log() -> [String] { operations }
    func anchor() -> AWSAnchorObservation { observation }
}
private func localProfile() throws -> AWSProfile {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let vectors = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("fixtures/vectors/aws-profile.json"))) as? [[String: Any]])
    return try AWSProfile.load(JSONSerialization.data(withJSONObject: #require(vectors.first?["body"])))
}
private func localTrust(_ profile: AWSProfile) async throws -> AWSTrustLedger {
    let trust = try AWSTrustLedger(archive: .init(), storage: TrustDisk())
    try await trust.accept(profile, origin: "https://broker.example", expectedSequence: 0)
    return trust
}
private let localNow: UInt64 = 1_800_000_000
@Test func awsGenerationDurableStageReplacementAndCleanup() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    for _ in 0..<2 { try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow) }
    let archive = await ledger.snapshot()
    #expect(archive.generations.count == 2)
    #expect(await keys.counts().0 == 4)
    #expect(await keys.counts().1 == 6)
    let first = try #require(archive.generations.first)
    try await ledger.checkKeys(first.id)
    let loaded = try AWSGenerationArchive.load(archive.encoded())
    let restarted = try AWSGenerationLedger(archive: loaded, storage: disk, keys: keys)
    try await restarted.discard(first.id)
    #expect(await keys.counts().2 == 2)
    #expect(await restarted.snapshot().generations.count == 1)
    try await restarted.checkKeys(try #require(archive.generations.last).id)
}
@Test func awsGenerationUncertainWritesNeverRepeatSigning() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    for fail in [1, 2] {
        let disk = GenerationDisk(); await disk.fail(fail)
        let keys = GenerationKeys()
        let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
        await #expect(throws: (any Error).self) {
            try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
        }
        #expect(await ledger.hasPendingWrite)
        #expect(await keys.counts().1 == (fail == 1 ? 0 : 3))
        await #expect(throws: (any Error).self) {
            try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
        }
        try await ledger.retrySave()
        #expect(await disk.identicalRetry())
        #expect(await keys.counts().1 == (fail == 1 ? 0 : 3))
        let g = try #require(await ledger.snapshot().generations.first)
        #expect(g.state == (fail == 1 ? .creating : .staged))
        try await ledger.discard(g.id)
        #expect(await keys.counts().2 == 0)
    }
}
@Test func awsGenerationInterruptedBiometricsAndDeletionRestart() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    for failSign in 1...3 {
        let disk = GenerationDisk(); let keys = GenerationKeys(); await keys.configure(sign: failSign)
        let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
        await #expect(throws: (any Error).self) {
            try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
        }
        let g = try #require(await ledger.snapshot().generations.first)
        #expect(g.state == .creating)
        await keys.configure(delete: 2)
        await #expect(throws: (any Error).self) { try await ledger.discard(g.id) }
        let restarted = try AWSGenerationLedger(archive: await disk.archive, storage: disk, keys: keys)
        #expect(await restarted.snapshot().generations.first?.state == .deleting)
        await keys.configure()
        try await restarted.discard(g.id)
        #expect(await keys.counts().2 == 0)
    }
}
@Test func awsGenerationStaleReviewAndRevisionChangesFailClosed() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    for (origin, sequence) in [("https://other.example", UInt64(1)), ("https://broker.example", UInt64(0))] {
        await #expect(throws: (any Error).self) { try await ledger.stage(profile: p, origin: origin, sequence: sequence, trust: trust, now: localNow) }
    }
    #expect(await keys.counts().0 == 0)
    await keys.configure(action: { try await trust.accept(p, origin: "https://broker.example", expectedSequence: 1) })
    await #expect(throws: (any Error).self) { try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow) }
    #expect(await ledger.snapshot().generations.first?.state == .creating)
}
@Test func awsGenerationMissingKeysAndStrictArchive() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let archive = await ledger.snapshot(); let g = try #require(archive.generations.first)
    try await keys.delete(generation: g.id, purpose: .authentication)
    await #expect(throws: (any Error).self) { try await ledger.checkKeys(g.id) }
    let text = String(decoding: try archive.encoded(), as: UTF8.self)
    for bad in ["{\"v\":1," + text.dropFirst(), text + "{}", text.replacingOccurrences(of: "\"staged\"", with: "\"usable\""),
                "{\"unknown\":1," + text.dropFirst(), text.replacingOccurrences(of: "\"plan\":{", with: "\"plan\":{\"unknown\":1,")] {
        #expect(throws: (any Error).self) { try AWSGenerationArchive.load(Data(bad.utf8)) }
    }
}

@Test func awsGenerationPartialKeyCreationAndTaskCancellation() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    for failCreate in 1...2 {
        let disk = GenerationDisk(); let keys = GenerationKeys(); await keys.configure(create: failCreate)
        let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
        await #expect(throws: (any Error).self) {
            try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
        }
        let reservation = try #require(await disk.archive.generations.first)
        #expect(reservation.state == .creating)
        #expect(await keys.counts().2 == failCreate - 1)
        let restarted = try AWSGenerationLedger(archive: await disk.archive, storage: disk, keys: keys)
        try await restarted.discard(reservation.id)
        #expect(await keys.counts().2 == 0)
    }
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    await keys.configure(action: { withUnsafeCurrentTask { $0?.cancel() } })
    let attempt = Task { try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow) }
    await #expect(throws: CancellationError.self) { try await attempt.value }
    #expect(await ledger.snapshot().generations.first?.state == .creating)
    #expect(await keys.counts().1 == 1)
}

@Test func awsGenerationArchiveV1MigrationIsStrictAndWritesV2() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let v2 = String(decoding: try await ledger.snapshot().encoded(), as: UTF8.self)
    let v1 = v2.replacingOccurrences(of: "\"v\":2", with: "\"v\":1")
    let migrated = try AWSGenerationArchive.load(Data(v1.utf8))
    #expect(migrated.v == 2)
    #expect(migrated.generations.first?.state == .staged)
    #expect(String(decoding: try migrated.encoded(), as: UTF8.self).contains("\"v\":2"))
    #expect(throws: (any Error).self) {
        try AWSGenerationArchive.load(Data(v1.replacingOccurrences(of: "{\"generations\"", with: "{\"unknown\":1,\"generations\"").utf8))
    }
}

@Test func awsEnrollmentHappyPathBindsIdentityAndProtectsActiveGeneration() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let staged = try #require(await ledger.snapshot().generations.first)
    let stagedRisk = await ledger.snapshot().hasRemoteAuthorityRisk
    #expect(!stagedRisk)
    let provider = EnrollmentProvider()
    let previous = Data(repeating: 9, count: 32).base64EncodedString()
    await provider.configure(fingerprint: staged.fingerprint, remoteFingerprint: previous, enabled: true)
    try await ledger.enroll(staged.id, trust: trust, provider: provider, now: localNow + 1)
    let enrolled = try #require(await ledger.snapshot().generations.first)
    #expect(enrolled.state == .enrolled)
    #expect(await ledger.snapshot().hasRemoteAuthorityRisk)
    #expect(enrolled.enrollment?.phase == .usable)
    #expect(enrolled.enrollment?.localFingerprint == staged.fingerprint)
    #expect(enrolled.enrollment?.anchorEnabled == true)
    #expect(await provider.anchor().fingerprint == staged.fingerprint)
    #expect(await provider.log() == ["authorize", "disableAnchor", "updateAnchor", "enableAnchor",
                                     "readAnchor", "verifyAuthentication", "discardAuthorization"])
    await #expect(throws: (any Error).self) { try await ledger.discard(enrolled.id) }
    let loaded = try AWSGenerationArchive.load(await ledger.snapshot().encoded())
    #expect(loaded.generations.first?.state == .enrolled)
}

@Test func awsEnrollmentAuthorizationFailureRestoresStagedWithoutMutation() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let staged = try #require(await ledger.snapshot().generations.first)
    let provider = EnrollmentProvider(); await provider.configure(fingerprint: staged.fingerprint, fail: "authorize")
    await #expect(throws: (any Error).self) {
        try await ledger.enroll(staged.id, trust: trust, provider: provider, now: localNow + 1)
    }
    let result = try #require(await ledger.snapshot().generations.first)
    #expect(result.state == .staged)
    #expect(result.enrollment == nil)
    #expect(await provider.log() == ["authorize", "discardAuthorization"])
}

@Test func awsEnrollmentMutationFailuresDisableAndRemainUncertain() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    for failure in ["disableAnchor", "updateAnchor", "updateAnchorAfter", "enableAnchor",
                    "enableAnchorAfter", "readAnchor", "verifyAuthentication"] {
        let disk = GenerationDisk(); let keys = GenerationKeys()
        let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
        try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
        let staged = try #require(await ledger.snapshot().generations.first)
        let provider = EnrollmentProvider()
        await provider.configure(fingerprint: staged.fingerprint, fail: failure)
        await #expect(throws: (any Error).self) {
            try await ledger.enroll(staged.id, trust: trust, provider: provider, now: localNow + 1)
        }
        let result = try #require(await ledger.snapshot().generations.first)
        #expect(result.state == .uncertain, "failure: \(failure)")
        #expect(await ledger.snapshot().hasRemoteAuthorityRisk)
        #expect(result.enrollment?.phase == .uncertain)
        #expect(await provider.anchor().enabled == false)
        #expect(await provider.log().last == "discardAuthorization")
        await #expect(throws: (any Error).self) { try await ledger.discard(result.id) }
    }
}

@Test func awsEnrollmentWrongReadbackFailsClosedAndExplicitReconciliationRecovers() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let staged = try #require(await ledger.snapshot().generations.first)
    let provider = EnrollmentProvider()
    let wrong = Data(repeating: 7, count: 32).base64EncodedString()
    await provider.configure(fingerprint: wrong)
    await #expect(throws: (any Error).self) {
        try await ledger.enroll(staged.id, trust: trust, provider: provider, now: localNow + 1)
    }
    #expect(await ledger.snapshot().generations.first?.state == .uncertain)

    let restarted = try AWSGenerationLedger(archive: await disk.archive, storage: disk, keys: keys)
    await provider.configure(fingerprint: staged.fingerprint, enabled: true)
    try await restarted.reconcile(staged.id, trust: trust, provider: provider)
    let reconciled = try #require(await restarted.snapshot().generations.first)
    #expect(reconciled.state == .enrolled)
    #expect(reconciled.enrollment?.lastRemoteFingerprint == staged.fingerprint)
    #expect(reconciled.enrollment?.anchorEnabled == true)
}

@Test func awsEnrollmentUncertainLocalSaveRetriesIdenticalWithoutRemoteMutation() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let staged = try #require(await ledger.snapshot().generations.first)
    await disk.fail(3) // The durable authorizing transition may have replaced the file.
    let provider = EnrollmentProvider(); await provider.configure(fingerprint: staged.fingerprint)
    await #expect(throws: (any Error).self) {
        try await ledger.enroll(staged.id, trust: trust, provider: provider, now: localNow + 1)
    }
    #expect(await ledger.hasPendingWrite)
    #expect(await provider.log().isEmpty)
    try await ledger.retrySave()
    #expect(await disk.identicalRetry())
    let pendingAuthorization = try #require(await ledger.snapshot().generations.first)
    #expect(pendingAuthorization.state == .enrolling)
    #expect(pendingAuthorization.enrollment?.phase == .authorizing)
    #expect(await provider.log().isEmpty)
}

@Test func awsEnrollmentRechecksAcceptedRevisionAtEveryMutationBoundary() async throws {
    let p = try localProfile(); let trust = try await localTrust(p)
    let disk = GenerationDisk(); let keys = GenerationKeys()
    let ledger = try AWSGenerationLedger(archive: .init(), storage: disk, keys: keys)
    try await ledger.stage(profile: p, origin: "https://broker.example", sequence: 1, trust: trust, now: localNow)
    let staged = try #require(await ledger.snapshot().generations.first)
    let provider = EnrollmentProvider()
    await provider.configure(fingerprint: staged.fingerprint, afterDisable: {
        try await trust.accept(p, origin: "https://broker.example", expectedSequence: 1)
    })
    await #expect(throws: (any Error).self) {
        try await ledger.enroll(staged.id, trust: trust, provider: provider, now: localNow + 1)
    }
    let result = try #require(await ledger.snapshot().generations.first)
    let log = await provider.log()
    #expect(result.state == .uncertain)
    #expect(!log.contains("updateAnchor"))
    #expect(await provider.anchor().enabled == false)
}
