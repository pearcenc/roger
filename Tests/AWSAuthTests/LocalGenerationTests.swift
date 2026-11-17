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
