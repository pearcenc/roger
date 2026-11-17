import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private actor AWSTestDisk: AWSTrustStorage {
    enum Failure { case beforeWrite, afterWrite }
    var failure: Failure?
    var bytes: Data?
    var saves: [Data] = []
    func fail(_ failure: Failure?) { self.failure = failure }
    func save(_ archive: AWSTrustArchive) throws {
        if failure == .beforeWrite { throw AWSTrustError.storageUnavailable }
        let data = try archive.encoded()
        bytes = data; saves.append(data)
        if failure == .afterWrite { throw AWSTrustError.storageUnavailable }
    }
    func load() throws -> AWSTrustArchive { try bytes.map(AWSTrustArchive.load) ?? .init() }
}
private let trustOrigin = "https://broker.example"
private func trustFixture() throws -> (AWSProfile, AWSGrantedRequester, AWSRequest) {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("fixtures/vectors")
    let vectors = try #require(JSONSerialization.jsonObject(with: Data(contentsOf:
        root.appendingPathComponent("aws-profile.json"))) as? [[String: Any]])
    let profile = try AWSProfile.load(JSONSerialization.data(withJSONObject: #require(vectors.first?["body"])))
    struct Vector: Decodable { var fields: AWSIntentFields }
    var f = try #require(JSONDecoder().decode([Vector].self, from: Data(contentsOf:
        root.appendingPathComponent("aws-intent.json"))).first).fields
    f.profileRevision = profile.revision
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0, count: 32))
    let grant = try AWSGrantedRequester(requesterId: f.requesterId,
        publicKey: SSHPublicKey(ed25519: key.publicKey.rawRepresentation))
    var body = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(f)) as? [String: Any])
    body.removeValue(forKey: "audience"); body["v"] = 1; body["operation"] = "aws-session"
    body["intentSignature"] = try key.signature(for: AWSIntent(f).message).base64EncodedString()
    return (profile, grant, try AWSRequest.load(JSONSerialization.data(withJSONObject: body), audience: trustOrigin))
}
private func verify(_ ledger: AWSTrustLedger, _ request: AWSRequest, origin: String = trustOrigin) async throws {
    _ = try await ledger.verify(request, origin: origin, serverTime: request.createdAt, now: request.createdAt)
}
private func acceptedLedger(_ disk: AWSTestDisk) async throws -> (AWSTrustLedger, AWSProfile, AWSGrantedRequester, AWSRequest) {
    let (profile, grant, request) = try trustFixture()
    let ledger = try AWSTrustLedger(archive: .init(), storage: disk)
    try await ledger.accept(profile, origin: trustOrigin, expectedSequence: 0)
    try await ledger.grant(grant, profileId: profile.fields.profileId, profileRevision: profile.revision, origin: trustOrigin, expectedSequence: 1)
    return (ledger, profile, grant, request)
}
@Test func awsTrustAcceptanceGrantRestartAndRevocation() async throws {
    let (profile, grant, request) = try trustFixture()
    let disk = AWSTestDisk()
    let ledger = try AWSTrustLedger(archive: .init(), storage: disk)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(ledger, request) }
    try await ledger.accept(profile, origin: trustOrigin, expectedSequence: 0)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(ledger, request) }
    try await ledger.grant(grant, profileId: profile.fields.profileId, profileRevision: profile.revision, origin: trustOrigin, expectedSequence: 1)
    try await verify(ledger, request)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(ledger, request, origin: "https://other.example") }
    let restored = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    try await verify(restored, request)
    try await restored.revokeGrant(grant.requesterId, profileId: profile.fields.profileId,
                                   origin: trustOrigin, expectedSequence: 2)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(restored, request) }
    let revoked = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(revoked, request) }
}
@Test func awsTrustReplacementClearsGrantsAndRejectsStaleReviews() async throws {
    let (ledger, profile, grant, request) = try await acceptedLedger(AWSTestDisk())
    var fields = profile.fields; fields.displayName = "Replacement"
    try await ledger.accept(AWSProfile(fields), origin: trustOrigin, expectedSequence: 2)
    #expect(await ledger.snapshot().profiles.first?.grants.isEmpty == true)
    await #expect(throws: ApprovalError.policyRejected) {
        try await ledger.grant(grant, profileId: fields.profileId, profileRevision: profile.revision,
                               origin: trustOrigin, expectedSequence: 3)
    }
    await #expect(throws: ApprovalError.policyRejected) { try await verify(ledger, request) }
    await #expect(throws: AWSTrustError.staleReview) {
        try await ledger.grant(grant, profileId: fields.profileId, profileRevision: profile.revision, origin: trustOrigin, expectedSequence: 2)
    }
    try await ledger.removeProfile(fields.profileId, origin: trustOrigin, expectedSequence: 3)
    try await ledger.accept(profile, origin: trustOrigin, expectedSequence: 4)
    await #expect(throws: AWSTrustError.staleReview) {
        try await ledger.grant(grant, profileId: fields.profileId, profileRevision: profile.revision, origin: trustOrigin, expectedSequence: 3)
    }
    #expect(await ledger.snapshot().profiles.first?.grants.isEmpty == true)
}
@Test func awsTrustFailedAcceptanceCannotEnableTrust() async throws {
    let (profile, grant, request) = try trustFixture()
    let disk = AWSTestDisk(); await disk.fail(.beforeWrite)
    let ledger = try AWSTrustLedger(archive: .init(), storage: disk)
    await #expect(throws: AWSTrustError.storageUnavailable) {
        try await ledger.accept(profile, origin: trustOrigin, expectedSequence: 0)
    }
    #expect(await ledger.snapshot().profiles.isEmpty)
    #expect(await ledger.hasPendingWrite)
    await #expect(throws: AWSTrustError.storageUnavailable) { try await verify(ledger, request) }
    await #expect(throws: AWSTrustError.storageUnavailable) {
        try await ledger.grant(grant, profileId: profile.fields.profileId, profileRevision: profile.revision, origin: trustOrigin, expectedSequence: 0)
    }
    await disk.fail(nil); try await ledger.flush()
    #expect(await ledger.snapshot().sequence == 1)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(ledger, request) }
    try await ledger.grant(grant, profileId: profile.fields.profileId, profileRevision: profile.revision, origin: trustOrigin, expectedSequence: 1)
    try await verify(ledger, request)
}
@Test func awsTrustUncertainRevocationBlocksAndRetriesExactUpdate() async throws {
    let disk = AWSTestDisk()
    let (ledger, profile, grant, request) = try await acceptedLedger(disk)
    await disk.fail(.afterWrite)
    await #expect(throws: AWSTrustError.storageUnavailable) {
        try await ledger.revokeGrant(grant.requesterId, profileId: profile.fields.profileId,
                                     origin: trustOrigin, expectedSequence: 2)
    }
    await #expect(throws: AWSTrustError.storageUnavailable) { try await verify(ledger, request) }
    let afterCrash = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(afterCrash, request) }
    let uncertain = try #require(await disk.saves.last)
    await disk.fail(nil); try await ledger.flush()
    #expect(await disk.saves.last == uncertain)
    #expect(await ledger.snapshot().sequence == 3)
    #expect(await !ledger.hasPendingWrite)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(ledger, request) }
}
private actor AWSGatedDisk: AWSTrustStorage {
    var saving = false
    var started: CheckedContinuation<Void, Never>?
    var release: CheckedContinuation<Void, Never>?
    func save(_ archive: AWSTrustArchive) async {
        saving = true; started?.resume(); started = nil
        await withCheckedContinuation { release = $0 }
    }
    func waitForSave() async {
        if !saving { await withCheckedContinuation { started = $0 } }
    }
    func finish() { release?.resume(); release = nil }
}
@Test func awsTrustSuspendedSaveExcludesConcurrentChangesAndVerification() async throws {
    let (profile, _, request) = try trustFixture()
    let disk = AWSGatedDisk()
    let ledger = try AWSTrustLedger(archive: .init(), storage: disk)
    let saving = Task { try await ledger.accept(profile, origin: trustOrigin, expectedSequence: 0) }
    await disk.waitForSave()
    await #expect(throws: AWSTrustError.busy) {
        try await ledger.removeProfile(profile.fields.profileId, origin: trustOrigin, expectedSequence: 0)
    }
    await #expect(throws: AWSTrustError.storageUnavailable) { try await verify(ledger, request) }
    #expect(await ledger.snapshot().sequence == 0)
    await disk.finish(); try await saving.value
    #expect(await ledger.snapshot().sequence == 1)
}
@Test func awsTrustArchiveFailsClosedOnCorruption() async throws {
    let disk = AWSTestDisk()
    _ = try await acceptedLedger(disk)
    let bytes = try await disk.load().encoded()
    let base = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    let entries = try #require(base["profiles"] as? [[String: Any]])
    let entry = try #require(entries.first)
    let variants: [[String: Any]] = [
        ["v": 2, "sequence": 0, "profiles": entries],
        ["v": 1, "sequence": 0, "profiles": entries + entries],
        ["v": 1, "sequence": 0, "profiles": entries, "untrusted": true],
        ["v": 1, "sequence": 0, "profiles": [entry.merging(["origin": "offline"]) { _, new in new }]],
        ["v": 1, "sequence": 0, "profiles": [entry.merging(["grants": (entry["grants"] as? [Any] ?? []) + (entry["grants"] as? [Any] ?? [])]) { _, new in new }]],
        ["v": 1, "sequence": 0, "profiles": [entry.merging(["untrusted": true]) { _, new in new }]],
    ]
    for object in variants {
        #expect(throws: (any Error).self) { try AWSTrustArchive.load(JSONSerialization.data(withJSONObject: object)) }
    }
    let text = try #require(String(data: bytes, encoding: .utf8))
    #expect(throws: (any Error).self) { try AWSTrustArchive.load(Data(("{\"v\":1," + text.dropFirst()).utf8)) }
    #expect(throws: (any Error).self) { try AWSTrustArchive.load(Data(repeating: 32, count: 1_048_577)) }
}

@Test func awsTrustFailedRemovalRetainsUncertainStateUntilSaved() async throws {
    let disk = AWSTestDisk()
    let (ledger, profile, _, request) = try await acceptedLedger(disk)
    await disk.fail(.beforeWrite)
    await #expect(throws: AWSTrustError.storageUnavailable) {
        try await ledger.removeProfile(profile.fields.profileId, origin: trustOrigin, expectedSequence: 2)
    }
    await #expect(throws: AWSTrustError.storageUnavailable) { try await verify(ledger, request) }
    // A failed pre-write cannot persist revocation across process loss. The UI
    // must report uncertainty; only a successful save establishes the change.
    let restoredOldState = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    try await verify(restoredOldState, request)
    await disk.fail(nil); try await ledger.flush()
    let removed = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    await #expect(throws: ApprovalError.policyRejected) { try await verify(removed, request) }
}
@Test func awsTrustProfileAndGrantCapacityAndSequenceBounds() async throws {
    let disk = AWSTestDisk()
    _ = try await acceptedLedger(disk)
    let base = try #require(JSONSerialization.jsonObject(with: await disk.load().encoded()) as? [String: Any])
    let entry = try #require((base["profiles"] as? [[String: Any]])?.first)
    let profile = try #require(entry["profile"] as? [String: Any])
    let grant = try #require((entry["grants"] as? [[String: Any]])?.first)
    var tooManyProfiles: [[String: Any]] = []
    for i in 0..<33 {
        var changed = entry; var fields = profile; fields["profileId"] = "profile-\(i)"
        changed["profile"] = fields; tooManyProfiles.append(changed)
    }
    #expect(throws: (any Error).self) {
        try AWSTrustArchive.load(JSONSerialization.data(withJSONObject: base.merging(["profiles": tooManyProfiles]) { _, new in new }))
    }
    let grants = (0..<65).map { i in grant.merging(["requesterId": "requester-\(i)"]) { _, new in new } }
    #expect(throws: (any Error).self) {
        try AWSTrustArchive.load(JSONSerialization.data(withJSONObject:
            base.merging(["profiles": [entry.merging(["grants": grants]) { _, new in new }]]) { _, new in new }))
    }
    let archive = AWSTrustArchive(sequence: UInt64.max, profiles: [])
    let ledger = try AWSTrustLedger(archive: archive, storage: disk)
    let (valid, _, _) = try trustFixture()
    await #expect(throws: AWSTrustError.staleReview) {
        try await ledger.accept(valid, origin: trustOrigin, expectedSequence: UInt64.max)
    }
}
