import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private actor AWSReleaseDisk: AWSReleaseStorage {
    var archive = AWSReleaseArchive()
    var saves = 0
    func save(_ archive: AWSReleaseArchive) throws { saves += 1; self.archive = archive }
}

private func releaseFixture() throws -> (AWSVerifiedRequest, Curve25519.KeyAgreement.PrivateKey, AWSProfile) {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("fixtures/vectors/aws-profile.json")
    let objects = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: root)) as? [[String: Any]])
    let profile = try AWSProfile.load(JSONSerialization.data(withJSONObject: #require(objects.first?["body"])))
    let signer = Curve25519.Signing.PrivateKey()
    let recipient = Curve25519.KeyAgreement.PrivateKey()
    let fields = AWSIntentFields(requestId: "0123456789abcdef0123456789abcdef", nonce: Data(repeating: 1, count: 32),
        audience: "https://broker.example", requesterId: "agent", createdAt: 1000, expiresAt: 1300,
        profileId: profile.fields.profileId, profileRevision: profile.revision, duration: 900,
        reason: "minimum e2e test", recipientKey: recipient.publicKey.rawRepresentation)
    let signature = try signer.signature(for: AWSIntent(fields).message)
    let object: [String: Any] = ["v": 1, "operation": "aws-session", "requestId": fields.requestId,
        "nonce": fields.nonce.base64EncodedString(), "requesterId": fields.requesterId,
        "createdAt": fields.createdAt, "expiresAt": fields.expiresAt, "profileId": fields.profileId,
        "profileRevision": fields.profileRevision.base64EncodedString(), "duration": fields.duration,
        "reason": fields.reason, "recipientKey": fields.recipientKey.base64EncodedString(),
        "intentSignature": signature.base64EncodedString()]
    let request = try AWSRequest.load(JSONSerialization.data(withJSONObject: object), audience: fields.audience)
    let grant = try AWSLocalGrant(profile: profile, requesterId: fields.requesterId,
                                  requesterKey: SSHPublicKey(ed25519: signer.publicKey.rawRepresentation))
    return (try AWSVerifiedRequest(request: request, grant: grant, audience: fields.audience,
                                   serverTime: 1001, now: 1001), recipient, profile)
}

@Test func awsReleaseSealsOnceRetriesSameCiphertextAndDropsItAfterDelivery() async throws {
    let (verified, recipient, profile) = try releaseFixture()
    let disk = AWSReleaseDisk(); let ledger = try AWSReleaseLedger(archive: .init(), storage: disk)
    let calls = LockedCounter()
    let record = try await ledger.approve(verified, acquire: {
        calls.increment()
        return try AWSReleasedCredentials(accessKeyId: "ASIA0123456789ABCDEF",
            secretAccessKey: "synthetic-secret-value", sessionToken: "synthetic-session-token",
            expiration: 1900, roleArn: profile.fields.roleArn)
    }, clock: { 1001 })
    let sealed = try #require(record.sealedResult)
    let plaintext = try SealedAWSCredentials.open(sealed, request: .init(requestId: verified.request.requestId,
        nonce: verified.request.nonce, audience: verified.audience, requesterId: verified.request.requesterId,
        createdAt: verified.request.createdAt, expiresAt: verified.request.expiresAt,
        profileId: verified.request.profileId, profileRevision: verified.request.profileRevision,
        duration: verified.request.duration, reason: verified.request.reason, recipientKey: verified.request.recipientKey),
        privateKey: recipient)
    #expect(String(decoding: plaintext, as: UTF8.self).contains("synthetic-session-token"))
    #expect(!String(decoding: try JSONEncoder().encode(await disk.archive), as: UTF8.self).contains("synthetic-session-token"))
    let retried = try await ledger.approve(verified, acquire: {
        calls.increment(); throw ApprovalError.invalidRequest
    }, clock: { 1002 })
    #expect(retried.sealedResult == sealed)
    #expect(calls.value == 1)
    try await ledger.delivered(record.id, outcome: .acknowledged)
    #expect(await ledger.record(record.id)?.sealedResult == nil)
}

@Test func awsReleaseArchiveRejectsUnknownFields() async throws {
    let disk = AWSReleaseDisk(); let archive = await disk.archive
    var object = try #require(JSONSerialization.jsonObject(with: archive.encoded()) as? [String: Any])
    object["untrusted"] = true
    #expect(throws: (any Error).self) { try AWSReleaseArchive.load(JSONSerialization.data(withJSONObject: object)) }
}

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock(); private var count = 0
    func increment() { lock.lock(); count += 1; lock.unlock() }
    var value: Int { lock.lock(); defer { lock.unlock() }; return count }
}
