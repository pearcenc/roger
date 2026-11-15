import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private func secretFixture(item: Bool = true) throws -> (SecretReview, Curve25519.KeyAgreement.PrivateKey, Data, Data) {
    let identity = Curve25519.Signing.PrivateKey()
    let recipient = Curve25519.KeyAgreement.PrivateKey()
    let fields = SecretIntentFields(requestId: String(repeating: "b", count: 32), audience: "https://broker.example", requesterId: "agent", createdAt: 1000, expiresAt: 1300, reason: "test", hostId: "vault", recipientKey: recipient.publicKey.rawRepresentation, itemId: item ? "item" : nil, itemName: item ? "Canary" : nil)
    var body: [String: Any] = ["v": 1, "requestId": fields.requestId, "requesterId": fields.requesterId, "createdAt": 1000, "expiresAt": 1300, "reason": "test", "hostId": "vault", "recipientKey": fields.recipientKey.base64EncodedString(), "intentSignature": try identity.signature(for: SecretIntent(fields).message).base64EncodedString()]
    if item { body["itemId"] = "item"; body["itemName"] = "Canary" }
    let data = try JSONSerialization.data(withJSONObject: body)
    let policyData = try JSONSerialization.data(withJSONObject: ["v": 1, "requesters": [["id": "agent", "label": "Agent", "publicKey": try SSHPublicKey(ed25519: identity.publicKey.rawRepresentation).text]], "hosts": [["id": "vault", "name": "Vault", "kind": "vault", "vaultId": "vault-id", "requesters": [["id": "agent"]]]]])
    let review = try SecretReview(request: StrictJSON.decode(SecretRequest.self, from: data), policy: PhonePolicy.load(policyData), audience: fields.audience, serverTime: 1001, now: 1001)
    return (review, recipient, data, policyData)
}
private actor SecretDisk: SecretDecisionStorage {
    var archive = SecretArchive()
    var saves = 0
    var failOn: Int?
    func fail(_ n: Int?) { failOn = n }
    func save(_ archive: SecretArchive) throws {
        saves += 1
        if saves == failOn { throw WireError.invalid }
        self.archive = archive
    }
}
private actor SecretReader: VaultReading {
    var reads = 0
    let name: String
    let failure: SecretReadFailure?
    init(name: String = "Canary", failure: SecretReadFailure? = nil) { self.name = name; self.failure = failure }
    func item(vaultID: String, itemID: String, reason: String) throws -> VaultItem {
        reads += 1
        if let failure { throw failure }
        return VaultItem(overview: .init(id: itemID, name: name, category: "APICredential", vaultID: vaultID), notes: "", fields: [.init(id: "credential", label: "credential", type: "Concealed", section: "", value: "ROGER-CANARY-SECRET")])
    }
    func overviews(vaultID: String, reason: String) throws -> [VaultItemOverview] {
        reads += 1
        if let failure { throw failure }
        return [.init(id: "item", name: "Canary", category: "APICredential", vaultID: vaultID)]
    }
}
@Test func secretIntakeRejectsMixedNullAndTamperedRequests() throws {
    let (review, _, data, policy) = try secretFixture()
    _ = try StrictJSON.decode(ApprovalRequest.self, from: data)
    var object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
    for (key, value): (String, Any) in [("itemName", NSNull()), ("account", "root"), ("recipientKey", "AA=="), ("intentSignature", "AA==")] {
        var changed = object; changed[key] = value
        #expect(throws: (any Error).self) { try StrictJSON.decode(ApprovalRequest.self, from: JSONSerialization.data(withJSONObject: changed)) }
    }
    object["reason"] = "tampered"
    let changed = try StrictJSON.decode(SecretRequest.self, from: JSONSerialization.data(withJSONObject: object))
    #expect(throws: ApprovalError.unknownRequester) { try SecretReview(request: changed, policy: PhonePolicy.load(policy), audience: review.audience, serverTime: 1001, now: 1001) }
    #expect(throws: (any Error).self) { try SecretReview(request: review.request, policy: PhonePolicy.load(policy), audience: "https://other.example", serverTime: 1001, now: 1001) }
    #expect(throws: ApprovalError.clockSkew) { try SecretReview(request: review.request, policy: PhonePolicy.load(policy), audience: review.audience, serverTime: 1, now: 1001) }
}
@Test func secretApprovalSealsOnceRetriesAndDeletesCiphertext() async throws {
    let (review, key, _, _) = try secretFixture()
    let disk = SecretDisk(); let reader = SecretReader()
    let ledger = try SecretLedger(archive: .init(), storage: disk)
    let record = try await ledger.approve(review, reader: reader, digest: "policy", clock: { 1001 })
    let sealed = try #require(record.sealedResult)
    let plaintext = try SealedSecret.open(sealed, request: review.request.fields(audience: review.audience), privateKey: key)
    #expect(String(decoding: plaintext, as: UTF8.self).contains("ROGER-CANARY-SECRET"))
    let archive = await disk.archive
    #expect(!String(decoding: try JSONEncoder().encode(archive), as: UTF8.self).contains("ROGER-CANARY-SECRET"))
    let retried = try await ledger.approve(review, reader: reader, digest: "policy", clock: { 1002 })
    #expect(retried.sealedResult == sealed)
    #expect(await reader.reads == 1)
    let restarted = try SecretLedger(archive: archive, storage: disk)
    #expect(try await restarted.pending(audience: review.audience, now: 1002).first?.sealedResult == sealed)
    try await restarted.delivered(record.id, outcome: .acknowledged)
    #expect(await restarted.record(record.id)?.sealedResult == nil)
    #expect(await restarted.record(record.id)?.sealedDigest == PhonePolicy.digest(sealed))
    try await ledger.expire(1300)
    #expect(await ledger.record(record.id)?.sealedResult == nil)
}
@Test func secretSaveFailureNeverReadsTwiceOrUploadsUndurableResult() async throws {
    let (review, _, _, _) = try secretFixture()
    let disk = SecretDisk(); await disk.fail(2)
    let reader = SecretReader(); let ledger = try SecretLedger(archive: .init(), storage: disk)
    await #expect(throws: (any Error).self) { try await ledger.approve(review, reader: reader, digest: "p", clock: { 1001 }) }
    #expect(await ledger.record(review.request.id)?.sealedResult != nil)
    #expect(await disk.archive.records.first?.decision == nil)
    let recovered = try await ledger.approve(review, reader: reader, digest: "p", clock: { 1002 })
    #expect(recovered.sealedResult != nil)
    #expect(await reader.reads == 1)
}
@Test func secretFailureFinalityAndDenialReadNothing() async throws {
    let (review, _, _, _) = try secretFixture()
    for failure in [SecretReadFailure.notFound, .network, .cancelled] {
        let ledger = try SecretLedger(archive: .init(), storage: SecretDisk())
        let reader = SecretReader(failure: failure)
        if failure == .notFound {
            let record = try await ledger.approve(review, reader: reader, digest: "p", clock: { 1001 })
            #expect(record.denialCode == "item_not_found" && record.sealedResult == nil)
        } else {
            await #expect(throws: failure) { try await ledger.approve(review, reader: reader, digest: "p", clock: { 1001 }) }
            #expect(await ledger.record(review.request.id)?.decision == nil)
        }
    }
    let ledger = try SecretLedger(archive: .init(), storage: SecretDisk())
    let reader = SecretReader(name: "Renamed")
    let record = try await ledger.approve(review, reader: reader, digest: "p", clock: { 1001 })
    #expect(record.denialCode == "name_mismatch" && record.sealedResult == nil)
    let denied = try SecretLedger(archive: .init(), storage: SecretDisk())
    _ = try await denied.deny(review.request, audience: review.audience, digest: "p", note: "No", now: 1001)
    await #expect(throws: ApprovalError.alreadyDecided) { try await denied.deny(review.request, audience: review.audience, digest: "p", note: "", now: 1002) }
    #expect(await reader.reads == 1)
}
@Test func secretListAndRetiredRequests() async throws {
    let (review, key, _, _) = try secretFixture(item: false)
    let ledger = try SecretLedger(archive: .init(), storage: SecretDisk())
    let reader = SecretReader()
    let record = try await ledger.approve(review, reader: reader, digest: "p", clock: { 1001 })
    let plaintext = try SealedSecret.open(#require(record.sealedResult), request: review.request.fields(audience: review.audience), privateKey: key)
    #expect(!String(decoding: plaintext, as: UTF8.self).contains("credential"))
    try await ledger.delete(record.id)
    await #expect(throws: ApprovalError.alreadyDecided) { try await ledger.approve(review, reader: reader, digest: "p", clock: { 1002 }) }
    #expect(await reader.reads == 1)
}

private final class ApprovalClock: @unchecked Sendable {
    private let lock = NSLock()
    private var time: UInt64 = 1001
    func now() -> UInt64 { lock.lock(); defer { lock.unlock() }; return time }
    func expire() { lock.lock(); defer { lock.unlock() }; time = 1300 }
}
private struct ExpiringReader: VaultReading {
    let clock: ApprovalClock
    let reader: SecretReader
    func item(vaultID: String, itemID: String, reason: String) async throws -> VaultItem {
        let item = try await reader.item(vaultID: vaultID, itemID: itemID, reason: reason)
        clock.expire(); return item
    }
    func overviews(vaultID: String, reason: String) async throws -> [VaultItemOverview] {
        let items = try await reader.overviews(vaultID: vaultID, reason: reason)
        clock.expire(); return items
    }
}
@Test func secretExpiryDuringReadNeverSealsOrDelivers() async throws {
    for item in [false, true] {
        let (review, _, _, _) = try secretFixture(item: item)
        let ledger = try SecretLedger(archive: .init(), storage: SecretDisk())
        let clock = ApprovalClock()
        let reader = ExpiringReader(clock: clock, reader: SecretReader())
        await #expect(throws: ApprovalError.expired) {
            try await ledger.approve(review, reader: reader, digest: "p", clock: { clock.now() })
        }
        let record = await ledger.record(review.request.id)
        #expect(record?.decision == nil && record?.sealedResult == nil)
        #expect(record?.attempts.last?.outcome == "expired")
        #expect(try await ledger.pending(audience: review.audience, now: 1300).isEmpty)
    }
}
@Test func secretReadRequiresDurableAttemptAndListNotFoundIsRetryable() async throws {
    let (review, _, _, _) = try secretFixture(item: false)
    let disk = SecretDisk(); await disk.fail(1)
    let reader = SecretReader()
    let ledger = try SecretLedger(archive: .init(), storage: disk)
    await #expect(throws: (any Error).self) { try await ledger.approve(review, reader: reader, digest: "p", clock: { 1001 }) }
    #expect(await reader.reads == 0)
    let missing = SecretReader(failure: .notFound)
    await #expect(throws: SecretReadFailure.notFound) { try await ledger.approve(review, reader: missing, digest: "p", clock: { 1001 }) }
    #expect(await ledger.record(review.request.id)?.decision == nil)
    let record = try await ledger.approve(review, reader: reader, digest: "p", clock: { 1002 })
    #expect(record.sealedResult != nil)
    #expect(await reader.reads == 1)
}
@Test func phoneEnrollmentCanExplicitlyGrantVaultAccess() throws {
    let (_, _, _, data) = try secretFixture()
    let key = try SSHPublicKey(ed25519: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
    let enrollment = try StrictJSON.decode(RequesterEnrollment.self, from: JSONSerialization.data(withJSONObject: [
        "v": 1, "id": "secret-test", "label": "Secret test", "publicKey": key.text,
        "fingerprint": key.fingerprint, "state": "pending", "hosts": [String](),
    ]))
    let trust = try RequesterTrust(origin: "https://broker.example", enrollment: enrollment, decision: "approved", hosts: ["vault"])
    let p = try PhonePolicy.load(data).enrolling([trust], origin: "https://broker.example")
    #expect(p.hosts.first?.requesters.contains(where: { $0.id == "secret-test" }) == true)
    let other = try PhonePolicy.load(data).enrolling([trust], origin: "https://other.example")
    #expect(!other.requesters.contains(where: { $0.id == "secret-test" }))
}
