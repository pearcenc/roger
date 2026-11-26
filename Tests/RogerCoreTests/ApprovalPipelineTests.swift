import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private func syntheticRequest(account: String = "agent", sources: [String] = ["192.0.2.8/32"], reason: String = "test", created: UInt64 = 1000, expires: UInt64 = 1300, duration: UInt32 = 1200) throws -> (Data, [RequesterIdentity]) {
    let identity = Curve25519.Signing.PrivateKey()
    let leaf = try SSHPublicKey(ed25519: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
    let fields = CertificateIntentFields(requestId: String(repeating: "a", count: 32), audience: "https://broker.example", requesterId: "test-agent", createdAt: created, expiresAt: expires, reason: reason, leafKey: leaf.rawRepresentation, hostId: "test-host", account: account, sourceAddresses: sources, durationSeconds: duration)
    let signature = try identity.signature(for: CertificateIntent(fields).message)
    let body: [String: Any] = ["v": 1, "operation": "ssh", "requestId": fields.requestId, "requesterId": fields.requesterId, "createdAt": created, "expiresAt": expires, "reason": reason, "publicKey": leaf.text, "hostId": fields.hostId, "account": account, "sourceAddresses": sources, "durationSeconds": duration, "intentSignature": signature.base64EncodedString()]
    let requester = RequesterIdentity(id: "test-agent", label: "Test Agent",
        publicKey: try SSHPublicKey(ed25519: identity.publicKey.rawRepresentation).text)
    return (try JSONSerialization.data(withJSONObject: body), [requester])
}

@Test func strictRequestIntake() throws {
    let (body, _) = try syntheticRequest()
    let r = try CertificateRequest.load(body, audience: "https://broker.example")
    #expect(r.account == "agent")
    let duplicate = Data("{\"v\":1,\"\\u0076\":1}".utf8)
    #expect(throws: (any Error).self) { try CertificateRequest.load(duplicate, audience: "https://broker.example") }
    #expect(throws: (any Error).self) { try CertificateRequest.load(Data(repeating: 32, count: 65537), audience: "https://broker.example") }
    let object = try JSONSerialization.jsonObject(with: body) as! [String: Any]
    for (key, value): (String, Any) in [("principal", "attacker"), ("recipientKey", "AA=="), ("v", 2), ("durationSeconds", NSNull()), ("durationSeconds", -1), ("durationSeconds", 0), ("durationSeconds", 299), ("durationSeconds", 21_601), ("durationSeconds", 300.5), ("account", "root;id"), ("sourceAddresses", ["192.0.2.8/24"]), ("publicKey", "-----BEGIN OPENSSH PRIVATE KEY-----")] {
        var changed = object; changed[key] = value
        #expect(throws: (any Error).self) { try CertificateRequest.load(JSONSerialization.data(withJSONObject: changed), audience: "https://broker.example") }
    }
    for key in ["account", "durationSeconds"] {
        var changed = object
        changed.removeValue(forKey: key)
        #expect(throws: (any Error).self) { try CertificateRequest.load(JSONSerialization.data(withJSONObject: changed), audience: "https://broker.example") }
    }
}

@Test func requestDrivenIntentAndClock() throws {
    let (body, policyData) = try syntheticRequest()
    let r = try CertificateRequest.load(body, audience: "https://broker.example")
    let p = policyData
    let review = try CertificateReview(request: r, requesters: p, audience: "https://broker.example", serverTime: 1001, now: 1001)
    #expect(review.principal == "test-host:agent")
    #expect(throws: ApprovalError.expired) { try CertificateReview(request: r, requesters: p, audience: "https://broker.example", serverTime: 1001, now: 1300) }
    #expect(throws: ApprovalError.clockSkew) { try CertificateReview(request: r, requesters: p, audience: "https://broker.example", serverTime: 1001, now: 909) }
    _ = try CertificateReview(request: r, requesters: p, audience: "https://broker.example", serverTime: 910, now: 910)
    let object = try JSONSerialization.jsonObject(with: body) as! [String: Any]
    for (key, value): (String, Any) in [("reason", "tampered"), ("durationSeconds", 21_600)] {
        var changed = object
        changed[key] = value
        #expect(throws: ApprovalError.unknownRequester) { try CertificateReview(request: CertificateRequest.load(JSONSerialization.data(withJSONObject: changed), audience: "https://broker.example"), requesters: p, audience: "https://broker.example", serverTime: 1001, now: 1001) }
    }
    for (account, sources) in [("root", ["192.0.2.8/32"]), ("agent", ["0.0.0.0/0"])] {
        let (b, pd) = try syntheticRequest(account: account, sources: sources)
        let request = try CertificateRequest.load(b, audience: "https://broker.example")
        let review = try CertificateReview(request: request, requesters: pd, audience: "https://broker.example", serverTime: 1001, now: 1001)
        #expect(review.principal == "test-host:" + account)
    }
}

private actor TestSigner: P256MessageSigner {
    private let key = P256.Signing.PrivateKey()
    nonisolated let publicKey: Data
    var count = 0
    let cancel: Bool
    init(cancel: Bool = false) {
        publicKey = key.publicKey.x963Representation
        self.cancel = cancel
    }
    func sign(_ message: Data, reason: String) async throws -> Data {
        count += 1
        if cancel { throw WireError.invalid }
        return try key.signature(for: message).derRepresentation
    }
}
@Test(arguments: [UInt32(300), 1200, 21_600])
func resolvedSigningAndCancellation(duration: UInt32) async throws {
    let (body, policy) = try syntheticRequest(duration: duration)
    let review = try CertificateReview(request: CertificateRequest.load(body, audience: "https://broker.example"), requesters: policy, audience: "https://broker.example", serverTime: 1001, now: 1001)
    let signer = TestSigner()
    let first = try await review.approve(using: signer, now: 1001)
    let second = try await review.approve(using: signer, now: 1002)
    #expect(first.contents.serial != second.contents.serial)
    #expect(first.contents.nonce != second.contents.nonce)
    #expect(first.contents.validAfter == 941 && first.contents.validBefore == 1001 + UInt64(duration))
    #expect(first.contents.sources.values == ["192.0.2.8/32"])
    #expect(await signer.count == 2)
    do { _ = try await review.approve(using: signer, now: 1300); Issue.record("expired request signed") } catch {}
    #expect(await signer.count == 2)
    let cancelled = TestSigner(cancel: true)
    do { _ = try await review.approve(using: cancelled, now: 1001); Issue.record("cancelled signer issued") } catch {}
    #expect(await cancelled.count == 1)
}
@Test func displaySanitization() {
    #expect(DisplayText.sanitize("safe\u{202e}hidden\u{2067}text\n") == "safe�hidden�text�")
}

private actor TestDecisions: DecisionStorage {
    var records: [HistoryRecord] = []
    var retiredRequestIDs = Set<String>()
    var fail = false
    func setFail(_ value: Bool) { fail = value }
    func save(_ archive: DecisionArchive) async throws {
        if fail { throw WireError.invalid }
        self.records = archive.records
        self.retiredRequestIDs = archive.retiredRequestIDs
    }
}
@Test func durableReplayAndFailure() async throws {
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: "https://broker.example")
    let review = try CertificateReview(request: request, requesters: policy, audience: "https://broker.example", serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    await disk.setFail(true)
    do { _ = try await ledger.approve(review, signer: signer, now: 1001); Issue.record("storage failure exported") } catch {}
    #expect(await signer.count == 1)
    await disk.setFail(false)
    let first = try await ledger.approve(review, signer: signer, now: 1002)
    let retry = try await ledger.approve(review, signer: signer, now: 1003)
    #expect(first.certificate == retry.certificate)
    #expect(await signer.count == 1)
    let reloaded = try await ApprovalLedger(records: disk.records, storage: disk)
    let afterRestart = try await reloaded.approve(review, signer: signer, now: 1004)
    #expect(first.certificate == afterRestart.certificate)
    #expect(await signer.count == 1)
    #expect(!first.offline && first.serial != nil && first.caFingerprint != nil)
    try await reloaded.deleteHistory(request.requestId)
    #expect(await reloaded.all().isEmpty)
    do { _ = try await reloaded.approve(review, signer: signer, now: 1005); Issue.record("deleted decision replayed") } catch {}
    #expect(await signer.count == 1)
    let deniedDisk = TestDecisions()
    let denied = try ApprovalLedger(records: [], storage: deniedDisk)
    try await denied.deny(request, note: "  Unicode note\n保留  ", now: 1001)
    #expect(try await denied.record(request.requestId)?.denialReason == "  Unicode note\n保留  ")
    do { _ = try await denied.approve(review, signer: signer, now: 1002); Issue.record("denial reversed") } catch {}
    #expect(await signer.count == 1)
    let cancelled = TestSigner(cancel: true)
    let cancelledLedger = try ApprovalLedger(records: [], storage: disk)
    do { _ = try await cancelledLedger.approve(review, signer: cancelled, now: 1001); Issue.record("cancelled certificate stored") } catch {}
    #expect(await cancelledLedger.all().isEmpty)
}

@Test func sourceCoverageIncludesDisjointAndOverlappingCIDRs() throws {
    #expect(try SourceAddresses(["0.0.0.0/1", "128.0.0.0/1"]).coveredAddressCount == 1 << 32)
    #expect(try SourceAddresses(["192.0.2.0/24", "192.0.2.1/32", "192.0.3.8/32"]).coveredAddressCount == 257)
}

private actor GatedSigner: P256MessageSigner {
    let key = P256.Signing.PrivateKey()
    nonisolated let publicKey: Data
    var started = false
    private var startWaiters: [CheckedContinuation<Void, Never>] = []
    private var release: CheckedContinuation<Void, Never>?
    init() { publicKey = key.publicKey.x963Representation }
    func sign(_ message: Data, reason: String) async throws -> Data {
        started = true
        for waiter in startWaiters { waiter.resume() }; startWaiters = []
        await withCheckedContinuation { release = $0 }
        return try key.signature(for: message).derRepresentation
    }
    func waitForStart() async {
        if started { return }
        await withCheckedContinuation { startWaiters.append($0) }
    }
    func finish() { release?.resume(); release = nil }
}
@Test func concurrentDecisionCannotSignTwice() async throws {
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: "https://broker.example")
    let review = try CertificateReview(request: request, requesters: policy, audience: "https://broker.example", serverTime: 1001, now: 1001)
    let ledger = try ApprovalLedger(records: [], storage: TestDecisions())
    let signer = GatedSigner()
    let first = Task { try await ledger.approve(review, signer: signer, now: 1001) }
    await signer.waitForStart()
    do { _ = try await ledger.approve(review, signer: signer, now: 1002); Issue.record("concurrent approval accepted") } catch {}
    do { try await ledger.deny(request, note: "", now: 1002); Issue.record("concurrent denial accepted") } catch {}
    await signer.finish()
    _ = try await first.value
    #expect(await ledger.all().count == 1)
}

@Test func unacknowledgedDecisionsRecoverWithoutBrokerPendingEntry() async throws {
    let origin = "https://broker.example"
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, requesters: policy, audience: origin, serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    let signed = try await ledger.approve(review, signer: signer, now: 1001)
    #expect(signed.isDurable && signed.needsDelivery)
    // Model a process restart after the broker committed but its HTTP reply was lost.
    // Recovery must not depend on the broker still listing this ID as pending, or
    // on the request deadline still being in the future.
    let archive = try await JSONEncoder().encode(DecisionArchive(records: disk.records))
    let decoded = try JSONDecoder().decode(DecisionArchive.self, from: archive)
    #expect(decoded.records.first?.isDurable == true)
    let restarted = try ApprovalLedger(records: decoded.records, storage: disk)
    let recovery = try await restarted.pendingDeliveries(audience: origin)
    #expect(recovery.count == 1 && recovery.first?.certificate == signed.certificate)
    #expect(try await restarted.pendingDeliveries(audience: "https://other.example").isEmpty)
    #expect(await signer.count == 1)
    try await restarted.acknowledge(request.requestId)
    #expect(try await restarted.pendingDeliveries(audience: origin).isEmpty)
    let acknowledged = try await ApprovalLedger(records: disk.records, storage: disk)
    #expect(try await acknowledged.pendingDeliveries(audience: origin).isEmpty)
    #expect(try await acknowledged.record(request.requestId)?.deliveryStatus == .acknowledged)
    #expect(await signer.count == 1)
    // A definitive expiry rejection settles delivery, while retaining revocation data.
    let rejected = try ApprovalLedger(records: [signed], storage: disk)
    try await rejected.delivery(request.requestId, status: "Broker rejected expired upload", outcome: .rejected)
    #expect(try await rejected.pendingDeliveries(audience: origin).isEmpty)
    #expect(try await rejected.record(request.requestId)?.serial == signed.serial)
    #expect(try await rejected.record(request.requestId)?.certificate == signed.certificate)
}

@Test func storageFailureNeverClaimsDurabilityOrAllowsResigning() async throws {
    let origin = "https://broker.example"
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, requesters: policy, audience: origin, serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    await disk.setFail(true)
    do { _ = try await ledger.approve(review, signer: signer, now: 1001); Issue.record("failed storage reported success") } catch {}
    let held = try #require(await ledger.all().first)
    #expect(!held.isDurable && held.certificate != nil)
    #expect(held.deliveryDescription.contains("not saved durably"))
    do { _ = try await ledger.pendingDeliveries(audience: origin); Issue.record("unsaved certificate released for upload") } catch {}
    #expect(await signer.count == 1)
    await disk.setFail(false)
    let recovery = try await ledger.pendingDeliveries(audience: origin)
    #expect(recovery.first?.isDurable == true && recovery.first?.certificate == held.certificate)
    #expect(await signer.count == 1)
    let deniedDisk = TestDecisions()
    let denied = try ApprovalLedger(records: [], storage: deniedDisk)
    await deniedDisk.setFail(true)
    do { try await denied.deny(request, note: "Exact note\n保留", now: 1001, audience: origin); Issue.record("failed denial save reported success") } catch {}
    #expect(await denied.all().first?.isDurable == false)
    do { _ = try await denied.approve(review, signer: signer, now: 1002); Issue.record("failed denial save permitted approval") } catch {}
    await deniedDisk.setFail(false)
    let denialRecovery = try await denied.pendingDeliveries(audience: origin)
    #expect(denialRecovery.first?.denialReason == "Exact note\n保留")
    #expect(denialRecovery.first?.isDurable == true)
    #expect(await signer.count == 1)
}

@Test func failedHistoryDeletionRetryPersistsReplayTombstone() async throws {
    let origin = "https://broker.example"
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, requesters: policy, audience: origin, serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    _ = try await ledger.approve(review, signer: signer, now: 1001)
    await disk.setFail(true)
    do { try await ledger.deleteHistory(request.requestId); Issue.record("failed deletion reported success") } catch {}
    #expect(await disk.records.count == 1)
    await disk.setFail(false)
    try await ledger.deleteHistory(request.requestId)
    #expect(await disk.records.isEmpty)
    #expect(await disk.retiredRequestIDs.contains(request.requestId))
    let restarted = try await ApprovalLedger(records: disk.records, retiredRequestIDs: disk.retiredRequestIDs, storage: disk)
    do { _ = try await restarted.approve(review, signer: signer, now: 1002); Issue.record("deleted request signed again after restart") } catch {}
    #expect(await signer.count == 1)
}

@Test func legacyHistoryRemainsReadableWithoutNetworkReplay() async throws {
    let origin = "https://broker.example"
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, requesters: policy, audience: origin, serverTime: 1001, now: 1001)
    let ledger = try ApprovalLedger(records: [], storage: TestDecisions())
    let signed = try await ledger.approve(review, signer: TestSigner(), now: 1001)
    let encoded = try JSONEncoder().encode(DecisionArchive(records: [signed]))
    var object = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
    var records = object["records"] as! [[String: Any]]
    records[0].removeValue(forKey: "audience")
    records[0].removeValue(forKey: "deliveryStatus")
    records[0]["offline"] = true
    object["records"] = records
    let legacy = try JSONDecoder().decode(DecisionArchive.self, from: JSONSerialization.data(withJSONObject: object))
    #expect(legacy.records.first?.certificate == signed.certificate)
    #expect(legacy.records.first?.isDurable == true)
    let restarted = try ApprovalLedger(records: legacy.records, storage: TestDecisions())
    #expect(try await restarted.pendingDeliveries(audience: origin).isEmpty)
    // Acknowledged records from the first online build also remain settled.
    records[0]["offline"] = false
    records[0]["audience"] = origin
    records[0]["delivery"] = "Broker acknowledged; requester receipt and SSH login unknown"
    object["records"] = records
    let acknowledged = try JSONDecoder().decode(DecisionArchive.self, from: JSONSerialization.data(withJSONObject: object))
    #expect(acknowledged.records.first?.needsDelivery == false)
}

@Test func requesterRegistryScopesTrustAndPersistsRevocation() throws {
    let (body, requesters) = try syntheticRequest()
    let key = try SSHPublicKey(text: requesters[0].publicKey)
    let origin = "https://broker.example"
    let enrollment = try StrictJSON.decode(RequesterEnrollment.self, from: JSONSerialization.data(withJSONObject: [
        "v": 1, "id": "test-agent", "label": "My agent", "publicKey": key.text, "fingerprint": key.fingerprint,
        "state": "pending", "expiresAt": 1300]))
    var trust = try RequesterTrust(origin: origin, enrollment: enrollment, decision: "approved")
    try RequesterRegistry.validate([trust])
    #expect(throws: WireError.invalid) { try RequesterRegistry.validate([trust, trust]) }
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request,
        requesters: RequesterRegistry.active([trust], origin: origin).map(\.identity),
        audience: origin, serverTime: 1001, now: 1001)
    #expect(review.requesterFingerprint == key.fingerprint)
    #expect(RequesterRegistry.active([trust], origin: "https://other.example").isEmpty)
    trust.revoke()
    let restored = try JSONDecoder().decode([RequesterTrust].self, from: JSONEncoder().encode([trust]))
    try RequesterRegistry.validate(restored)
    #expect(throws: ApprovalError.unknownRequester) {
        try CertificateReview(request: request, requesters: RequesterRegistry.active(restored, origin: origin).map(\.identity),
            audience: origin, serverTime: 1001, now: 1001)
    }
}
