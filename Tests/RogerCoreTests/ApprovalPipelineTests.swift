import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private let approvalFixtureRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

private func syntheticRequest(account: String = "agent", sources: [String] = ["192.0.2.8/32"], reason: String = "test", created: UInt64 = 1000, expires: UInt64 = 1300, duration: UInt32 = 1200) throws -> (Data, Data) {
    let identity = Curve25519.Signing.PrivateKey()
    let leaf = try SSHPublicKey(ed25519: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
    let fields = CertificateIntentFields(requestId: String(repeating: "a", count: 32), audience: "https://broker.example", requesterId: "test-agent", createdAt: created, expiresAt: expires, reason: reason, leafKey: leaf.rawRepresentation, hostId: "test-host", account: account, sourceAddresses: sources, durationSeconds: duration)
    let signature = try identity.signature(for: CertificateIntent(fields).message)
    let body: [String: Any] = ["v": 1, "requestId": fields.requestId, "requesterId": fields.requesterId, "createdAt": created, "expiresAt": expires, "reason": reason, "publicKey": leaf.text, "hostId": fields.hostId, "account": account, "sourceAddresses": sources, "durationSeconds": duration, "intentSignature": signature.base64EncodedString()]
    var policy = try JSONSerialization.jsonObject(with: Data(contentsOf: approvalFixtureRoot.appendingPathComponent("fixtures/policy/valid/populated.json"))) as! [String: Any]
    policy["requesters"] = [["id": "test-agent", "label": "Test Agent", "publicKey": try SSHPublicKey(ed25519: identity.publicKey.rawRepresentation).text]]
    return (try JSONSerialization.data(withJSONObject: body), try JSONSerialization.data(withJSONObject: policy))
}

@Test func policyFixtureValidation() throws {
    for name in ["absent", "null", "empty", "populated", "1-vaults", "2-vaults"] {
        _ = try PhonePolicy.load(Data(contentsOf: approvalFixtureRoot.appendingPathComponent("fixtures/policy/valid/\(name).json")))
    }
    for name in ["legacy-prefix", "token-member", "unknown-requester"] {
        #expect(throws: (any Error).self) { try PhonePolicy.load(Data(contentsOf: approvalFixtureRoot.appendingPathComponent("fixtures/policy/invalid/\(name).json"))) }
    }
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

@Test func policyGuardrailsAndIntent() throws {
    let (body, policyData) = try syntheticRequest()
    let r = try CertificateRequest.load(body, audience: "https://broker.example")
    let p = try PhonePolicy.load(policyData)
    let review = try CertificateReview(request: r, policy: p, audience: "https://broker.example", serverTime: 1001, now: 1001)
    #expect(review.principal == "test-host:agent")
    #expect(throws: ApprovalError.expired) { try CertificateReview(request: r, policy: p, audience: "https://broker.example", serverTime: 1001, now: 1300) }
    #expect(throws: ApprovalError.clockSkew) { try CertificateReview(request: r, policy: p, audience: "https://broker.example", serverTime: 1001, now: 909) }
    _ = try CertificateReview(request: r, policy: p, audience: "https://broker.example", serverTime: 910, now: 910)
    let object = try JSONSerialization.jsonObject(with: body) as! [String: Any]
    for (key, value): (String, Any) in [("reason", "tampered"), ("durationSeconds", 21_600)] {
        var changed = object
        changed[key] = value
        #expect(throws: ApprovalError.unknownRequester) { try CertificateReview(request: CertificateRequest.load(JSONSerialization.data(withJSONObject: changed), audience: "https://broker.example"), policy: p, audience: "https://broker.example", serverTime: 1001, now: 1001) }
    }
    for (account, sources) in [("root", ["192.0.2.8/32"]), ("agent", ["0.0.0.0/0"])] {
        let (b, pd) = try syntheticRequest(account: account, sources: sources)
        #expect(throws: ApprovalError.policyRejected) { try CertificateReview(request: CertificateRequest.load(b, audience: "https://broker.example"), policy: PhonePolicy.load(pd), audience: "https://broker.example", serverTime: 1001, now: 1001) }
    }
    #expect(try SourceAddresses.contains("192.0.2.0/24", "192.0.2.8/32"))
    #expect(try !SourceAddresses.contains("192.0.2.0/24", "192.0.0.0/16"))
    #expect(try SourceAddresses.contains("0.0.0.0/0", "192.0.2.0/24"))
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
    let review = try CertificateReview(request: CertificateRequest.load(body, audience: "https://broker.example"), policy: PhonePolicy.load(policy), audience: "https://broker.example", serverTime: 1001, now: 1001)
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
    let review = try CertificateReview(request: request, policy: PhonePolicy.load(policy), audience: "https://broker.example", serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    await disk.setFail(true)
    do { _ = try await ledger.approve(review, signer: signer, digest: "test", now: 1001); Issue.record("storage failure exported") } catch {}
    #expect(await signer.count == 1)
    await disk.setFail(false)
    let first = try await ledger.approve(review, signer: signer, digest: "test", now: 1002)
    let retry = try await ledger.approve(review, signer: signer, digest: "test", now: 1003)
    #expect(first.certificate == retry.certificate)
    #expect(await signer.count == 1)
    let reloaded = try await ApprovalLedger(records: disk.records, storage: disk)
    let afterRestart = try await reloaded.approve(review, signer: signer, digest: "different", now: 1004)
    #expect(first.certificate == afterRestart.certificate)
    #expect(await signer.count == 1)
    #expect(!first.offline && first.serial != nil && first.caFingerprint != nil)
    try await reloaded.deleteHistory(request.requestId)
    #expect(await reloaded.all().isEmpty)
    do { _ = try await reloaded.approve(review, signer: signer, digest: "test", now: 1005); Issue.record("deleted decision replayed") } catch {}
    #expect(await signer.count == 1)
    let deniedDisk = TestDecisions()
    let denied = try ApprovalLedger(records: [], storage: deniedDisk)
    try await denied.deny(request, digest: "test", note: "  Unicode note\n保留  ", now: 1001)
    #expect(try await denied.record(request.requestId)?.denialReason == "  Unicode note\n保留  ")
    do { _ = try await denied.approve(review, signer: signer, digest: "test", now: 1002); Issue.record("denial reversed") } catch {}
    #expect(await signer.count == 1)
    let cancelled = TestSigner(cancel: true)
    let cancelledLedger = try ApprovalLedger(records: [], storage: disk)
    do { _ = try await cancelledLedger.approve(review, signer: cancelled, digest: "test", now: 1001); Issue.record("cancelled certificate stored") } catch {}
    #expect(await cancelledLedger.all().isEmpty)
}

@Test func optionalGuardrailSemanticsAndPolicyRejection() throws {
    let (body, policyData) = try syntheticRequest(account: "root", sources: ["0.0.0.0/0"])
    let request = try CertificateRequest.load(body, audience: "https://broker.example")
    let object = try JSONSerialization.jsonObject(with: policyData) as! [String: Any]
    func withAccess(_ access: [String: Any]) throws -> PhonePolicy {
        var p = object
        var hosts = p["hosts"] as! [[String: Any]]
        hosts[0]["requesters"] = [access]
        p["hosts"] = hosts
        return try PhonePolicy.load(JSONSerialization.data(withJSONObject: p))
    }
    _ = try CertificateReview(request: request, policy: withAccess(["id": "test-agent"]), audience: "https://broker.example", serverTime: 1001, now: 1001)
    _ = try CertificateReview(request: request, policy: withAccess(["id": "test-agent", "allowedAccounts": NSNull(), "allowedSourceCIDRs": NSNull()]), audience: "https://broker.example", serverTime: 1001, now: 1001)
    for key in ["allowedAccounts", "allowedSourceCIDRs"] {
        #expect(throws: ApprovalError.policyRejected) { try CertificateReview(request: request, policy: withAccess(["id": "test-agent", key: []]), audience: "https://broker.example", serverTime: 1001, now: 1001) }
    }
    for key in ["token", "allowedPrincipals", "principal"] {
        #expect(throws: (any Error).self) { try withAccess(["id": "test-agent", key: "untrusted"]) }
    }
    var duplicate = object
    var hosts = duplicate["hosts"] as! [[String: Any]]
    hosts.append(hosts[0]); duplicate["hosts"] = hosts
    #expect(throws: (any Error).self) { try PhonePolicy.load(JSONSerialization.data(withJSONObject: duplicate)) }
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
    let review = try CertificateReview(request: request, policy: PhonePolicy.load(policy), audience: "https://broker.example", serverTime: 1001, now: 1001)
    let ledger = try ApprovalLedger(records: [], storage: TestDecisions())
    let signer = GatedSigner()
    let first = Task { try await ledger.approve(review, signer: signer, digest: "test", now: 1001) }
    await signer.waitForStart()
    do { _ = try await ledger.approve(review, signer: signer, digest: "test", now: 1002); Issue.record("concurrent approval accepted") } catch {}
    do { try await ledger.deny(request, digest: "test", note: "", now: 1002); Issue.record("concurrent denial accepted") } catch {}
    await signer.finish()
    _ = try await first.value
    #expect(await ledger.all().count == 1)
}

@Test func unacknowledgedDecisionsRecoverWithoutBrokerPendingEntry() async throws {
    let origin = "https://broker.example"
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, policy: PhonePolicy.load(policy), audience: origin, serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    let signed = try await ledger.approve(review, signer: signer, digest: "test", now: 1001)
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
    let review = try CertificateReview(request: request, policy: PhonePolicy.load(policy), audience: origin, serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    await disk.setFail(true)
    do { _ = try await ledger.approve(review, signer: signer, digest: "test", now: 1001); Issue.record("failed storage reported success") } catch {}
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
    do { try await denied.deny(request, digest: "test", note: "Exact note\n保留", now: 1001, audience: origin); Issue.record("failed denial save reported success") } catch {}
    #expect(await denied.all().first?.isDurable == false)
    do { _ = try await denied.approve(review, signer: signer, digest: "test", now: 1002); Issue.record("failed denial save permitted approval") } catch {}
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
    let review = try CertificateReview(request: request, policy: PhonePolicy.load(policy), audience: origin, serverTime: 1001, now: 1001)
    let disk = TestDecisions()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signer = TestSigner()
    _ = try await ledger.approve(review, signer: signer, digest: "test", now: 1001)
    await disk.setFail(true)
    do { try await ledger.deleteHistory(request.requestId); Issue.record("failed deletion reported success") } catch {}
    #expect(await disk.records.count == 1)
    await disk.setFail(false)
    try await ledger.deleteHistory(request.requestId)
    #expect(await disk.records.isEmpty)
    #expect(await disk.retiredRequestIDs.contains(request.requestId))
    let restarted = try await ApprovalLedger(records: disk.records, retiredRequestIDs: disk.retiredRequestIDs, storage: disk)
    do { _ = try await restarted.approve(review, signer: signer, digest: "test", now: 1002); Issue.record("deleted request signed again after restart") } catch {}
    #expect(await signer.count == 1)
}

@Test func legacyHistoryRemainsReadableWithoutNetworkReplay() async throws {
    let origin = "https://broker.example"
    let (body, policy) = try syntheticRequest()
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, policy: PhonePolicy.load(policy), audience: origin, serverTime: 1001, now: 1001)
    let ledger = try ApprovalLedger(records: [], storage: TestDecisions())
    let signed = try await ledger.approve(review, signer: TestSigner(), digest: "test", now: 1001)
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

@Test func dynamicRequesterLocalTrust() throws {
    let (body, data) = try syntheticRequest()
    var baseObject = try JSONSerialization.jsonObject(with: data) as! [String: Any]
    let requester = (baseObject["requesters"] as! [[String: Any]])[0]
    let key = try SSHPublicKey(text: requester["publicKey"] as! String)
    // The host exists in the bundle; the new requester does not.
    baseObject["requesters"] = [] as [[String: Any]]
    var hosts = baseObject["hosts"] as! [[String: Any]]
    hosts[0]["requesters"] = [] as [[String: Any]]; baseObject["hosts"] = hosts
    let base = try PhonePolicy.load(JSONSerialization.data(withJSONObject: baseObject))
    let enrollment = try StrictJSON.decode(RequesterEnrollment.self, from: JSONSerialization.data(withJSONObject: [
        "v": 1, "id": "test-agent", "label": "My agent", "publicKey": key.text, "fingerprint": key.fingerprint,
        "state": "pending", "hosts": [] as [String]]))
    let origin = "https://broker.example"
    let trust = try RequesterTrust(origin: origin, enrollment: enrollment, decision: "approved", hosts: ["test-host"])
    let restored = try JSONDecoder().decode([RequesterTrust].self, from: JSONEncoder().encode([trust]))
    let approved = try base.enrolling(restored, origin: origin)
    let request = try CertificateRequest.load(body, audience: origin)
    let review = try CertificateReview(request: request, policy: approved, audience: origin, serverTime: 1001, now: 1001)
    #expect(review.principal == "test-host:agent")
    #expect(review.requester.label == "My agent")
    #expect(try base.enrolling(restored, origin: "https://another.example").requesters.isEmpty)
    let denied = try RequesterTrust(origin: origin, enrollment: enrollment, decision: "denied", hosts: [])
    #expect(try base.enrolling([denied], origin: origin).requesters.isEmpty)
    #expect(throws: (any Error).self) { try base.enrolling([trust, trust], origin: origin) }
    // The exact bundled identity is confirmed, not added a second time.
    #expect(try PhonePolicy.load(data).enrolling([trust], origin: origin).requesters.count == 1)
    let unknownHost = try RequesterTrust(origin: origin, enrollment: enrollment, decision: "approved", hosts: ["unknown"])
    #expect(throws: (any Error).self) { try base.enrolling([unknownHost], origin: origin) }
    #expect(throws: (any Error).self) { try RequesterTrust(origin: origin, enrollment: enrollment, decision: "approved", hosts: []) }
}

@Test func bundledRequesterEnrollmentKeepsGuardrails() throws {
    let (_, data) = try syntheticRequest()
    var object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
    let requester = (object["requesters"] as! [[String: Any]])[0]
    let id = requester["id"] as! String
    let key = try SSHPublicKey(text: requester["publicKey"] as! String)
    var hosts = object["hosts"] as! [[String: Any]]
    hosts[0]["requesters"] = [["id": id, "allowedAccounts": ["agent"], "allowedSourceCIDRs": ["192.0.2.7/32"]]]
    hosts.append(["id": "second-host", "name": "Second", "kind": "ssh", "requesters": [["id": id]]])
    hosts.append(["id": "third-host", "name": "Third", "kind": "ssh", "requesters": [] as [[String: Any]]])
    hosts = [hosts[0]] + hosts.suffix(2)
    object["hosts"] = hosts
    let base = try PhonePolicy.load(JSONSerialization.data(withJSONObject: object))
    let first = base.hosts[0].id
    let origin = "https://broker.example"
    func enrollment(_ key: SSHPublicKey) throws -> RequesterEnrollment {
        try StrictJSON.decode(RequesterEnrollment.self, from: JSONSerialization.data(withJSONObject: [
            "v": 1, "id": id, "label": "Self-proposed name", "publicKey": key.text, "fingerprint": key.fingerprint,
            "state": "pending", "hosts": [] as [String]]))
    }
    // Approval confirms the bundled identity: label and guardrails stay bundled,
    // and a host left unapproved loses its bundled entry.
    let approved = try RequesterTrust(origin: origin, enrollment: enrollment(key), decision: "approved", hosts: [first])
    let policy = try base.enrolling([approved], origin: origin)
    #expect(policy.requesters.count == 1 && policy.requesters[0].label == requester["label"] as? String)
    #expect(policy.hosts[0].requesters.count == 1)
    #expect(policy.hosts[0].requesters[0].allowedAccounts == ["agent"])
    #expect(policy.hosts[0].requesters[0].allowedSourceCIDRs == ["192.0.2.7/32"])
    #expect(policy.hosts[1].requesters.isEmpty)
    // Approval cannot add a host the bundle did not grant, and cannot repeat.
    let widened = try RequesterTrust(origin: origin, enrollment: enrollment(key), decision: "approved", hosts: [first, "third-host"].sorted())
    #expect(throws: (any Error).self) { try base.enrolling([widened], origin: origin) }
    #expect(throws: (any Error).self) { try base.enrolling([approved, approved], origin: origin) }
    // Denial removes the bundled identity and every host entry.
    let denied = try RequesterTrust(origin: origin, enrollment: enrollment(key), decision: "denied", hosts: [])
    let refused = try base.enrolling([denied], origin: origin)
    #expect(refused.requesters.isEmpty && refused.hosts.allSatisfy { $0.requesters.isEmpty })
    // The same ID under another key is never a confirmation.
    let other = try SSHPublicKey(ed25519: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
    let impostor = try RequesterTrust(origin: origin, enrollment: enrollment(other), decision: "approved", hosts: [first])
    #expect(throws: (any Error).self) { try base.enrolling([impostor], origin: origin) }
    // Another origin's decision leaves the bundle untouched.
    #expect(try base.enrolling([denied], origin: "https://another.example").requesters.count == 1)
}
