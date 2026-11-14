import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private actor SoftwarePhoneSigner: P256MessageSigner {
    private let key: P256.Signing.PrivateKey
    nonisolated let publicKey: Data
    private(set) var count = 0
    init(key: P256.Signing.PrivateKey) { self.key = key; publicKey = key.publicKey.x963Representation }
    func sign(_ message: Data, reason: String) async throws -> Data {
        count += 1
        return try key.signature(for: message).derRepresentation
    }
}
private actor SoftwarePhoneHistory: DecisionStorage {
    let url: URL
    init(url: URL) { self.url = url }
    func save(_ archive: DecisionArchive) async throws {
        try JSONEncoder().encode(archive).write(to: url, options: .atomic)
    }
    func load() throws -> DecisionArchive { try JSONDecoder().decode(DecisionArchive.self, from: Data(contentsOf: url)) }
}
private final class TestNoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) { completionHandler(nil) }
}

/// Opt-in real broker/Swift/sshd proof. Software CA private bytes stay in this process.
@Test func onlineSoftwarePhone() async throws {
    let environment = ProcessInfo.processInfo.environment
    guard let origin = environment["ROGER_ONLINE_BROKER"] else { return }
    let directory = URL(fileURLWithPath: try #require(environment["ROGER_ONLINE_DIRECTORY"]))
    let ca = SoftwarePhoneSigner(key: P256.Signing.PrivateKey())
    let publicCA = try SSHPublicKey(p256: ca.publicKey)
    let transport = P256.Signing.PrivateKey()
    let transportPublic = try SSHPublicKey(p256: transport.publicKey.x963Representation)
    try Data((publicCA.text + "\n").utf8).write(to: directory.appendingPathComponent("ca.pub"))
    let deadline = Date().addingTimeInterval(120)
    while !FileManager.default.fileExists(atPath: directory.appendingPathComponent("broker-ready").path) {
        guard Date() < deadline else { throw WireError.invalid }
        try await Task.sleep(for: .milliseconds(100))
    }
    let session = URLSession(configuration: .ephemeral, delegate: TestNoRedirects(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    func call(_ method: String, _ path: String, body: Data = Data()) async throws -> Data {
        let timestamp = UInt64(Date().timeIntervalSince1970)
        let message = try HTTPAuthMessage(.init(audience: origin, key: transportPublic.fingerprint,
            method: method, target: path, ts: timestamp, body: body))
        let signature = try transport.signature(for: message.message).rawRepresentation
        var request = URLRequest(url: try #require(URL(string: origin + path)))
        request.httpMethod = method; request.timeoutInterval = 15
        if !body.isEmpty { request.httpBody = body; request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        request.setValue("Roger1 key=\"\(transportPublic.fingerprint)\", ts=\"\(timestamp)\", sig=\"\(signature.base64EncodedString())\"", forHTTPHeaderField: "Authorization")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), data.count <= 65536 else { throw WireError.invalid }
        return data
    }
    struct Registration: Encodable { let v = 1; let deviceLabel: String; let transportKey: String; let caKey: String }
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    _ = try await call("POST", "/v1/phones", body: encoder.encode(Registration(deviceLabel: "Swift test phone", transportKey: transportPublic.text, caKey: publicCA.text)))
    try Data().write(to: directory.appendingPathComponent("registered"))
    struct Queue: Decodable {
        struct Entry: Decodable { let requestId: String; let createdAt: UInt64; let expiresAt: UInt64 }
        let v: Int; let serverTime: UInt64; let approvals: [Entry]
    }
    let basePolicy = try PhonePolicy.load(Data(contentsOf: directory.appendingPathComponent("policy.json")))
    #expect(basePolicy.requesters.isEmpty)
    struct EnrollmentQueue: Decodable { let v: Int; let enrollments: [RequesterEnrollment] }
    struct EnrollmentDecision: Encodable { let v = 1; let decision = "approved"; let hosts = ["test-host"] }
    var trusts: [RequesterTrust] = []
    var requestID: String?
    while Date() < deadline {
        let enrollments = try StrictJSON.decode(EnrollmentQueue.self, from: await call("GET", "/v1/enrollments"))
        if let enrollment = enrollments.enrollments.first {
            let trust = try RequesterTrust(origin: origin, enrollment: enrollment, decision: "approved", hosts: ["test-host"])
            let url = directory.appendingPathComponent("phone-requesters.json")
            try encoder.encode([trust]).write(to: url, options: .atomic)
            trusts = try JSONDecoder().decode([RequesterTrust].self, from: Data(contentsOf: url))
            _ = try basePolicy.enrolling(trusts, origin: origin)
            let decision = try encoder.encode(EnrollmentDecision())
            // Commit, discard the acknowledgment, reload local trust and replay.
            _ = try await call("POST", "/v1/enrollments/" + enrollment.id + "/result", body: decision)
            let after = try StrictJSON.decode(EnrollmentQueue.self, from: await call("GET", "/v1/enrollments"))
            #expect(after.enrollments.isEmpty)
            trusts = try JSONDecoder().decode([RequesterTrust].self, from: Data(contentsOf: url))
            let acknowledged = try StrictJSON.decode(RequesterEnrollment.self, from: await call("POST", "/v1/enrollments/" + enrollment.id + "/result", body: decision))
            #expect(acknowledged.state == "approved" && acknowledged.publicKey == enrollment.publicKey && acknowledged.hosts == ["test-host"])
        }
        let queue = try StrictJSON.decode(Queue.self, from: await call("GET", "/v1/approvals"))
        if let entry = queue.approvals.first { requestID = entry.requestId; break }
        try await Task.sleep(for: .milliseconds(100))
    }
    let id = try #require(requestID)
    guard id.wholeMatch(of: /[0-9a-f]{32}/) != nil else { throw WireError.invalid }
    struct Envelope: Decodable { let v: Int; let serverTime: UInt64; let state: String; let request: CertificateRequest }
    let envelope = try StrictJSON.decode(Envelope.self, from: await call("GET", "/v1/approvals/" + id))
    let policy = try basePolicy.enrolling(trusts, origin: origin)
    let review = try CertificateReview(request: envelope.request, policy: policy, audience: origin,
        serverTime: envelope.serverTime, now: UInt64(Date().timeIntervalSince1970))
    let disk = SoftwarePhoneHistory(url: directory.appendingPathComponent("phone-history.json"))
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let signed = try await ledger.approve(review, signer: ca, digest: PhonePolicy.digest(Data(contentsOf: directory.appendingPathComponent("policy.json"))),
        now: UInt64(Date().timeIntervalSince1970))
    let certificate = try #require(signed.certificate)
    struct Result: Encodable { let v = 1; let decision = "approved"; let certificate: String }
    let resultBody = try encoder.encode(Result(certificate: certificate))
    // The broker commits, but the phone deliberately discards the acknowledgment.
    _ = try await call("POST", "/v1/approvals/" + id + "/result", body: resultBody)
    let afterCommit = try StrictJSON.decode(Queue.self, from: await call("GET", "/v1/approvals"))
    #expect(!afterCommit.approvals.contains(where: { $0.requestId == id }))
    let archive = try await disk.load()
    let restarted = try ApprovalLedger(records: archive.records, retiredRequestIDs: archive.retiredRequestIDs, storage: disk)
    let recovery = try await restarted.pendingDeliveries(audience: origin)
    let stored = try #require(recovery.first)
    #expect(stored.certificate == certificate && stored.isDurable)
    let replay = try encoder.encode(Result(certificate: #require(stored.certificate)))
    #expect(replay == resultBody)
    let response = try await call("POST", "/v1/approvals/" + id + "/result", body: replay)
    struct State: Decodable { let v: Int; let requestId: String; let state: String; let certificate: String?; let serial: String? }
    let accepted = try StrictJSON.decode(State.self, from: response)
    #expect(accepted.state == "issued" && accepted.requestId == id && accepted.serial == signed.serial)
    #expect(accepted.certificate == certificate)
    try await restarted.acknowledge(id)
    #expect(try await restarted.pendingDeliveries(audience: origin).isEmpty)
    #expect(await ca.count == 1)
    try Data((certificate + "\n").utf8).write(to: directory.appendingPathComponent("certificate.pub"))
}
