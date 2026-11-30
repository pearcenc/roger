import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private struct SoftwareSudoSigner: P256MessageSigner {
    let key = P256.Signing.PrivateKey()
    var publicKey: Data { key.publicKey.x963Representation }
    func sign(_ message: Data, reason: String) async throws -> Data {
        try key.signature(for: message).derRepresentation
    }
}

private actor SudoDecisionDisk: DecisionStorage {
    func save(_ archive: DecisionArchive) async throws {}
}

@Test func sudoApprovalBindsTheReviewedAttemptAndRecoversItsDecision() async throws {
    let audience = "https://broker.test"
    let id = String(repeating: "a", count: 32)
    let identity = Curve25519.Signing.PrivateKey()
    let leaf = try SSHPublicKey(ed25519: Data(repeating: 7, count: 32))
    let requester = RequesterIdentity(id: "test-agent", label: "Test agent",
        publicKey: try SSHPublicKey(ed25519: identity.publicKey.rawRepresentation).text)
    var body: [String: Any] = [
        "operation": "sudo-auth", "v": 1, "requestId": id, "requesterId": requester.id,
        "createdAt": 1000, "expiresAt": 1300, "hostId": "test-host", "invoker": "agent",
        "terminal": "/dev/ttys001", "callbackAccount": "_roger_callback", "publicKey": leaf.text,
        "intentSignature": Data(repeating: 0, count: 64).base64EncodedString()
    ]
    func decode(_ fields: [String: Any]) throws -> SudoRequest {
        let body = try JSONSerialization.data(withJSONObject: fields)
        guard case .sudo(let request) = try StrictJSON.decode(ApprovalRequest.self, from: body) else {
            throw ApprovalError.invalidRequest
        }
        return request
    }
    let intent = try decode(body).intent(audience: audience)
    #expect(intent.keyId == "roger:sudo-auth:" + id + ":7c233e771c7683ebcc0e7e6ddccfbe27562e40e1a7822f0db11ffa49828221b3")
    body["intentSignature"] = try identity.signature(for: intent.message).base64EncodedString()
    let request = try decode(body)
    let review = try SudoReview(request: request, requesters: [requester], audience: audience, serverTime: 1001, now: 1001)
    var changed = body
    changed["terminal"] = ""
    let changedRequest = try decode(changed)
    #expect(throws: ApprovalError.unknownRequester) {
        try SudoReview(request: changedRequest, requesters: [requester], audience: audience, serverTime: 1001, now: 1001)
    }
    changed["operation"] = "ssh"
    #expect(throws: (any Error).self) { try decode(changed) }
    changed = body
    changed["durationSeconds"] = 300
    #expect(throws: (any Error).self) { try decode(changed) }

    let signer = SoftwareSudoSigner()
    let cert = try await review.approve(using: signer, now: 1001)
    #expect(cert.contents.principal == "test-host:sudo-auth:_roger_callback")
    #expect(cert.contents.keyId == intent.keyId)
    #expect(cert.contents.validBefore == request.expiresAt)
    #expect(throws: (any Error).self) { try SSHCertificate(blob: cert.blob) }

    let disk = SudoDecisionDisk()
    let ledger = try ApprovalLedger(records: [], storage: disk)
    let issued = try await ledger.approve(review, signer: signer, now: 1001)
    let archive = try JSONEncoder().encode(DecisionArchive(records: [issued]))
    let saved = try JSONDecoder().decode(DecisionArchive.self, from: archive)
    let recovered = try ApprovalLedger(records: saved.records, storage: disk)
    let retry = try await recovered.approve(review, signer: SoftwareSudoSigner(), now: 1001)
    #expect(retry.request == .sudo(request))
    #expect(retry.certificate == issued.certificate)
    await #expect(throws: ApprovalError.alreadyDecided) {
        try await recovered.deny(.sudo(request), note: "", now: 1001, audience: audience)
    }
}
