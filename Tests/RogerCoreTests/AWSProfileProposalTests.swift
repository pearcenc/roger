import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private struct ProposalVector: Decodable {
    let proposal: AWSProfileProposal
    let audience: String
    let message: Data
    let publicKey: String
}
private func proposalVector() throws -> ProposalVector {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("fixtures/vectors/aws-proposal-go.json")
    return try JSONDecoder().decode(ProposalVector.self, from: Data(contentsOf: root))
}
private func proposalPolicy(_ v: ProposalVector, key: String? = nil, author: String? = nil) throws -> PhonePolicy {
    try PhonePolicy.load(JSONSerialization.data(withJSONObject: ["v": 1, "hosts": [], "requesters": [
        ["id": author ?? v.proposal.authorId, "label": "Trusted author", "publicKey": key ?? v.publicKey],
    ]]))
}
@Test func awsProfileProposalVerifiesGoSignatureWithoutAcceptingTrust() throws {
    let v = try proposalVector()
    let data = try JSONEncoder().encode(v.proposal)
    let proposal = try AWSProfileProposal.load(data, audience: v.audience)
    #expect(try proposal.message(audience: v.audience) == v.message)
    let verified = try AWSVerifiedProfileProposal(proposal: proposal, policy: proposalPolicy(v),
                                                 audience: v.audience, now: proposal.createdAt)
    #expect(try verified.authorFingerprint == SSHPublicKey(text: v.publicKey).fingerprint)
    #expect(try verified.profile.revision == AWSProfile(proposal.profile).revision)
    if case .proposal = try StrictJSON.decode(AWSProfileImport.self, from: data) {} else {
        Issue.record("signed proposal shape not selected")
    }
    let raw = try JSONEncoder().encode(proposal.profile)
    if case .profile = try StrictJSON.decode(AWSProfileImport.self, from: raw) {} else {
        Issue.record("manual profile shape not selected")
    }
    #expect(throws: (any Error).self) { try StrictJSON.decode(ApprovalRequest.self, from: data) }
}
@Test func awsProfileProposalRejectsSubstitutionAndTrustChanges() throws {
    let v = try proposalVector()
    let data = try JSONEncoder().encode(v.proposal)
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let changes: [(String, Any)] = [
        ("proposalId", String(repeating: "a", count: 32)),
        ("nonce", Data(repeating: 3, count: 32).base64EncodedString()),
        ("authorId", "other"), ("createdAt", v.proposal.createdAt + 1),
        ("expiresAt", v.proposal.expiresAt + 1), ("requestedGrants", []),
        ("intentSignature", Data(repeating: 0, count: 64).base64EncodedString()),
    ]
    for (field, value) in changes {
        var changed = object; changed[field] = value
        let proposal = try AWSProfileProposal.load(JSONSerialization.data(withJSONObject: changed), audience: v.audience)
        #expect(throws: ApprovalError.unknownRequester) {
            try AWSVerifiedProfileProposal(proposal: proposal, policy: proposalPolicy(v),
                                           audience: v.audience, now: v.proposal.createdAt)
        }
    }
    var changed = object
    var profile = try #require(object["profile"] as? [String: Any]); profile["displayName"] = "Substituted profile"
    changed["profile"] = profile
    let tampered = try AWSProfileProposal.load(JSONSerialization.data(withJSONObject: changed), audience: v.audience)
    #expect(throws: ApprovalError.unknownRequester) {
        try AWSVerifiedProfileProposal(proposal: tampered, policy: proposalPolicy(v), audience: v.audience, now: v.proposal.createdAt)
    }
    for policy in [try proposalPolicy(v, author: "other"),
                   try proposalPolicy(v, key: SSHPublicKey(ed25519: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation).text)] {
        #expect(throws: ApprovalError.unknownRequester) {
            try AWSVerifiedProfileProposal(proposal: v.proposal, policy: policy, audience: v.audience, now: v.proposal.createdAt)
        }
    }
    #expect(throws: ApprovalError.unknownRequester) {
        try AWSVerifiedProfileProposal(proposal: v.proposal, policy: proposalPolicy(v),
                                       audience: "https://other.example", now: v.proposal.createdAt)
    }
}
@Test func awsProfileProposalFreshnessAndRequestedGrants() throws {
    let v = try proposalVector()
    let policy = try proposalPolicy(v)
    #expect(throws: ApprovalError.expired) {
        try AWSVerifiedProfileProposal(proposal: v.proposal, policy: policy, audience: v.audience, now: v.proposal.expiresAt)
    }
    #expect(throws: ApprovalError.clockSkew) {
        try AWSVerifiedProfileProposal(proposal: v.proposal, policy: policy, audience: v.audience, now: v.proposal.createdAt - 91)
    }
    _ = try AWSVerifiedProfileProposal(proposal: v.proposal, policy: policy, audience: v.audience, now: v.proposal.createdAt - 90)
    // Authentic authors cannot silently create trust for unknown requester IDs.
    var body = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(v.proposal)) as? [String: Any])
    body["requestedGrants"] = ["unknown"]
    let unsigned = try AWSProfileProposal.load(JSONSerialization.data(withJSONObject: body), audience: v.audience)
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32))
    body["intentSignature"] = try key.signature(for: unsigned.message(audience: v.audience)).base64EncodedString()
    let signed = try AWSProfileProposal.load(JSONSerialization.data(withJSONObject: body), audience: v.audience)
    #expect(throws: ApprovalError.policyRejected) {
        try AWSVerifiedProfileProposal(proposal: signed, policy: policy, audience: v.audience, now: v.proposal.createdAt)
    }
}
@Test func awsProfileProposalStrictBoundaryNeverFallsBackToManualImport() throws {
    let v = try proposalVector()
    let data = try JSONEncoder().encode(v.proposal)
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    for field in object.keys {
        for null in [false, true] {
            var changed = object
            if null { changed[field] = NSNull() } else { changed.removeValue(forKey: field) }
            #expect(throws: (any Error).self) { try StrictJSON.decode(AWSProfileImport.self, from: JSONSerialization.data(withJSONObject: changed)) }
        }
    }
    for (field, value): (String, Any) in [
        ("v", 2), ("operation", "aws-session"), ("nonce", "AA=="), ("intentSignature", "AA=="),
        ("requestedGrants", ["b", "a"]), ("requestedGrants", ["a", "a"]),
        ("requestedGrants", Array(repeating: "a", count: 33)), ("requestedGrants", ["Bad"]),
        ("expiresAt", 0), ("expiresAt", v.proposal.createdAt + 299), ("expiresAt", v.proposal.createdAt + 3601),
        ("publicKey", v.publicKey), ("audience", v.audience), ("recipientKey", "AA=="),
    ] {
        var changed = object; changed[field] = value
        #expect(throws: (any Error).self) {
            try AWSProfileProposal.load(JSONSerialization.data(withJSONObject: changed), audience: v.audience)
        }
    }
    let text = try #require(String(data: data, encoding: .utf8))
    for bad in ["{\"v\":1," + text.dropFirst(), text + " {}", String(repeating: " ", count: 65537)] {
        #expect(throws: (any Error).self) { try AWSProfileProposal.load(Data(bad.utf8), audience: v.audience) }
    }
    var changed = object
    var profile = try #require(object["profile"] as? [String: Any]); profile["endpoint"] = "https://evil.example"
    changed["profile"] = profile
    #expect(throws: (any Error).self) { try StrictJSON.decode(AWSProfileImport.self, from: JSONSerialization.data(withJSONObject: changed)) }
}

private actor ProposalDisk: AWSTrustStorage {
    var bytes: Data?
    var failAfterWrite = false
    func failing(_ value: Bool) { failAfterWrite = value }
    func save(_ archive: AWSTrustArchive) throws {
        bytes = try archive.encoded()
        if failAfterWrite { throw AWSTrustError.storageUnavailable }
    }
    func load() throws -> AWSTrustArchive { try AWSTrustArchive.load(bytes!) }
}
@Test func awsProfileProposalAtomicDecisionSurvivesLostAcknowledgmentAndNewGrants() async throws {
    let v = try proposalVector(), policy = try proposalPolicy(v)
    let disk = ProposalDisk()
    let ledger = try AWSTrustLedger(archive: .init(), storage: disk)
    try await ledger.decideProposal(v.proposal, decision: "accepted", policy: policy,
                                   origin: v.audience, now: v.proposal.createdAt, expectedSequence: 0)
    let profile = try AWSProfile(v.proposal.profile)
    let grant = try AWSGrantedRequester(requesterId: v.proposal.authorId, publicKey: SSHPublicKey(text: v.publicKey))
    try await ledger.grant(grant, profileId: profile.fields.profileId, profileRevision: profile.revision,
                           origin: v.audience, expectedSequence: 1)
    let restored = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    // A stale sequence and expired proposal cannot turn retry into another mutation.
    try await restored.decideProposal(v.proposal, decision: "accepted", policy: policy,
                                     origin: v.audience, now: v.proposal.expiresAt, expectedSequence: 0)
    #expect(await restored.snapshot().sequence == 2)
    #expect(await restored.snapshot().profiles.first?.grants.count == 1)
    #expect(try await restored.handled(v.proposal, origin: v.audience)?.decision == "accepted")
    await #expect(throws: AWSTrustError.staleReview) {
        try await restored.decideProposal(v.proposal, decision: "denied", policy: policy,
                                         origin: v.audience, now: v.proposal.createdAt, expectedSequence: 2)
    }
    var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(v.proposal)) as? [String: Any])
    object["nonce"] = Data(repeating: 8, count: 32).base64EncodedString()
    let changed = try AWSProfileProposal.load(JSONSerialization.data(withJSONObject: object), audience: v.audience)
    await #expect(throws: AWSTrustError.staleReview) { try await restored.handled(changed, origin: v.audience) }
}
@Test func awsProfileProposalUncertainSaveRetriesDecisionAndProfileTogether() async throws {
    let v = try proposalVector(), policy = try proposalPolicy(v)
    let disk = ProposalDisk(); await disk.failing(true)
    let ledger = try AWSTrustLedger(archive: .init(), storage: disk)
    await #expect(throws: AWSTrustError.storageUnavailable) {
        try await ledger.decideProposal(v.proposal, decision: "accepted", policy: policy,
                                       origin: v.audience, now: v.proposal.createdAt, expectedSequence: 0)
    }
    #expect(await ledger.snapshot().profiles.isEmpty)
    await #expect(throws: AWSTrustError.storageUnavailable) { try await ledger.handled(v.proposal, origin: v.audience) }
    let restored = try AWSTrustLedger(archive: await disk.load(), storage: disk)
    #expect(await restored.snapshot().profiles.count == 1)
    #expect(try await restored.handled(v.proposal, origin: v.audience)?.decision == "accepted")
    let original = await disk.bytes
    await disk.failing(false); try await ledger.flush()
    #expect(await disk.bytes == original)
    let empty = try AWSTrustLedger(archive: .init(), storage: ProposalDisk())
    await #expect(throws: ApprovalError.expired) {
        try await empty.decideProposal(v.proposal, decision: "accepted", policy: policy,
                                      origin: v.audience, now: v.proposal.expiresAt, expectedSequence: 0)
    }
    try await empty.decideProposal(v.proposal, decision: "denied", policy: policy,
                                  origin: v.audience, now: v.proposal.createdAt, expectedSequence: 0)
    #expect(await empty.snapshot().profiles.isEmpty)
    #expect(try await empty.handled(v.proposal, origin: v.audience)?.decision == "denied")
}
@Test func awsProfileProposalMigratesV1ArchiveWithoutInventingDecisions() throws {
    let archive = try AWSTrustArchive.load(Data(#"{"v":1,"sequence":7,"profiles":[]}"#.utf8))
    #expect(archive.v == 2 && archive.sequence == 7 && archive.handledProposals.isEmpty)
    #expect(try AWSTrustArchive.load(archive.encoded()).sequence == 7)
    #expect(throws: (any Error).self) { try AWSTrustArchive.load(Data(#"{"v":2,"sequence":7,"profiles":[]}"#.utf8)) }
}
