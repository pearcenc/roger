import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private let awsFixtureRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("fixtures/vectors")
private func profileVectors() throws -> [[String: Any]] {
    try #require(JSONSerialization.jsonObject(with: Data(contentsOf:
        awsFixtureRoot.appendingPathComponent("aws-profile.json"))) as? [[String: Any]])
}
@Test func awsProfileCrossLanguageVectors() throws {
    for v in try profileVectors() {
        let body = try JSONSerialization.data(withJSONObject: #require(v["body"]))
        if let expected = v["revision"] as? String {
            #expect(try AWSProfile.load(body).revision.base64EncodedString() == expected)
        } else {
            #expect(throws: (any Error).self, "\(v["name"] ?? "unknown")") { try AWSProfile.load(body) }
        }
    }
}
@Test func awsProfileRejectsMalformedJSON() throws {
    let body = try JSONSerialization.data(withJSONObject: #require(profileVectors().first?["body"]))
    let text = try #require(String(data: body, encoding: .utf8))
    for bad in ["{\"v\":1," + text.dropFirst(), text + " {}",
                text.replacingOccurrences(of: "\"profileId\"", with: "\"ProfileId\""),
                String(repeating: " ", count: 65537)] {
        #expect(throws: (any Error).self) { try AWSProfile.load(Data(bad.utf8)) }
    }
}
@Test func awsProfileReplacementInvalidatesPendingIntent() throws {
    var body = try #require(profileVectors().first?["body"] as? [String: Any])
    let profile = try AWSProfile.load(JSONSerialization.data(withJSONObject: body))
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0, count: 32))
    let publicKey = try SSHPublicKey(ed25519: key.publicKey.rawRepresentation)
    struct Vector: Decodable { var fields: AWSIntentFields }
    var fields = try #require(JSONDecoder().decode([Vector].self, from: Data(contentsOf:
        awsFixtureRoot.appendingPathComponent("aws-intent.json"))).first).fields
    fields.profileRevision = profile.revision
    let signature = try key.signature(for: AWSIntent(fields).message)
    var requestBody = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(fields)) as? [String: Any])
    requestBody.removeValue(forKey: "audience")
    requestBody["v"] = 1; requestBody["operation"] = "aws-session"
    requestBody["intentSignature"] = signature.base64EncodedString()
    let request = try AWSRequest.load(JSONSerialization.data(withJSONObject: requestBody), audience: fields.audience)
    let grant = try AWSLocalGrant(profile: profile, requesterId: fields.requesterId, requesterKey: publicKey)
    _ = try AWSVerifiedRequest(request: request, grant: grant, audience: fields.audience,
        serverTime: fields.createdAt, now: fields.createdAt)
    // A reviewed display/scope change is bound as well as authorization identifiers.
    for (field, value) in [("displayName", "Updated name"), ("permissionScope", "Updated expected scope")] {
        body[field] = value
        let replacement = try AWSProfile.load(JSONSerialization.data(withJSONObject: body))
        let changed = try AWSLocalGrant(profile: replacement, requesterId: fields.requesterId, requesterKey: publicKey)
        #expect(throws: ApprovalError.policyRejected) {
            try AWSVerifiedRequest(request: request, grant: changed, audience: fields.audience,
                serverTime: fields.createdAt, now: fields.createdAt)
        }
    }
}
