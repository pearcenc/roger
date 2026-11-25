import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private struct AWSRequestVector: Decodable {
    let request: AWSRequest
    let audience: String
    let publicKey: String
    let message: Data
}
private func awsRequestVector() throws -> AWSRequestVector {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    return try JSONDecoder().decode(AWSRequestVector.self, from: Data(contentsOf:
        root.appendingPathComponent("fixtures/vectors/aws-request-go.json")))
}
private func awsGrant(_ v: AWSRequestVector, profile: String? = nil,
                      revision: Data? = nil, requester: String? = nil,
                      key: SSHPublicKey? = nil) throws -> AWSLocalGrant {
    try AWSLocalGrant(profileId: profile ?? v.request.profileId,
        profileRevision: revision ?? v.request.profileRevision,
        requesterId: requester ?? v.request.requesterId,
        requesterKey: key ?? SSHPublicKey(text: v.publicKey))
}
@Test func awsRequestVerifiesGoSignatureAndLocalGrant() throws {
    let v = try awsRequestVector()
    let request = try AWSRequest.load(JSONEncoder().encode(v.request), audience: v.audience)
    #expect(try request.intent(audience: v.audience).message == v.message)
    let grant = try awsGrant(v)
    let now = request.createdAt
    _ = try AWSVerifiedRequest(request: request, grant: grant, audience: v.audience, serverTime: now, now: now)
    #expect(throws: ApprovalError.expired) {
        try AWSVerifiedRequest(request: request, grant: grant, audience: v.audience,
            serverTime: request.expiresAt, now: request.expiresAt)
    }
    #expect(throws: ApprovalError.clockSkew) {
        try AWSVerifiedRequest(request: request, grant: grant, audience: v.audience,
            serverTime: now, now: now - 91)
    }
    #expect(throws: ApprovalError.clockSkew) {
        try AWSVerifiedRequest(request: request, grant: grant, audience: v.audience,
            serverTime: now - 91, now: now)
    }
    // Inclusive 90-second clock-skew boundary.
    _ = try AWSVerifiedRequest(request: request, grant: grant, audience: v.audience,
        serverTime: now, now: now - 90)
    #expect(throws: ApprovalError.unknownRequester) {
        try AWSVerifiedRequest(request: request, grant: grant, audience: "https://other.example",
            serverTime: now, now: now)
    }
    for changed in [try awsGrant(v, profile: "other"),
                    try awsGrant(v, revision: Data(repeating: 0, count: 32))] {
        #expect(throws: ApprovalError.policyRejected) {
            try AWSVerifiedRequest(request: request, grant: changed, audience: v.audience,
                serverTime: now, now: now)
        }
    }
    for changed in [try awsGrant(v, requester: "other"),
                    try awsGrant(v, key: SSHPublicKey(ed25519:
                        Curve25519.Signing.PrivateKey().publicKey.rawRepresentation))] {
        #expect(throws: ApprovalError.unknownRequester) {
            try AWSVerifiedRequest(request: request, grant: changed, audience: v.audience,
                serverTime: now, now: now)
        }
    }
    var body = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
    body["reason"] = "Substituted justification"
    let tampered = try AWSRequest.load(JSONSerialization.data(withJSONObject: body), audience: v.audience)
    #expect(throws: ApprovalError.unknownRequester) {
        try AWSVerifiedRequest(request: tampered, grant: grant, audience: v.audience, serverTime: now, now: now)
    }
}
@Test func awsRequestStrictBoundaryAndLegacyDispatch() throws {
    let v = try awsRequestVector()
    let data = try JSONEncoder().encode(v.request)
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    for key in object.keys {
        for null in [false, true] {
            var changed = object
            if null { changed[key] = NSNull() } else { changed.removeValue(forKey: key) }
            #expect(throws: (any Error).self) {
                try AWSRequest.load(JSONSerialization.data(withJSONObject: changed), audience: v.audience)
            }
        }
    }
    let mutations: [(String, Any)] = [
        ("operation", "vault"), ("v", 2), ("duration", 3600),
        ("nonce", "AA=="), ("profileRevision", "AA=="), ("recipientKey", "AA=="),
        ("intentSignature", "AA=="), ("nonce", v.request.nonce.base64EncodedString() + "\n"),
        ("publicKey", "unexpected"), ("account", "root"), ("sourceAddresses", []), ("durationSeconds", 1200),
        ("hostId", "vault"), ("itemId", "item"), ("itemName", "Item"), ("audience", v.audience),
    ]
    for (key, value) in mutations {
        var changed = object; changed[key] = value
        #expect(throws: (any Error).self) {
            try AWSRequest.load(JSONSerialization.data(withJSONObject: changed), audience: v.audience)
        }
    }
    let text = try #require(String(data: data, encoding: .utf8))
    for bad in ["{\"v\":1," + text.dropFirst(), text + " {}",
                text.replacingOccurrences(of: "\"reason\"", with: "\"Reason\""),
                String(repeating: " ", count: 65537)] {
        #expect(throws: (any Error).self) { try AWSRequest.load(Data(bad.utf8), audience: v.audience) }
    }
    #expect(throws: (any Error).self) { try StrictJSON.decode(ApprovalRequest.self, from: data) }
}
