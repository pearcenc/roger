import Foundation

/// Isolated AWS request boundary. Load through `load`, not JSONDecoder directly.
/// Existing ApprovalRequest dispatch deliberately has no AWS case yet.
public struct AWSRequest: Codable, Sendable, Equatable {
    public let v: Int
    public let operation: String
    public let requestId: String
    public let nonce: Data
    public let requesterId: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let profileId: String
    public let profileRevision: Data
    public let duration: UInt32
    public let reason: String
    public let recipientKey: Data
    public let intentSignature: Data

    enum CodingKeys: String, CodingKey, CaseIterable {
        case v, operation, requestId, nonce, requesterId, createdAt, expiresAt
        case profileId, profileRevision, duration, reason, recipientKey, intentSignature
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        operation = try c.decode(String.self, forKey: .operation)
        guard v == 1, operation == "aws-session" else { throw ApprovalError.invalidRequest }
        requestId = try c.decode(String.self, forKey: .requestId)
        requesterId = try c.decode(String.self, forKey: .requesterId)
        createdAt = try c.decode(UInt64.self, forKey: .createdAt)
        expiresAt = try c.decode(UInt64.self, forKey: .expiresAt)
        profileId = try c.decode(String.self, forKey: .profileId)
        duration = try c.decode(UInt32.self, forKey: .duration)
        reason = try c.decode(String.self, forKey: .reason)
        func binary(_ key: CodingKeys, _ count: Int) throws -> Data {
            let text = try c.decode(String.self, forKey: key)
            guard let bytes = Data(base64Encoded: text), bytes.count == count,
                  bytes.base64EncodedString() == text else { throw ApprovalError.invalidRequest }
            return bytes
        }
        nonce = try binary(.nonce, 32)
        profileRevision = try binary(.profileRevision, 32)
        recipientKey = try binary(.recipientKey, 32)
        intentSignature = try binary(.intentSignature, 64)
    }
    public static func load(_ data: Data, audience: String) throws -> Self {
        let request = try StrictJSON.decode(Self.self, from: data)
        _ = try request.intent(audience: audience)
        return request
    }
    public func intent(audience: String) throws -> AWSIntent {
        try AWSIntent(.init(requestId: requestId, nonce: nonce, audience: audience,
            requesterId: requesterId, createdAt: createdAt, expiresAt: expiresAt,
            profileId: profileId, profileRevision: profileRevision, duration: duration,
            reason: reason, recipientKey: recipientKey))
    }
    public func checkTime(_ now: UInt64) throws {
        guard expiresAt >= createdAt, (30...300).contains(expiresAt - createdAt)
        else { throw ApprovalError.invalidRequest }
        guard now < expiresAt else { throw ApprovalError.expired }
        guard createdAt <= now || createdAt - now <= 90 else { throw ApprovalError.clockSkew }
    }
}

/// A caller-supplied snapshot of a locally accepted grant. This type does not
/// accept a proposal or persist trust. Never construct it from broker assertions.
public struct AWSLocalGrant: Sendable {
    public let profileId: String
    public let profileRevision: Data
    public let requesterId: String
    public let requesterKey: SSHPublicKey
    public init(profileId: String, profileRevision: Data, requesterId: String,
                requesterKey: SSHPublicKey) throws {
        guard CertificateIntent.identifier(profileId), profileRevision.count == 32,
              CertificateIntent.identifier(requesterId), requesterKey.algorithm == "ssh-ed25519"
        else { throw ApprovalError.policyRejected }
        self.profileId = profileId; self.profileRevision = profileRevision
        self.requesterId = requesterId; self.requesterKey = requesterKey
    }
}

/// Pure verification gate, not an operator approval or provider authorization.
/// Run again with the current local grant immediately before provider use.
public struct AWSVerifiedRequest: Sendable {
    public let request: AWSRequest
    public let audience: String
    public init(request: AWSRequest, grant: AWSLocalGrant, audience: String,
                serverTime: UInt64, now: UInt64) throws {
        let intent = try request.intent(audience: audience)
        guard request.requesterId == grant.requesterId,
              try ApplicationSignature.verify(request.intentSignature, message: intent.message,
                                               publicKey: grant.requesterKey)
        else { throw ApprovalError.unknownRequester }
        guard request.profileId == grant.profileId, request.profileRevision == grant.profileRevision
        else { throw ApprovalError.policyRejected }
        try request.checkTime(now)
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90
        else { throw ApprovalError.clockSkew }
        self.request = request; self.audience = audience
    }
}
