import Foundation

public struct SecretRequest: Codable, Equatable, Sendable, Identifiable {
    public var id: String { requestId }
    public let v: Int
    public let requestId: String
    public let requesterId: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let reason: String
    public let hostId: String
    public let recipientKey: Data
    public let itemId: String?
    public let itemName: String?
    public let intentSignature: Data
    enum CodingKeys: String, CodingKey, CaseIterable {
        case v, requestId, requesterId, createdAt, expiresAt, reason, hostId, recipientKey, itemId, itemName, intentSignature
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        requestId = try c.decode(String.self, forKey: .requestId)
        requesterId = try c.decode(String.self, forKey: .requesterId)
        createdAt = try c.decode(UInt64.self, forKey: .createdAt)
        expiresAt = try c.decode(UInt64.self, forKey: .expiresAt)
        reason = try c.decode(String.self, forKey: .reason)
        hostId = try c.decode(String.self, forKey: .hostId)
        for key in [CodingKeys.itemId, .itemName] where c.contains(key) {
            guard try !c.decodeNil(forKey: key) else { throw ApprovalError.invalidRequest }
        }
        itemId = try c.decodeIfPresent(String.self, forKey: .itemId)
        itemName = try c.decodeIfPresent(String.self, forKey: .itemName)
        func binary(_ key: CodingKeys, size: Int) throws -> Data {
            let text = try c.decode(String.self, forKey: key)
            guard let data = Data(base64Encoded: text), data.count == size,
                  data.base64EncodedString() == text else { throw ApprovalError.invalidRequest }
            return data
        }
        recipientKey = try binary(.recipientKey, size: 32)
        intentSignature = try binary(.intentSignature, size: 64)
    }
    public func fields(audience: String) -> SecretIntentFields {
        .init(requestId: requestId, audience: audience, requesterId: requesterId, createdAt: createdAt,
              expiresAt: expiresAt, reason: reason, hostId: hostId, recipientKey: recipientKey, itemId: itemId, itemName: itemName)
    }
    public func checkTime(_ now: UInt64) throws {
        guard now < expiresAt else { throw ApprovalError.expired }
        guard createdAt <= now || createdAt - now <= 90 else { throw ApprovalError.clockSkew }
        guard expiresAt >= createdAt, (30...300).contains(expiresAt - createdAt) else { throw ApprovalError.invalidRequest }
    }
}

public struct SecretReview: Sendable {
    public let request: SecretRequest
    public let host: PhonePolicy.Host
    public let requester: PhonePolicy.Requester
    public let audience: String
    public init(request: SecretRequest, policy: PhonePolicy, audience: String, serverTime: UInt64, now: UInt64) throws {
        guard request.v == 1 else { throw ApprovalError.invalidRequest }
        let intent = try SecretIntent(request.fields(audience: audience))
        guard let requester = policy.requesters.first(where: { $0.id == request.requesterId }),
              try ApplicationSignature.verify(request.intentSignature, message: intent.message,
                                               publicKey: SSHPublicKey(text: requester.publicKey)) else { throw ApprovalError.unknownRequester }
        guard let host = policy.hosts.first(where: { $0.id == request.hostId }), host.kind == "vault", host.vaultId != nil,
              host.requesters.contains(where: { $0.id == request.requesterId }) else { throw ApprovalError.policyRejected }
        try request.checkTime(now)
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90 else { throw ApprovalError.clockSkew }
        self.request = request; self.host = host; self.requester = requester; self.audience = audience
    }
}

/// Dispatch by wire shape, then strictly decode that shape. Mixed SSH/vault bodies fail closed.
public enum ApprovalRequest: Decodable, Sendable {
    case certificate(CertificateRequest)
    case secret(SecretRequest)
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        if c.contains(JSONKey(stringValue: "recipientKey")!) { self = .secret(try SecretRequest(from: decoder)) }
        else { self = .certificate(try CertificateRequest(from: decoder)) }
    }
    public var requestId: String {
        switch self { case .certificate(let r): r.requestId; case .secret(let r): r.requestId }
    }
}
