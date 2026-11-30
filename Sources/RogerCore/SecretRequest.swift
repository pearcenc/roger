import Foundation

public struct SecretRequest: Codable, Equatable, Sendable, Identifiable {
    public var id: String { requestId }
    public let operation: String?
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
        case v, operation, requestId, requesterId, createdAt, expiresAt, reason, hostId, recipientKey, itemId, itemName, intentSignature
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        operation = try c.decodeIfPresent(String.self, forKey: .operation)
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
        if let operation {
            guard operation == (itemId == nil ? "vault-list" : "vault-read") else { throw ApprovalError.invalidRequest }
        }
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

    public func verifyRequester(_ requesters: [RequesterIdentity], audience: String, now: UInt64) throws -> RequesterIdentity {
        guard v == 1 else { throw ApprovalError.invalidRequest }
        let intent = try SecretIntent(fields(audience: audience))
        guard let requester = requesters.first(where: { $0.id == requesterId }),
              let key = try? SSHPublicKey(text: requester.publicKey),
              try ApplicationSignature.verify(intentSignature, message: intent.message, publicKey: key)
        else { throw ApprovalError.unknownRequester }
        try checkTime(now)
        return requester
    }
}

public struct SecretReview: Sendable {
    public let request: SecretRequest
    public let credential: VaultCredentialReference
    public let requester: RequesterIdentity
    public let requesterFingerprint: String
    public let audience: String
    public init(request: SecretRequest, requesters: [RequesterIdentity], credential: VaultCredentialReference,
                audience: String, serverTime: UInt64, now: UInt64) throws {
        let requester = try request.verifyRequester(requesters, audience: audience, now: now)
        guard credential.entry.id == request.hostId else { throw ApprovalError.policyRejected }
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90 else { throw ApprovalError.clockSkew }
        self.request = request; self.credential = credential; self.requester = requester
        self.requesterFingerprint = try SSHPublicKey(text: requester.publicKey).fingerprint; self.audience = audience
    }

    public func matchesAuthorization(of shown: SecretReview) -> Bool {
        request.id == shown.request.id && request.intentSignature == shown.request.intentSignature &&
            credential == shown.credential && requesterFingerprint == shown.requesterFingerprint && audience == shown.audience
    }
}

/// Dispatch by the explicit operation, then strictly decode the selected shape.
public enum ApprovalRequest: Decodable, Sendable {
    case certificate(CertificateRequest)
    case sudo(SudoRequest)
    case secret(SecretRequest)
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        switch try c.decode(String.self, forKey: JSONKey(stringValue: "operation")!) {
        case "ssh": self = .certificate(try CertificateRequest(from: decoder))
        case "sudo-auth": self = .sudo(try SudoRequest(from: decoder))
        case "vault-list", "vault-read": self = .secret(try SecretRequest(from: decoder))
        default: throw ApprovalError.invalidRequest
        }
    }
    public var requestId: String {
        switch self { case .certificate(let r): r.requestId; case .sudo(let r): r.requestId; case .secret(let r): r.requestId }
    }
}
