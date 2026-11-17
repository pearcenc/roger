import Foundation

/// Signed public proposal. No supplied public key, digest or endpoint can become trust.
public struct AWSProfileProposal: Codable, Sendable {
    public let v: Int
    public let operation: String
    public let proposalId: String
    public let nonce: Data
    public let authorId: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let profile: AWSProfileFields
    public let requestedGrants: [String]
    public let intentSignature: Data
    enum CodingKeys: String, CodingKey, CaseIterable {
        case v, operation, proposalId, nonce, authorId, createdAt, expiresAt, profile, requestedGrants, intentSignature
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        operation = try c.decode(String.self, forKey: .operation)
        guard v == 1, operation == "aws-profile-proposal" else { throw WireError.invalid }
        proposalId = try c.decode(String.self, forKey: .proposalId)
        authorId = try c.decode(String.self, forKey: .authorId)
        createdAt = try c.decode(UInt64.self, forKey: .createdAt)
        expiresAt = try c.decode(UInt64.self, forKey: .expiresAt)
        profile = try c.decode(AWSProfileFields.self, forKey: .profile)
        requestedGrants = try c.decode([String].self, forKey: .requestedGrants)
        func binary(_ key: CodingKeys, _ count: Int) throws -> Data {
            let text = try c.decode(String.self, forKey: key)
            guard let data = Data(base64Encoded: text), data.count == count, data.base64EncodedString() == text
            else { throw WireError.invalid }
            return data
        }
        nonce = try binary(.nonce, 32)
        intentSignature = try binary(.intentSignature, 64)
    }
    public static func load(_ data: Data, audience: String) throws -> Self {
        let p = try StrictJSON.decode(Self.self, from: data)
        _ = try p.message(audience: audience)
        return p
    }
    public func message(audience: String) throws -> Data {
        let profile = try AWSProfile(profile)
        guard proposalId.wholeMatch(of: /[0-9a-f]{32}/) != nil, nonce.count == 32,
              audience != "offline", CertificateIntent.audience(audience), CertificateIntent.identifier(authorId),
              expiresAt >= createdAt, (300...3600).contains(expiresAt - createdAt), requestedGrants.count <= 32
        else { throw WireError.invalid }
        for (i, id) in requestedGrants.enumerated() {
            guard CertificateIntent.identifier(id), i == 0 || requestedGrants[i - 1] < id else { throw WireError.invalid }
        }
        var wire = SSHWireEncoder()
        try wire.string("roger.aws-profile-proposal.v1")
        try wire.string("aws-profile-proposal")
        try wire.string(proposalId); try wire.string(nonce)
        try wire.string(audience); try wire.string(authorId)
        wire.uint64(createdAt); wire.uint64(expiresAt)
        try wire.string(profile.revision)
        wire.uint32(UInt32(requestedGrants.count))
        for id in requestedGrants { try wire.string(id) }
        return wire.data
    }
}

/// Rebuild at review and confirmation using current locally trusted identities.
/// This verifies authorship, not profile acceptance, grant approval or AWS readiness.
public struct AWSVerifiedProfileProposal: Sendable {
    public let proposal: AWSProfileProposal
    public let profile: AWSProfile
    public let author: PhonePolicy.Requester
    public let authorFingerprint: String
    public init(proposal: AWSProfileProposal, policy: PhonePolicy, audience: String, now: UInt64) throws {
        let message = try proposal.message(audience: audience)
        guard let author = policy.requesters.first(where: { $0.id == proposal.authorId }) else {
            throw ApprovalError.unknownRequester
        }
        let key = try SSHPublicKey(text: author.publicKey)
        guard key.algorithm == "ssh-ed25519",
              try ApplicationSignature.verify(proposal.intentSignature, message: message, publicKey: key)
        else { throw ApprovalError.unknownRequester }
        guard now < proposal.expiresAt else { throw ApprovalError.expired }
        guard proposal.createdAt <= now || proposal.createdAt - now <= 90 else { throw ApprovalError.clockSkew }
        guard proposal.requestedGrants.allSatisfy({ id in policy.requesters.contains(where: { $0.id == id }) })
        else { throw ApprovalError.policyRejected }
        self.proposal = proposal; profile = try AWSProfile(proposal.profile)
        self.author = author; authorFingerprint = key.fingerprint
    }
}

/// Explicit shape dispatch; malformed proposals never fall back to unsigned profile import.
public enum AWSProfileImport: Decodable, Sendable {
    case profile(AWSProfile)
    case proposal(AWSProfileProposal)
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: JSONKey.self)
        if c.contains(JSONKey(stringValue: "operation")!) {
            self = .proposal(try AWSProfileProposal(from: decoder))
        } else {
            self = .profile(try AWSProfile(AWSProfileFields(from: decoder)))
        }
    }
}
