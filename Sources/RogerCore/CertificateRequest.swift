import Foundation

public enum ApprovalError: String, Error, Sendable {
    case invalidRequest, unknownRequester, policyRejected, expired, clockSkew, alreadyDecided
}

/// Exact signed POST certificate body, interpreted only in the configured broker audience.
public struct CertificateRequest: Codable, Equatable, Sendable {
    public let v: Int
    public let requestId: String
    public let requesterId: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let reason: String
    public let publicKey: String
    public let hostId: String
    public let account: String
    public let sourceAddresses: [String]
    public let durationSeconds: UInt32
    public let intentSignature: String
    enum CodingKeys: String, CodingKey, CaseIterable {
        case v, requestId, requesterId, createdAt, expiresAt, reason, publicKey, hostId, account, sourceAddresses, durationSeconds, intentSignature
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
        publicKey = try c.decode(String.self, forKey: .publicKey)
        hostId = try c.decode(String.self, forKey: .hostId)
        account = try c.decode(String.self, forKey: .account)
        sourceAddresses = try c.decode([String].self, forKey: .sourceAddresses)
        durationSeconds = try c.decode(UInt32.self, forKey: .durationSeconds)
        guard CertificateIntent.durationRange.contains(durationSeconds) else { throw ApprovalError.invalidRequest }
        intentSignature = try c.decode(String.self, forKey: .intentSignature)
    }
    public static func load(_ data: Data, audience: String) throws -> Self {
        let r = try StrictJSON.decode(Self.self, from: data)
        guard r.v == 1 else { throw ApprovalError.invalidRequest }
        _ = try r.intent(audience: audience)
        guard let signature = Data(base64Encoded: r.intentSignature), signature.count == 64,
              signature.base64EncodedString() == r.intentSignature else { throw ApprovalError.invalidRequest }
        return r
    }
    func intent(audience: String) throws -> CertificateIntent {
        guard v == 1 else { throw ApprovalError.invalidRequest }
        let key = try SSHPublicKey(text: publicKey)
        guard key.algorithm == "ssh-ed25519" else { throw ApprovalError.invalidRequest }
        return try CertificateIntent(.init(requestId: requestId, audience: audience, requesterId: requesterId,
            createdAt: createdAt, expiresAt: expiresAt, reason: reason, leafKey: key.rawRepresentation,
            hostId: hostId, account: account, sourceAddresses: sourceAddresses, durationSeconds: durationSeconds))
    }
    public func checkTime(_ now: UInt64) throws {
        guard now < expiresAt else { throw ApprovalError.expired }
        guard createdAt <= now || createdAt - now <= 90 else { throw ApprovalError.clockSkew }
        guard expiresAt >= createdAt, (30...300).contains(expiresAt - createdAt) else { throw ApprovalError.invalidRequest }
    }
}

public protocol P256MessageSigner: Sendable {
    var publicKey: Data { get }
    func sign(_ message: Data, reason: String) async throws -> Data
}

/// Only a locally resolved and authenticated request can enter the signing path.
public struct CertificateReview: Sendable {
    public let request: CertificateRequest
    public let host: PhonePolicy.Host
    public let requester: PhonePolicy.Requester
    public let principal: String
    public let requesterFingerprint: String
    public let audience: String
    public let serverTime: UInt64

    public init(request: CertificateRequest, policy: PhonePolicy, audience: String, serverTime: UInt64, now: UInt64) throws {
        guard audience != "offline" else { throw ApprovalError.invalidRequest }
        let intent = try request.intent(audience: audience)
        guard let requester = policy.requesters.first(where: { $0.id == request.requesterId }),
              let signature = Data(base64Encoded: request.intentSignature),
              try ApplicationSignature.verify(signature, message: intent.message,
                    publicKey: SSHPublicKey(text: requester.publicKey)) else { throw ApprovalError.unknownRequester }
        guard let host = policy.hosts.first(where: { $0.id == request.hostId }), host.kind == "ssh",
              let access = host.requesters.first(where: { $0.id == request.requesterId }) else { throw ApprovalError.policyRejected }
        if let allowed = access.allowedAccounts, !allowed.contains(request.account) { throw ApprovalError.policyRejected }
        if let allowed = access.allowedSourceCIDRs {
            for source in request.sourceAddresses {
                guard try allowed.contains(where: { try SourceAddresses.contains($0, source) }) else { throw ApprovalError.policyRejected }
            }
        }
        try request.checkTime(now)
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90 else { throw ApprovalError.clockSkew }
        self.audience = audience; self.serverTime = serverTime
        self.request = request; self.host = host; self.requester = requester
        principal = host.id + ":" + request.account
        requesterFingerprint = try SSHPublicKey(text: requester.publicKey).fingerprint
    }

    public func approve(using signer: any P256MessageSigner, now: UInt64) async throws -> SSHCertificate {
        try request.checkTime(now)
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90 else { throw ApprovalError.clockSkew }
        let prefix = try SSHCertificatePrefix(requestId: request.requestId,
            leafKey: SSHPublicKey(text: request.publicKey), hostID: host.id,
            account: SSHAccount(request.account), sources: SourceAddresses(request.sourceAddresses),
            approvalTime: now, durationSeconds: request.durationSeconds, caKey: SSHPublicKey(p256: signer.publicKey))
        let decoded = try SSHCertificate.decodePrefix(prefix.data)
        guard decoded.principal == principal, decoded.sources.values == request.sourceAddresses,
              decoded.validAfter == now - 60, decoded.validBefore == now + UInt64(request.durationSeconds) else { throw ApprovalError.invalidRequest }
        let der = try await signer.sign(prefix.data, reason: "Approve SSH login as \(request.account) on \(host.id)")
        return try prefix.sign(usingDER: { _ in der })
    }
}

public enum DisplayText {
    public static func sanitize(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.map {
            let v = $0.value
            return $0.properties.generalCategory == .control || (0x202a...0x202e).contains(v) || (0x2066...0x2069).contains(v) || v == 0x200e || v == 0x200f || v == 0x061c ? Unicode.Scalar(0xfffd)! : $0
        }))
    }
}
