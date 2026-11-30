import Foundation

/// The phone reconstructs this request from the signed, operation-specific body.
public struct SudoRequest: Codable, Equatable, Sendable {
    public let operation: String
    public let v: Int
    public let requestId: String
    public let requesterId: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let hostId: String
    public let invoker: String
    public let terminal: String
    public let callbackAccount: String
    public let publicKey: String
    public let intentSignature: String

    enum CodingKeys: String, CodingKey, CaseIterable {
        case operation, v, requestId, requesterId, createdAt, expiresAt, hostId, invoker,
             terminal, callbackAccount, publicKey, intentSignature
    }

    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        operation = try c.decode(String.self, forKey: .operation)
        v = try c.decode(Int.self, forKey: .v)
        guard operation == "sudo-auth", v == 1 else { throw ApprovalError.invalidRequest }
        requestId = try c.decode(String.self, forKey: .requestId)
        requesterId = try c.decode(String.self, forKey: .requesterId)
        createdAt = try c.decode(UInt64.self, forKey: .createdAt)
        expiresAt = try c.decode(UInt64.self, forKey: .expiresAt)
        hostId = try c.decode(String.self, forKey: .hostId)
        invoker = try c.decode(String.self, forKey: .invoker)
        terminal = try c.decode(String.self, forKey: .terminal)
        callbackAccount = try c.decode(String.self, forKey: .callbackAccount)
        publicKey = try c.decode(String.self, forKey: .publicKey)
        intentSignature = try c.decode(String.self, forKey: .intentSignature)
        guard let signature = Data(base64Encoded: intentSignature), signature.count == 64,
              signature.base64EncodedString() == intentSignature else { throw ApprovalError.invalidRequest }
    }

    public func checkTime(_ now: UInt64) throws {
        guard now < expiresAt else { throw ApprovalError.expired }
        guard createdAt <= now || createdAt - now <= 90 else { throw ApprovalError.clockSkew }
    }

    func intent(audience: String) throws -> SudoIntent {
        try SudoIntent(request: self, audience: audience)
    }
}

struct SudoIntent {
    static let source = "127.0.0.1/32"
    let message: Data
    let principal: String
    let keyId: String
    let leaf: SSHPublicKey

    init(request r: SudoRequest, audience: String) throws {
        leaf = try SSHPublicKey(text: r.publicKey)
        guard r.requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil,
              CertificateIntent.identifier(r.requesterId), CertificateIntent.identifier(r.hostId),
              audience != "offline", CertificateIntent.audience(audience),
              r.terminal.wholeMatch(of: /[A-Za-z0-9\/._-]{0,96}/) != nil,
              r.createdAt >= 60, r.expiresAt >= r.createdAt, (30...300).contains(r.expiresAt - r.createdAt),
              leaf.algorithm == "ssh-ed25519", r.invoker != r.callbackAccount else { throw ApprovalError.invalidRequest }
        _ = try SSHAccount(r.invoker)
        _ = try SSHAccount(r.callbackAccount)
        var wire = SSHWireEncoder()
        for value in ["roger.sudo-intent.v1", r.requestId, audience, r.requesterId] { try wire.string(value) }
        wire.uint64(r.createdAt)
        wire.uint64(r.expiresAt)
        for value in [r.hostId, r.invoker, r.terminal, r.callbackAccount, Self.source] { try wire.string(value) }
        try wire.string(leaf.rawRepresentation)
        message = wire.data
        principal = r.hostId + ":sudo-auth:" + r.callbackAccount
        keyId = "roger:sudo-auth:" + r.requestId + ":" + RogerCore.digest(message)
    }
}

/// Only an enrolled, verified request can reach the sudo signing path.
public struct SudoReview: Sendable {
    public let request: SudoRequest
    public let requester: RequesterIdentity
    public let audience: String
    public let serverTime: UInt64

    public init(request: SudoRequest, requesters: [RequesterIdentity], audience: String,
                serverTime: UInt64, now: UInt64) throws {
        let intent = try request.intent(audience: audience)
        guard let requester = requesters.first(where: { $0.id == request.requesterId }),
              let signature = Data(base64Encoded: request.intentSignature),
              try ApplicationSignature.verify(signature, message: intent.message,
                    publicKey: SSHPublicKey(text: requester.publicKey)) else { throw ApprovalError.unknownRequester }
        try request.checkTime(now)
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90 else { throw ApprovalError.clockSkew }
        self.request = request
        self.requester = requester
        self.audience = audience
        self.serverTime = serverTime
    }

    public func approve(using signer: any P256MessageSigner, now: UInt64) async throws -> SSHCertificate {
        try request.checkTime(now)
        guard (now >= serverTime ? now - serverTime : serverTime - now) <= 90 else { throw ApprovalError.clockSkew }
        let intent = try request.intent(audience: audience)
        let prefix = try SSHCertificatePrefix(sudo: intent, request: request, approvalTime: now,
                                              caKey: SSHPublicKey(p256: signer.publicKey))
        let der = try await signer.sign(prefix.data, reason: "Approve sudo for \(request.invoker) on \(request.hostId)")
        return try prefix.sign(usingDER: { _ in der })
    }
}
