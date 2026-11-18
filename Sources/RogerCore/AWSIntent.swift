import Foundation

/// Unvalidated public fields for the isolated AWS intent codec, not a wire request.
public struct AWSIntentFields: Codable, Sendable {
    public var requestId: String
    public var nonce: Data
    public var audience: String
    public var requesterId: String
    public var createdAt: UInt64
    public var expiresAt: UInt64
    public var profileId: String
    public var profileRevision: Data
    public var duration: UInt32
    public var reason: String
    public var recipientKey: Data

    public init(requestId: String, nonce: Data, audience: String, requesterId: String,
                createdAt: UInt64, expiresAt: UInt64, profileId: String,
                profileRevision: Data, duration: UInt32, reason: String, recipientKey: Data) {
        self.requestId = requestId; self.nonce = nonce; self.audience = audience
        self.requesterId = requesterId; self.createdAt = createdAt; self.expiresAt = expiresAt
        self.profileId = profileId; self.profileRevision = profileRevision
        self.duration = duration; self.reason = reason; self.recipientKey = recipientKey
    }
}

/// Validated AWS-013 signing bytes. Callers still check trust, grants, replay and time.
/// No network, credentials, provider signing or existing request dispatch is involved.
public struct AWSIntent: Sendable {
    public let message: Data
    public let sealingInfo: Data
    public init(_ f: AWSIntentFields) throws {
        guard f.requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil,
              CertificateIntent.identifier(f.requesterId), CertificateIntent.identifier(f.profileId),
              f.audience != "offline", CertificateIntent.audience(f.audience),
              f.nonce.count == 32, f.profileRevision.count == 32, f.recipientKey.count == 32,
              f.duration == 900, CertificateIntent.reason(f.reason),
              f.expiresAt >= f.createdAt, (30...300).contains(f.expiresAt - f.createdAt)
        else { throw WireError.invalid }
        var wire = SSHWireEncoder()
        try wire.string("roger.aws-request-intent.v1")
        try wire.string("aws-session")
        try wire.string(f.requestId)
        try wire.string(f.nonce)
        try wire.string(f.audience)
        try wire.string(f.requesterId)
        wire.uint64(f.createdAt)
        wire.uint64(f.expiresAt)
        try wire.string(f.profileId)
        try wire.string(f.profileRevision)
        wire.uint32(f.duration)
        try wire.string(f.reason)
        try wire.string(f.recipientKey)
        message = wire.data
        var info = SSHWireEncoder()
        try info.string("roger.aws-credential-release.v1")
        try info.string(f.requestId)
        try info.string(f.audience)
        try info.string(f.profileId)
        try info.string(f.profileRevision)
        info.uint32(f.duration)
        sealingInfo = info.data
    }
}
