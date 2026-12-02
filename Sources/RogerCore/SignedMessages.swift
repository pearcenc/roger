import CryptoKit
import Foundation

/// Unvalidated secret request fields. Nil item fields mean a list; an empty or
/// half-present item is never treated as a list.
public struct SecretIntentFields: Codable, Sendable {
    public var requestId: String
    public var audience: String
    public var requesterId: String
    public var createdAt: UInt64
    public var expiresAt: UInt64
    public var reason: String
    public var hostId: String
    public var recipientKey: Data
    public var itemId: String?
    public var itemName: String?

    public init(requestId: String, audience: String, requesterId: String, createdAt: UInt64,
                expiresAt: UInt64, reason: String, hostId: String, recipientKey: Data,
                itemId: String? = nil, itemName: String? = nil) {
        self.requestId = requestId; self.audience = audience; self.requesterId = requesterId
        self.createdAt = createdAt; self.expiresAt = expiresAt; self.reason = reason
        self.hostId = hostId; self.recipientKey = recipientKey
        self.itemId = itemId; self.itemName = itemName
    }
}

/// PRO-024 secret intent and PRO-050 sealing context. Construction does not
/// authorize a vault read; enrollment, clock and policy checks remain required.
public struct SecretIntent: Sendable {
    public static let onlyVault = "@only"
    public static let vaultDirectory = "@vaults"
    public let message: Data
    public let sealingInfo: Data
    public init(_ f: SecretIntentFields) throws {
        let validTarget = CertificateIntent.identifier(f.hostId) || f.hostId == Self.onlyVault ||
            (f.hostId == Self.vaultDirectory && f.itemId == nil && f.itemName == nil)
        guard f.requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil,
              validTarget, CertificateIntent.identifier(f.requesterId),
              f.audience != "offline", CertificateIntent.audience(f.audience),
              f.expiresAt >= f.createdAt, (30...300).contains(f.expiresAt - f.createdAt),
              CertificateIntent.reason(f.reason), f.recipientKey.count == 32 else { throw WireError.invalid }
        switch (f.itemId, f.itemName) {
        case (nil, nil): break
        case let (.some(id), .some(name)):
            guard id.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,63}/) != nil,
                  !name.isEmpty, CertificateIntent.reason(name) else { throw WireError.invalid }
        default: throw WireError.invalid
        }
        var wire = SSHWireEncoder()
        for value in ["roger.secret-intent.v1", f.requestId, f.audience, f.requesterId] { try wire.string(value) }
        wire.uint64(f.createdAt); wire.uint64(f.expiresAt)
        try wire.string(f.reason); try wire.string(f.hostId); try wire.string(f.recipientKey)
        try wire.string(f.itemId ?? ""); try wire.string(f.itemName ?? "")
        message = wire.data
        var info = SSHWireEncoder()
        for value in ["roger.secret-release.v1", f.requestId, f.hostId, f.itemId ?? "", f.itemName ?? ""] {
            try info.string(value)
        }
        sealingInfo = info.data
    }
}

/// Exact HTTP bytes supplied by the transport. The target is never decoded,
/// sorted or normalized, and the body is hashed here, not by the caller.
public struct HTTPAuthFields: Codable, Sendable {
    public var audience: String
    public var key: String
    public var method: String
    public var target: String
    public var ts: UInt64
    public var body: Data
    public init(audience: String, key: String, method: String, target: String, ts: UInt64, body: Data) {
        self.audience = audience; self.key = key; self.method = method
        self.target = target; self.ts = ts; self.body = body
    }
}

public struct HTTPAuthMessage: Sendable {
    public let message: Data
    public init(_ f: HTTPAuthFields) throws {
        let digest = String(f.key.dropFirst(7))
        guard f.audience != "offline", CertificateIntent.audience(f.audience),
              f.key.hasPrefix("SHA256:"), let decoded = Data(base64Encoded: digest + "="),
              decoded.count == 32, decoded.base64EncodedString() == digest + "=",
              f.method.wholeMatch(of: /[A-Z]+/) != nil,
              f.target.hasPrefix("/"), !f.target.hasPrefix("//"),
              f.target.utf8.allSatisfy({ (33...126).contains($0) && $0 != 35 }),
              f.body.count <= 65536 else { throw WireError.invalid }
        var wire = SSHWireEncoder()
        for value in ["roger.http-auth.v1", f.audience, f.key, f.method, f.target] { try wire.string(value) }
        wire.uint64(f.ts)
        try wire.string(Data(SHA256.hash(data: f.body)))
        message = wire.data
    }
}

/// PRO-015 raw application signature verification. Callers select a typed message
/// builder and the independently enrolled key; this function grants no authority.
public enum ApplicationSignature {
    public static func verify(_ signature: Data, message: Data, publicKey: SSHPublicKey) throws -> Bool {
        switch publicKey.algorithm {
        case "ssh-ed25519":
            guard signature.count == 64 else { throw WireError.invalid }
            return try Curve25519.Signing.PublicKey(rawRepresentation: publicKey.rawRepresentation)
                .isValidSignature(signature, for: message)
        case "ecdsa-sha2-nistp256":
            return try P256Signature(rawRepresentation: signature).verify(message: message, publicKey: publicKey)
        default: throw WireError.invalid
        }
    }
}
