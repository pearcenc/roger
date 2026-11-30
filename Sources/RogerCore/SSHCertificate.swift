import Foundation

/// Fields decoded from the exact bytes covered by the CA signature.
public struct SSHCertificateContents: Equatable, Sendable {
    public let nonce: Data
    public let leafKey: SSHPublicKey
    public let serial: UInt64
    public let requestId: String
    public let keyId: String
    public let principal: String
    public let validAfter: UInt64
    public let validBefore: UInt64
    public let sources: SourceAddresses
    public let caKey: SSHPublicKey

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.nonce == rhs.nonce && lhs.leafKey == rhs.leafKey && lhs.serial == rhs.serial &&
        lhs.requestId == rhs.requestId && lhs.keyId == rhs.keyId && lhs.principal == rhs.principal &&
        lhs.validAfter == rhs.validAfter && lhs.validBefore == rhs.validBefore &&
        lhs.sources.values == rhs.sources.values && lhs.caKey == rhs.caKey
    }
}

/// An issuance prefix can only be constructed from typed fields in Roger's
/// fixed shell or sudo shape. There is no API to sign an imported opaque byte buffer.
public struct SSHCertificatePrefix: Sendable {
    public let data: Data
    public let contents: SSHCertificateContents
    private let sudo: Bool

    public init(requestId: String, leafKey: SSHPublicKey, hostID: String,
                account: SSHAccount, sources: SourceAddresses, approvalTime: UInt64,
                durationSeconds: UInt32, caKey: SSHPublicKey,
                randomBytes: (Int) throws -> Data = SSHCertificatePrefix.systemRandomBytes) throws {
        guard requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil,
              leafKey.algorithm == "ssh-ed25519", caKey.algorithm == "ecdsa-sha2-nistp256",
              CertificateIntent.identifier(hostID),
              CertificateIntent.durationRange.contains(durationSeconds),
              approvalTime >= 60, approvalTime <= UInt64.max - UInt64(durationSeconds) else { throw WireError.invalid }
        try self.init(requestId: requestId, keyId: "roger:" + requestId,
                      principal: hostID + ":" + account.value, leafKey: leafKey,
                      sources: sources, validAfter: approvalTime - 60,
                      validBefore: approvalTime + UInt64(durationSeconds), caKey: caKey,
                      sudo: false, randomBytes: randomBytes)
    }

    init(sudo intent: SudoIntent, request: SudoRequest, approvalTime: UInt64, caKey: SSHPublicKey) throws {
        guard approvalTime >= 60, approvalTime < request.expiresAt else { throw WireError.invalid }
        try self.init(requestId: request.requestId, keyId: intent.keyId, principal: intent.principal,
                      leafKey: intent.leaf, sources: SourceAddresses([SudoIntent.source]),
                      validAfter: approvalTime - 60, validBefore: request.expiresAt, caKey: caKey,
                      sudo: true, randomBytes: Self.systemRandomBytes)
    }

    private init(requestId: String, keyId: String, principal: String, leafKey: SSHPublicKey,
                 sources: SourceAddresses, validAfter: UInt64, validBefore: UInt64, caKey: SSHPublicKey,
                 sudo: Bool, randomBytes: (Int) throws -> Data) throws {
        let nonce = try randomBytes(32)
        guard nonce.count == 32 else { throw WireError.invalid }
        var serial: UInt64 = 0
        repeat {
            var random = try SSHWireDecoder(randomBytes(8), maximum: 8)
            serial = try random.uint64()
            try random.end()
        } while serial == 0
        let expected = SSHCertificateContents(
            nonce: nonce, leafKey: leafKey, serial: serial, requestId: requestId, keyId: keyId,
            principal: principal, validAfter: validAfter, validBefore: validBefore,
            sources: sources, caKey: caKey)
        let encoded = try CertificateCodec.encode(expected, sudo: sudo)
        // Validate the exact buffer before a caller can present it to a signer.
        let decoded = try SSHCertificate.decodePrefix(encoded, sudo: sudo)
        guard decoded == expected else { throw WireError.invalid }
        contents = decoded
        data = encoded
        self.sudo = sudo
    }

    /// The future enclave adapter receives only these already decoded bytes.
    /// A wrong key, wrong message, or malformed DER produces no certificate.
    public func sign(usingDER signer: (Data) throws -> Data) throws -> SSHCertificate {
        let signature = try P256Signature(der: signer(data))
        guard try signature.verify(message: data, publicKey: contents.caKey) else { throw WireError.invalid }
        var envelope = SSHWireEncoder()
        try envelope.string("ecdsa-sha2-nistp256")
        try envelope.string(signature.sshBlob)
        var final = SSHWireEncoder()
        try final.string(envelope.data)
        return try SSHCertificate(blob: data + final.data, sudo: sudo)
    }

    public static func systemRandomBytes(_ count: Int) throws -> Data {
        guard (1...64).contains(count) else { throw WireError.invalid }
        var random = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &random) })
    }
}

/// A strictly parsed, cryptographically verified Roger user certificate.
/// Decoding verifies its signature but does not assert current validity or host
/// trust: sshd enforces those when the leaf proves possession of its key.
public struct SSHCertificate: Sendable {
    public static let algorithm = "ssh-ed25519-cert-v01@openssh.com"
    public let contents: SSHCertificateContents
    public let blob: Data

    public init(blob: Data) throws {
        try self.init(blob: blob, sudo: false)
    }

    fileprivate init(blob: Data, sudo: Bool) throws {
        var wire = try SSHWireDecoder(blob, maximum: 4096)
        contents = try CertificateCodec.decode(&wire, sudo: sudo)
        let prefix = Data(blob.prefix(wire.position))
        var envelope = try SSHWireDecoder(wire.string(maximum: 128), maximum: 128)
        guard try envelope.string(maximum: 32) == Data("ecdsa-sha2-nistp256".utf8) else { throw WireError.invalid }
        let signature = try P256Signature(sshBlob: envelope.string(maximum: 74))
        try envelope.end()
        try wire.end()
        guard try signature.verify(message: prefix, publicKey: contents.caKey) else { throw WireError.invalid }
        self.blob = blob
    }

    public init(text: String) throws {
        let (algorithm, blob) = try SSHText.decode(text, maximumBlob: 4096)
        guard algorithm == Self.algorithm else { throw WireError.invalid }
        try self.init(blob: blob)
    }

    public var text: String { Self.algorithm + " " + blob.base64EncodedString() }

    /// Used before biometric authorization to compare the prefix with review.
    public static func decodePrefix(_ prefix: Data) throws -> SSHCertificateContents {
        try decodePrefix(prefix, sudo: false)
    }

    fileprivate static func decodePrefix(_ prefix: Data, sudo: Bool) throws -> SSHCertificateContents {
        var wire = try SSHWireDecoder(prefix, maximum: 4096)
        let contents = try CertificateCodec.decode(&wire, sudo: sudo)
        try wire.end()
        return contents
    }
}

private enum CertificateCodec {
    static func principal(_ value: String, maximum: Int = 255) -> Bool {
        (1...maximum).contains(value.utf8.count) && value.utf8.allSatisfy { (0x21...0x7e).contains($0) && $0 != 0x2c }
    }

    static func encode(_ c: SSHCertificateContents, sudo: Bool) throws -> Data {
        var wire = SSHWireEncoder()
        try wire.string(SSHCertificate.algorithm)
        try wire.string(c.nonce)
        try wire.string(c.leafKey.rawRepresentation)
        wire.uint64(c.serial)
        wire.uint32(1)
        try wire.string(c.keyId)
        var principals = SSHWireEncoder()
        try principals.string(c.principal)
        try wire.string(principals.data)
        wire.uint64(c.validAfter)
        wire.uint64(c.validBefore)
        var value = SSHWireEncoder()
        try value.string(c.sources.joined)
        var critical = SSHWireEncoder()
        try critical.string("source-address")
        try critical.string(value.data)
        try wire.string(critical.data)
        var extensions = SSHWireEncoder()
        if !sudo {
            try extensions.string("permit-pty")
            try extensions.string(Data())
        }
        try wire.string(extensions.data)
        try wire.string(Data())
        try wire.string(c.caKey.blob)
        return wire.data
    }

    static func decode(_ wire: inout SSHWireDecoder, sudo: Bool) throws -> SSHCertificateContents {
        guard try wire.string(maximum: 64) == Data(SSHCertificate.algorithm.utf8) else { throw WireError.invalid }
        let nonce = try wire.string(maximum: 32)
        guard nonce.count == 32 else { throw WireError.invalid }
        let leaf = try SSHPublicKey(ed25519: wire.string(maximum: 32))
        let serial = try wire.uint64()
        guard serial != 0, try wire.uint32() == 1 else { throw WireError.invalid }
        let keyId = try text(wire.string(maximum: 113))
        var principals = try SSHWireDecoder(wire.string(maximum: 259), maximum: 259)
        let name = try text(principals.string(maximum: 255))
        guard principal(name) else { throw WireError.invalid }
        try principals.end()
        let after = try wire.uint64()
        let before = try wire.uint64()
        guard after < before else { throw WireError.invalid }
        let reservedPrincipal = name.wholeMatch(of: /[a-z0-9][a-z0-9._-]{0,62}:sudo-auth:[a-z_][a-z0-9_-]{0,31}/) != nil
        let requestId: String
        if sudo {
            guard reservedPrincipal, before - after <= 450,
                  keyId.wholeMatch(of: /roger:sudo-auth:[0-9a-f]{32}:[0-9a-f]{64}/) != nil
            else { throw WireError.invalid }
            requestId = String(keyId.dropFirst("roger:sudo-auth:".count).prefix(32))
        } else {
            guard !reservedPrincipal, keyId.wholeMatch(of: /roger:[0-9a-f]{32}/) != nil else { throw WireError.invalid }
            requestId = String(keyId.dropFirst("roger:".count))
        }
        var critical = try SSHWireDecoder(wire.string(maximum: 1024), maximum: 1024)
        guard try critical.string(maximum: 32) == Data("source-address".utf8) else { throw WireError.invalid }
        var nested = try SSHWireDecoder(critical.string(maximum: 1024), maximum: 1024)
        let addresses = try text(nested.string(maximum: 1024)).split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        let sources = try SourceAddresses(addresses)
        try nested.end()
        try critical.end()
        var extensions = try SSHWireDecoder(wire.string(maximum: 64), maximum: 64)
        if sudo {
            guard sources.values == [SudoIntent.source] else { throw WireError.invalid }
        } else {
            guard try extensions.string(maximum: 32) == Data("permit-pty".utf8),
                  try extensions.string(maximum: 0).isEmpty else { throw WireError.invalid }
        }
        try extensions.end()
        guard try wire.string(maximum: 0).isEmpty else { throw WireError.invalid }
        let ca = try SSHPublicKey(blob: wire.string(maximum: 256))
        guard ca.algorithm == "ecdsa-sha2-nistp256" else { throw WireError.invalid }
        return SSHCertificateContents(nonce: nonce, leafKey: leaf, serial: serial,
                                      requestId: requestId, keyId: keyId, principal: name,
                                      validAfter: after, validBefore: before, sources: sources, caKey: ca)
    }

    private static func text(_ bytes: Data) throws -> String {
        guard let text = String(data: bytes, encoding: .utf8) else { throw WireError.invalid }
        return text
    }
}
