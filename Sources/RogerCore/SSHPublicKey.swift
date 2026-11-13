import CryptoKit
import Foundation

/// The two public-key forms Roger accepts. Construction validates the complete
/// blob, including P-256 curve membership; private keys have no representation.
public struct SSHPublicKey: Equatable, Sendable {
    public let algorithm: String
    public let rawRepresentation: Data
    public let blob: Data

    public init(ed25519 bytes: Data) throws {
        guard bytes.count == 32 else { throw WireError.invalid }
        var wire = SSHWireEncoder()
        try wire.string("ssh-ed25519")
        try wire.string(bytes)
        try self.init(blob: wire.data)
    }

    public init(p256 bytes: Data) throws {
        var wire = SSHWireEncoder()
        try wire.string("ecdsa-sha2-nistp256")
        try wire.string("nistp256")
        try wire.string(bytes)
        try self.init(blob: wire.data)
    }

    public init(blob: Data) throws {
        var wire = try SSHWireDecoder(blob, maximum: 256)
        let algorithm = try wire.string(maximum: 32)
        let raw: Data
        switch algorithm {
        case Data("ssh-ed25519".utf8):
            raw = try wire.string(maximum: 32)
            guard raw.count == 32 else { throw WireError.invalid }
        case Data("ecdsa-sha2-nistp256".utf8):
            guard try wire.string(maximum: 16) == Data("nistp256".utf8) else { throw WireError.invalid }
            raw = try wire.string(maximum: 65)
            guard raw.count == 65, raw.first == 4 else { throw WireError.invalid }
            _ = try P256.Signing.PublicKey(x963Representation: raw)
        default:
            throw WireError.invalid
        }
        try wire.end()
        self.algorithm = String(decoding: algorithm, as: UTF8.self)
        rawRepresentation = raw
        self.blob = blob
    }

    public init(text: String) throws {
        let (algorithm, blob) = try SSHText.decode(text, maximumBlob: 256)
        try self.init(blob: blob)
        guard self.algorithm == algorithm else { throw WireError.invalid }
    }

    public var text: String { algorithm + " " + blob.base64EncodedString() }
    public var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
}

/// A single bounded OpenSSH public line, with an optional ignored comment.
enum SSHText {
    static func decode(_ text: String, maximumBlob: Int) throws -> (String, Data) {
        guard text.utf8.count <= 8192 else { throw WireError.invalid }
        var line = text
        if line.hasSuffix("\n") { line.removeLast() }
        if line.hasSuffix("\r") { line.removeLast() }
        guard !line.utf8.contains(where: { $0 < 32 || $0 == 127 }) else { throw WireError.invalid }
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count >= 2, !parts[0].isEmpty, !parts[1].isEmpty,
              parts[1].utf8.count <= ((maximumBlob + 2) / 3) * 4,
              let blob = Data(base64Encoded: String(parts[1])), blob.count <= maximumBlob,
              blob.base64EncodedString() == parts[1] else { throw WireError.invalid }
        return (String(parts[0]), blob)
    }
}
