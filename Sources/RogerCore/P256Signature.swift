import CryptoKit
import Foundation

/// A range-checked P-256 signature with strict DER, SSH mpint and application
/// raw-r||s conversions. No conversion hashes the message or changes its bytes.
public struct P256Signature: Sendable {
    public let rawRepresentation: Data
    private static let order: [UInt8] = [
        0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51,
    ]

    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == 64 else { throw WireError.invalid }
        for component in [Array(rawRepresentation.prefix(32)), Array(rawRepresentation.suffix(32))] {
            guard component.contains(where: { $0 != 0 }), component.lexicographicallyPrecedes(Self.order)
            else { throw WireError.invalid }
        }
        self.rawRepresentation = rawRepresentation
    }

    public init(der: Data) throws {
        guard (8...72).contains(der.count) else { throw WireError.invalid }
        let bytes = Array(der)
        guard bytes[0] == 0x30, bytes[1] < 128, Int(bytes[1]) == bytes.count - 2 else { throw WireError.invalid }
        var offset = 2
        func integer() throws -> Data {
            guard offset + 2 <= bytes.count, bytes[offset] == 2 else { throw WireError.invalid }
            let count = Int(bytes[offset + 1])
            offset += 2
            guard (1...33).contains(count), count <= bytes.count - offset else { throw WireError.invalid }
            let body = Data(bytes[offset..<offset + count])
            offset += count
            return try Self.fixedWidth(body)
        }
        let r = try integer()
        let s = try integer()
        guard offset == bytes.count else { throw WireError.invalid }
        try self.init(rawRepresentation: r + s)
    }

    public init(sshBlob: Data) throws {
        var wire = try SSHWireDecoder(sshBlob, maximum: 74)
        let r = try Self.fixedWidth(wire.mpint(maximum: 33))
        let s = try Self.fixedWidth(wire.mpint(maximum: 33))
        try wire.end()
        try self.init(rawRepresentation: r + s)
    }

    public var sshBlob: Data {
        get throws {
            var wire = SSHWireEncoder()
            for component in [rawRepresentation.prefix(32), rawRepresentation.suffix(32)] {
                var body = Data(component.drop(while: { $0 == 0 }))
                if let first = body.first, first & 0x80 != 0 { body.insert(0, at: body.startIndex) }
                try wire.mpint(body)
            }
            return wire.data
        }
    }

    public func verify(message: Data, publicKey: SSHPublicKey) throws -> Bool {
        guard publicKey.algorithm == "ecdsa-sha2-nistp256" else { throw WireError.invalid }
        let key = try P256.Signing.PublicKey(x963Representation: publicKey.rawRepresentation)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: rawRepresentation)
        // CryptoKit's data API hashes once with SHA-256.
        return key.isValidSignature(signature, for: message)
    }

    private static func fixedWidth(_ body: Data) throws -> Data {
        try SSHWireDecoder.validatePositiveMPInt(body)
        guard body.count <= 33 else { throw WireError.invalid }
        let magnitude = body.drop(while: { $0 == 0 })
        guard magnitude.count <= 32 else { throw WireError.invalid }
        return Data(repeating: 0, count: 32 - magnitude.count) + magnitude
    }
}
