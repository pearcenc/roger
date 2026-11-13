import Foundation

/// Malformed protocol input. Errors carry no request data.
public enum WireError: Error { case invalid }

/// SSH primitives shared by canonical messages and certificates.
public struct SSHWireEncoder {
    public private(set) var data = Data()
    public init() {}

    public mutating func uint32(_ value: UInt32) {
        for shift in stride(from: 24, through: 0, by: -8) {
            data.append(UInt8(truncatingIfNeeded: value >> shift))
        }
    }
    public mutating func uint64(_ value: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            data.append(UInt8(truncatingIfNeeded: value >> shift))
        }
    }
    public mutating func string(_ value: Data) throws {
        guard let count = UInt32(exactly: value.count) else { throw WireError.invalid }
        uint32(count)
        data.append(value)
    }
    public mutating func string(_ value: String) throws { try string(Data(value.utf8)) }
    /// Encodes an already minimal positive integer body, without normalization.
    public mutating func mpint(_ value: Data) throws {
        try SSHWireDecoder.validatePositiveMPInt(value)
        try string(value)
    }
}

/// Reads a context-bounded buffer. Every length is checked before copying.
public struct SSHWireDecoder {
    private let bytes: [UInt8]
    private var offset = 0
    /// Offset after the last complete field, used to identify signed prefixes.
    public var position: Int { offset }
    public init(_ data: Data, maximum: Int) throws {
        guard maximum >= 0, data.count <= maximum else { throw WireError.invalid }
        bytes = Array(data)
    }
    private mutating func take(_ count: Int) throws -> ArraySlice<UInt8> {
        guard count >= 0, count <= bytes.count - offset else { throw WireError.invalid }
        let start = offset
        offset += count
        return bytes[start..<offset]
    }
    public mutating func uint32() throws -> UInt32 {
        try take(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }
    public mutating func uint64() throws -> UInt64 {
        try take(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }
    public mutating func string(maximum: Int) throws -> Data {
        let count = try uint32()
        guard maximum >= 0, UInt64(count) <= UInt64(maximum),
              UInt64(count) <= UInt64(bytes.count - offset) else { throw WireError.invalid }
        return Data(try take(Int(count)))
    }
    public mutating func mpint(maximum: Int) throws -> Data {
        let value = try string(maximum: maximum)
        try Self.validatePositiveMPInt(value)
        return value
    }
    public func end() throws {
        guard offset == bytes.count else { throw WireError.invalid }
    }
    /// Checks the body of a nonzero, positive, minimally encoded SSH mpint.
    public static func validatePositiveMPInt(_ data: Data) throws {
        let bytes = Array(data)
        guard let first = bytes.first, first & 0x80 == 0,
              first != 0 || (bytes.count > 1 && bytes[1] & 0x80 != 0)
        else { throw WireError.invalid }
    }
}
