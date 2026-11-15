import Foundation

/// Bounds JSON and rejects duplicate keys (including escaped aliases) before decoding.
public enum StrictJSON {
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try decodeBounded(type, from: data, maximumBytes: 65536, root: 123)
    }

    // Provider snapshots may be larger than a protocol request, and lists have
    // an array root. Keep the public request decoder's 64 KiB/object contract.
    static func decodeBounded<T: Decodable>(_ type: T.Type, from data: Data,
                                            maximumBytes: Int, root: UInt8) throws -> T {
        guard data.count <= maximumBytes, String(data: data, encoding: .utf8) != nil else { throw WireError.invalid }
        var scanner = Scanner(bytes: Array(data))
        try scanner.value(depth: 0)
        scanner.space()
        guard scanner.index == scanner.bytes.count, data.first(where: { ![9,10,13,32].contains($0) }) == root else { throw WireError.invalid }
        return try JSONDecoder().decode(type, from: data)
    }

    private struct Scanner {
        let bytes: [UInt8]
        var index = 0
        mutating func space() { while index < bytes.count && [9,10,13,32].contains(bytes[index]) { index += 1 } }
        mutating func take(_ byte: UInt8) -> Bool {
            space()
            guard index < bytes.count, bytes[index] == byte else { return false }
            index += 1; return true
        }
        mutating func string() throws -> String {
            space(); let start = index
            guard take(34) else { throw WireError.invalid }
            while index < bytes.count {
                let b = bytes[index]; index += 1
                if b == 34 { return try JSONDecoder().decode(String.self, from: Data(bytes[start..<index])) }
                if b == 92 { guard index < bytes.count else { throw WireError.invalid }; index += 1 }
            }
            throw WireError.invalid
        }
        mutating func value(depth: Int) throws {
            guard depth < 32 else { throw WireError.invalid }
            space(); guard index < bytes.count else { throw WireError.invalid }
            if bytes[index] == 34 { _ = try string(); return }
            if take(123) {
                var keys = Set<String>()
                if take(125) { return }
                repeat {
                    guard keys.insert(try string()).inserted, take(58) else { throw WireError.invalid }
                    try value(depth: depth + 1)
                    if take(125) { return }
                    guard take(44) else { throw WireError.invalid }
                } while true
            }
            if take(91) {
                if take(93) { return }
                repeat {
                    try value(depth: depth + 1)
                    if take(93) { return }
                    guard take(44) else { throw WireError.invalid }
                } while true
            }
            let start = index
            while index < bytes.count && ![9,10,13,32,44,93,125].contains(bytes[index]) { index += 1 }
            guard index > start else { throw WireError.invalid }
            // JSONDecoder validates numbers, booleans and null, including their grammar.
            _ = try JSONSerialization.jsonObject(with: Data(bytes[start..<index]), options: .fragmentsAllowed)
        }
    }
}

struct JSONKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

func rejectUnknown(_ decoder: Decoder, _ allowed: [String]) throws {
    let container = try decoder.container(keyedBy: JSONKey.self)
    guard Set(container.allKeys.map(\.stringValue)).isSubset(of: Set(allowed)) else { throw WireError.invalid }
}
