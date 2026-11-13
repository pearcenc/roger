import Foundation
import Testing
@testable import RogerCore

/// SWT-001: independently known bytes, every truncated prefix, and strict bounds.
@Test func wirePrimitives() throws {
    var encoder = SSHWireEncoder()
    encoder.uint32(0x01020304)
    encoder.uint64(0xfedcba9876543210)
    try encoder.string(Data([0, 255]))
    let expected = Data([1,2,3,4,254,220,186,152,118,84,50,16,0,0,0,2,0,255])
    #expect(encoder.data == expected)
    var decoder = try SSHWireDecoder(expected, maximum: expected.count)
    #expect(try decoder.uint32() == 0x01020304)
    #expect(try decoder.uint64() == 0xfedcba9876543210)
    #expect(try decoder.string(maximum: 2) == Data([0,255]))
    try decoder.end()
    for count in 0..<expected.count {
        #expect(throws: WireError.self) {
            var d = try SSHWireDecoder(Data(expected.prefix(count)), maximum: expected.count)
            _ = try d.uint32(); _ = try d.uint64(); _ = try d.string(maximum: 2)
            try d.end()
        }
    }
    for value: [UInt8] in [[255,255,255,255], [0,0,0,3,1,2], [0,0,0,2,1,2]] {
        #expect(throws: WireError.self) {
            var d = try SSHWireDecoder(Data(value), maximum: 16)
            _ = try d.string(maximum: 1)
        }
    }
    #expect(throws: WireError.self) { try SSHWireDecoder(expected, maximum: expected.count - 1) }
    #expect(throws: WireError.self) {
        var d = try SSHWireDecoder(Data([0,0,0,0,42]), maximum: 5)
        _ = try d.string(maximum: 0)
        try d.end()
    }
    for value: [UInt8] in [[], [0], [128], [255], [0,1], [0,0,128]] {
        #expect(throws: WireError.self) {
            var e = SSHWireEncoder()
            try e.mpint(Data(value))
        }
        #expect(throws: WireError.self) {
            var e = SSHWireEncoder()
            try e.string(Data(value))
            var d = try SSHWireDecoder(e.data, maximum: 100)
            _ = try d.mpint(maximum: 100)
        }
    }
    for value: [UInt8] in [[1], [127], [0,128], [1,0]] {
        var e = SSHWireEncoder()
        try e.mpint(Data(value))
        var d = try SSHWireDecoder(e.data, maximum: 100)
        #expect(try d.mpint(maximum: 100) == Data(value))
        try d.end()
    }
}
