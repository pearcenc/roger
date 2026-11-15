import Foundation

/// Host-side memory for an Extism plugin: the `extism:host/env` kernel.
///
/// Extism plugins never share their linear memory with the host. They exchange
/// bytes through blocks in a separate, host-owned address space, addressed by
/// 64-bit offsets (offset 0 means "none"). This is a bump allocator that is
/// reset before every call, as the Extism runtime does, so blocks never outlive
/// one export call.
final class ExtismKernel {
    private var bytes: [UInt8] = [0]
    private var blocks: [UInt64: Int] = [:]
    private(set) var input: [UInt8] = []
    private(set) var outputRange: (offset: UInt64, length: UInt64)?
    private(set) var errorOffset: UInt64 = 0

    /// Upper bound on host memory per call; 1Password's own limit is 50 MB per message.
    static let limit = 256 * 1024 * 1024
    private let memoryLimit: Int

    init(memoryLimit: Int = ExtismKernel.limit) {
        precondition(memoryLimit > 0)
        self.memoryLimit = memoryLimit
    }

    func reset(input: [UInt8]) {
        bytes = [0]
        blocks = [:]
        self.input = input
        outputRange = nil
        errorOffset = 0
    }

    func alloc(_ count: UInt64) throws -> UInt64 {
        guard count > 0 else { return 0 }
        guard count <= UInt64(memoryLimit - bytes.count) else {
            throw CoreError.outputLimit
        }
        let offset = UInt64(bytes.count)
        bytes.append(contentsOf: repeatElement(0, count: Int(count)))
        blocks[offset] = Int(count)
        return offset
    }

    func free(_ offset: UInt64) {
        guard let size = blocks.removeValue(forKey: offset) else { return }
        bytes.replaceSubrange(Int(offset)..<Int(offset) + size, with: repeatElement(0, count: size))
    }

    func length(_ offset: UInt64) -> UInt64 { UInt64(blocks[offset] ?? 0) }

    private func index(_ offset: UInt64, _ width: Int) throws -> Int {
        // A load/store must remain inside one live allocation. Checking only
        // the backing buffer would permit use-after-free and cross-block reads.
        guard let (start, size) = blocks.first(where: { start, size in
            offset >= start && offset - start < UInt64(size)
        }), UInt64(width) <= UInt64(size) - (offset - start) else {
            throw CoreError.malformed
        }
        return Int(offset)
    }

    func loadU8(_ offset: UInt64) throws -> UInt8 { bytes[try index(offset, 1)] }

    func loadU64(_ offset: UInt64) throws -> UInt64 {
        let start = try index(offset, 8)
        var value: UInt64 = 0
        for i in 0..<8 { value |= UInt64(bytes[start + i]) << (8 * i) }
        return value
    }

    func storeU8(_ offset: UInt64, _ value: UInt8) throws { bytes[try index(offset, 1)] = value }

    func storeU64(_ offset: UInt64, _ value: UInt64) throws {
        let start = try index(offset, 8)
        for i in 0..<8 { bytes[start + i] = UInt8(truncatingIfNeeded: value >> (8 * i)) }
    }

    func inputLoadU8(_ offset: UInt64) throws -> UInt8 {
        guard offset < UInt64(input.count) else { throw CoreError.malformed }
        return input[Int(offset)]
    }

    func inputLoadU64(_ offset: UInt64) throws -> UInt64 {
        guard input.count >= 8, offset <= UInt64(input.count - 8) else {
            throw CoreError.malformed
        }
        var value: UInt64 = 0
        for i in 0..<8 { value |= UInt64(input[Int(offset) + i]) << (8 * i) }
        return value
    }

    func setOutput(_ offset: UInt64, _ length: UInt64) { outputRange = (offset, length) }
    func setError(_ offset: UInt64) { errorOffset = offset }

    /// Copies a whole block written by the plugin.
    func read(block offset: UInt64) throws -> [UInt8] {
        guard let count = blocks[offset] else {
            throw CoreError.malformed
        }
        return Array(bytes[Int(offset)..<Int(offset) + count])
    }

    func read(_ offset: UInt64, count: UInt64) throws -> [UInt8] {
        guard count > 0 else { return [] }
        guard count <= UInt64(Int.max) else { throw CoreError.outputLimit }
        _ = try index(offset, Int(count))
        return Array(bytes[Int(offset)..<Int(offset + count)])
    }

    /// Allocates a block holding `data` and returns its offset (0 for empty data).
    func write(_ data: some Collection<UInt8>) throws -> UInt64 {
        let offset = try alloc(UInt64(data.count))
        if offset != 0 { bytes.replaceSubrange(Int(offset)..<Int(offset) + data.count, with: data) }
        return offset
    }

    func output() throws -> [UInt8] {
        guard let outputRange else { return [] }
        return try read(outputRange.offset, count: outputRange.length)
    }

    // Never decode or expose the provider's secret-bearing error text.
    var hasError: Bool { errorOffset != 0 }
}
