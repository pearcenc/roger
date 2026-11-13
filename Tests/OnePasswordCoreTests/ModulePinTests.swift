import CryptoKit
import Foundation
import Testing
@testable import OnePasswordCore

// The vendored object, build script and Swift host must agree on the module.
@Test func vendoredModuleMatchesHostPin() throws {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    let script = try String(contentsOf: root.appendingPathComponent("scripts/fetch-op-core.sh"), encoding: .utf8)
    #expect(script.contains("VERSION=\(OnePasswordCore.sdkVersion)"))
    #expect(script.contains("SHA256=\(OnePasswordCore.moduleSHA256)"))
    let module = try Data(contentsOf: root.appendingPathComponent("third_party/onepassword/core.wasm"))
    #expect(module.prefix(8) == Data([0, 97, 115, 109, 1, 0, 0, 0]))
    let digest = SHA256.hash(data: module).map { String(format: "%02x", $0) }.joined()
    #expect(digest == OnePasswordCore.moduleSHA256)
    #expect(FileManager.default.fileExists(atPath: root.appendingPathComponent("third_party/onepassword/LICENSE").path))
}
