import Foundation
import Testing
@testable import OnePasswordCore

// The shell fetcher and the Swift host must agree on the module that will run.
@Test func fetcherUsesHostPin() throws {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    let script = try String(contentsOf: root.appendingPathComponent("scripts/fetch-op-core.sh"), encoding: .utf8)
    #expect(script.contains("VERSION=\(OnePasswordCore.sdkVersion)"))
    #expect(script.contains("SHA256=\(OnePasswordCore.moduleSHA256)"))
}
