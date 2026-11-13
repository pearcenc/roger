import Foundation
import Testing
@testable import OnePasswordCore

@Test func kernelBlocksRoundTrip() throws {
    let kernel = ExtismKernel()
    kernel.reset(input: Array("hello, extism".utf8))
    #expect(try kernel.inputLoadU64(0) == UInt64(littleEndian: Array("hello, e".utf8).withUnsafeBytes { $0.load(as: UInt64.self) }))
    #expect(try kernel.inputLoadU8(12) == UInt8(ascii: "m"))
    #expect(throws: ExtismKernelError.self) { try kernel.inputLoadU8(13) }

    let a = try kernel.alloc(16)
    #expect(a != 0 && kernel.length(a) == 16)
    try kernel.storeU64(a, 0x0102_0304_0506_0708)
    try kernel.storeU8(a + 8, 0xff)
    #expect(try kernel.loadU64(a) == 0x0102_0304_0506_0708)
    #expect(try kernel.loadU8(a) == 0x08)
    #expect(try kernel.loadU8(a + 8) == 0xff)
    #expect(throws: ExtismKernelError.self) { try kernel.loadU8(0) }
    #expect(throws: ExtismKernelError.self) { try kernel.loadU64(a + 9) }

    let b = try kernel.write(Array("out".utf8))
    kernel.setOutput(b, 3)
    #expect(try kernel.output() == Array("out".utf8))
    kernel.free(a)
    #expect(kernel.length(a) == 0)
    #expect(try kernel.alloc(0) == 0)

    kernel.reset(input: [])
    #expect(try kernel.output() == [])
    #expect(try kernel.errorMessage() == nil)
}

@Test func httpBlocksNonOnePasswordHosts() throws {
    let http = BlockingHTTP()
    for url in ["https://example.com/", "http://my.1password.com/", "https://1password.com.evil.net/",
                "https://evil1password.com/"] {
        let request = try JSONSerialization.data(withJSONObject: ["url": url, "method": "GET"])
        #expect(throws: OnePasswordError.self) { try http.send(request: Array(request), body: nil) }
    }
}

/// build/onepassword/core.wasm, fetched by scripts/fetch-op-core.sh.
let coreURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("../../build/onepassword/core.wasm").standardizedFileURL

@Test(.enabled(if: FileManager.default.fileExists(atPath: coreURL.path)))
func realCoreRejectsMalformedToken() async throws {
    let clock = ContinuousClock()
    let start = clock.now
    let core = try OnePasswordCore(wasm: [UInt8](Data(contentsOf: coreURL)))
    print("core load: parse \(core.loadTimings.parse), instantiate \(core.loadTimings.instantiate), total \(clock.now - start)")
    let signIn = clock.now
    do {
        _ = try core.initClient(.init(token: "ops_not-a-real-token", integrationName: "Roger test",
                                      integrationVersion: "0.0.0"))
        Issue.record("A malformed token was accepted")
    } catch let error as OnePasswordError {
        print("init_client error after \(clock.now - signIn): \(error.message)")
        #expect(!error.message.isEmpty)
    }
}
