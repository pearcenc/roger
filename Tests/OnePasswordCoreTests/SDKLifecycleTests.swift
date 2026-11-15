import Foundation
import Testing
@testable import OnePasswordCore

private final class StubSession: SDKSession {
    var events: [String] = []
    var invocationFailure: CoreError?
    var signInFailure: CoreError?
    var cleanupFailure = false
    func beginRead(deadline: ContinuousClock.Instant) throws { events.append("begin") }
    func signIn(token: String) throws -> UInt64 {
        events.append("sign-in")
        if let signInFailure { throw signInFailure }
        return 42
    }
    func invoke(_ read: SDKRead, client: UInt64) throws -> Data {
        events.append("invoke")
        #expect(client == 42)
        if let invocationFailure { throw invocationFailure }
        return Data("[]".utf8)
    }
    func release(client: UInt64) throws {
        events.append("release")
        #expect(client == 42)
        if cleanupFailure { throw CoreError.other }
    }
}

@Test func sdkReusesInstanceButNeverClientAcrossReads() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    var loads = 0
    var unwraps = 0
    for _ in 0..<2 {
        _ = try coordinator.read(.list(vaultID: "vault"), deadline: .now.advanced(by: .seconds(60)), token: {
            unwraps += 1
            return "synthetic"
        }, makeSession: {
            loads += 1
            return stub
        })
    }
    #expect(loads == 1)
    #expect(unwraps == 2)
    #expect(stub.events == ["begin", "sign-in", "invoke", "release", "begin", "sign-in", "invoke", "release"])
}

@Test func sdkReleasesFailedReadsAndRefusesUseAfterCleanupFailure() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    stub.invocationFailure = .network
    #expect(throws: CoreError.network) {
        try coordinator.read(.item(vaultID: "vault", itemID: "item"), deadline: .now, token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in", "invoke", "release"])
    stub.invocationFailure = nil
    stub.cleanupFailure = true
    #expect(throws: CoreError.other) {
        try coordinator.read(.list(vaultID: "vault"), deadline: .now, token: { "synthetic" }, makeSession: { stub })
    }
    let before = stub.events
    #expect(throws: CoreError.other) {
        try coordinator.read(.list(vaultID: "vault"), deadline: .now, token: {
            Issue.record("A poisoned instance must not unwrap another token")
            return "synthetic"
        }, makeSession: { stub })
    }
    #expect(stub.events == before)
}

@Test func sdkRejectsInvalidInputBeforeLoadingOrUnwrapping() throws {
    let coordinator = SDKReadCoordinator()
    for read in [SDKRead.list(vaultID: "../vault"), .item(vaultID: "vault", itemID: "op://reference"),
                 .item(vaultID: "vault", itemID: String(repeating: "a", count: 65))] {
        #expect(throws: CoreError.malformed) {
            try coordinator.read(read, deadline: .now, token: {
                Issue.record("Invalid input unwrapped token"); return "synthetic"
            }, makeSession: {
                Issue.record("Invalid input loaded module"); return StubSession()
            })
        }
    }
}

@Test func sdkFailedSignInDoesNotReadAndUnwrapErrorsAreSanitized() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    stub.signInFailure = .auth
    #expect(throws: CoreError.auth) {
        try coordinator.read(.list(vaultID: "vault"), deadline: .now, token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in"])
    #expect(throws: CoreError.other) {
        try coordinator.read(.list(vaultID: "vault"), deadline: .now,
                             token: { throw NSError(domain: "synthetic-secret", code: 1) }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in", "begin"])
}

@Test func sdkInvocationShapeMatchesPinnedSDK() throws {
    for (read, expectedName, expectedParams) in [
        (SDKRead.list(vaultID: "vault"), "ItemsList", Set(["vault_id", "filters"])),
        (.item(vaultID: "vault", itemID: "item"), "ItemsGet", Set(["vault_id", "item_id"]))
    ] {
        let data = try read.invocation(client: 42)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let invocation = try #require(root["invocation"] as? [String: Any])
        #expect(invocation["clientId"] as? Int == 42)
        let parameters = try #require(invocation["parameters"] as? [String: Any])
        #expect(parameters["name"] as? String == expectedName)
        let fields = try #require(parameters["parameters"] as? [String: Any])
        #expect(Set(fields.keys) == expectedParams)
        #expect(fields["vault_id"] as? String == "vault")
    }
}

private let moduleURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("third_party/onepassword/core.wasm")

@Test func pinnedRealCoreRejectsMalformedTokenAndCanBeReused() async throws {
    // Goes through the actual app-lifetime worker and pinned interpreter. The
    // token is intentionally invalid and requires no real account or network.
    for _ in 0..<2 {
        await #expect(throws: CoreError.auth) {
            try await OnePasswordCore.worker.read(moduleURL: moduleURL, read: .list(vaultID: "vault"), token: {
                "ops_this-is-not-a-real-token"
            })
        }
    }
}

@Test func sdkRejectsUnpinnedModuleBeforeInstantiation() throws {
    let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Data([0, 97, 115, 109, 1, 0, 0, 0]).write(to: path)
    defer { try? FileManager.default.removeItem(at: path) }
    #expect(throws: CoreError.malformed) { try SDKInstance(moduleURL: path) }
}
