import Foundation
import Testing
@testable import OnePasswordCore

private final class StubSession: SDKSession {
    var isUsable = true
    var events: [String] = []
    var invocationFailure: CoreError?
    var signInFailure: CoreError?
    var interruptedExport: SDKFailure?
    var cleanupFailure = false
    var nextClient: UInt64 = 42
    var invokedClients: [UInt64] = []
    var activeClients = Set<UInt64>()
    func beginRead(deadline: ContinuousClock.Instant) throws { events.append("begin") }
    func signIn(token: String) throws -> UInt64 {
        events.append("sign-in")
        try interrupt(.signIn)
        if let signInFailure { throw signInFailure }
        let client = nextClient
        nextClient += 1
        activeClients.insert(client)
        return client
    }
    func invoke(_ read: SDKRead, client: UInt64) throws -> Data {
        events.append("invoke")
        #expect(activeClients.contains(client))
        invokedClients.append(client)
        try interrupt(.read)
        if let invocationFailure { throw invocationFailure }
        return Data("[]".utf8)
    }
    func release(client: UInt64) throws {
        events.append("release")
        #expect(activeClients.contains(client))
        if cleanupFailure { throw CoreError.other }
        activeClients.remove(client)
    }

    private func interrupt(_ stage: SDKFailure.Stage) throws {
        if let interruptedExport, interruptedExport.stage == stage {
            isUsable = false
            throw interruptedExport
        }
    }
}

private let credential = SDKCredential(entryID: "entry", vaultID: "vault", generation: UUID())

@Test func sdkPreservesFixedFailureStageWithoutProviderTextOrRetry() throws {
    let coordinator = SDKReadCoordinator()
    var attempts = 0
    do {
        _ = try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                                 authorize: {}, token: { "synthetic" }, makeSession: {
            attempts += 1
            throw SDKFailure(stage: .module, reason: .runtime)
        })
        Issue.record("Failed module load succeeded")
    } catch let failure as SDKFailure {
        #expect(failure.stage == .module)
        #expect(failure.description == "sdk/module/runtime")
    }
    #expect(attempts == 1)
    #expect(SDKFailure(stage: .read, reason: .provider, httpStatus: 403).description == "sdk/read/provider/http-403")
    #expect(SDKFailure(stage: .signIn, reason: .trap, httpStatus: -1).httpStatus == nil)
    struct Untrusted: Error, CustomStringConvertible { var description: String { "ROGER-CANARY-provider-secret" } }
    #expect(throws: CoreError.other) {
        try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { throw Untrusted() })
    }
}

@Test func sdkReusesAuthenticatedClientButAuthorizesEveryRead() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    var loads = 0
    var unwraps = 0
    var approvals = 0
    for _ in 0..<2 {
        _ = try coordinator.read(.list(vaultID: "vault"), credential: credential,
                                 deadline: .now.advanced(by: .seconds(60)), authorize: {
            approvals += 1; stub.events.append("authorize")
        }, token: {
            unwraps += 1; return "synthetic"
        }, makeSession: { loads += 1; return stub })
    }
    #expect(loads == 1)
    #expect(unwraps == 1)
    #expect(approvals == 2)
    #expect(stub.events == ["authorize", "begin", "sign-in", "invoke", "authorize", "begin", "invoke"])
}

@Test func sdkCancelledApprovalCannotUseCachedClient() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    _ = try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { stub })
    let before = stub.events
    #expect(throws: CoreError.auth) {
        try coordinator.read(.item(vaultID: "vault", itemID: "item"), credential: credential, deadline: .now,
                             authorize: { throw CoreError.auth }, token: {
            Issue.record("Cancelled approval must not load a token"); return "synthetic"
        }, makeSession: { stub })
    }
    #expect(stub.events == before)
}

@Test func sdkCompletedProviderTimeoutRetainsSessionButRetryNeedsAuthorization() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    // A completed SDK export can report a provider HTTP 408 or 504 without
    // interrupting the interpreter.
    stub.invocationFailure = .timeout
    #expect(throws: CoreError.timeout) {
        try coordinator.read(.item(vaultID: "vault", itemID: "item"), credential: credential, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { stub })
    }
    stub.invocationFailure = nil
    _ = try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: { stub.events.append("authorize-again") }, token: {
        Issue.record("Warm retry must not unwrap token"); return "synthetic"
    }, makeSession: { stub })
    #expect(stub.events == ["begin", "sign-in", "invoke", "authorize-again", "begin", "invoke"])
}

@Test func sdkAuthFailureEvictsSessionWithoutAutomaticRetry() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    stub.invocationFailure = .auth
    #expect(throws: CoreError.auth) {
        try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in", "invoke", "release"])
    stub.invocationFailure = nil
    _ = try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: { stub.events.append("authorize-again") }, token: { "synthetic" }, makeSession: { stub })
    #expect(stub.events == ["begin", "sign-in", "invoke", "release", "authorize-again", "begin", "sign-in", "invoke"])
}

@Test func sdkTokenReplacementAndForgetEvictCachedClients() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    for generation in [credential.generation, UUID()] {
        let identity = SDKCredential(entryID: "entry", vaultID: "vault", generation: generation)
        _ = try coordinator.read(.list(vaultID: "vault"), credential: identity, deadline: .now,
                                 authorize: {}, token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in", "invoke", "release", "begin", "sign-in", "invoke"])
    try coordinator.invalidate(entryID: "entry")
    #expect(stub.events.last == "release")
    let before = stub.events
    try coordinator.invalidate(entryID: "entry")
    #expect(stub.events == before)
}

@Test func sdkEntriesNeverShareClientsAndRejectVaultMismatch() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    for entry in ["first", "second", "first"] {
        let identity = SDKCredential(entryID: entry, vaultID: "vault", generation: credential.generation)
        _ = try coordinator.read(.list(vaultID: "vault"), credential: identity, deadline: .now,
                                 authorize: {}, token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events.filter { $0 == "sign-in" }.count == 2)
    #expect(stub.events.filter { $0 == "invoke" }.count == 3)
    #expect(stub.invokedClients == [42, 43, 42])
    #expect(throws: CoreError.malformed) {
        try coordinator.read(.list(vaultID: "other-vault"), credential: credential, deadline: .now,
                             authorize: { Issue.record("Mismatched vault authorized") },
                             token: { "synthetic" }, makeSession: { stub })
    }
}

@Test func sdkDiscardsInterpreterAfterFailedClientCleanup() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    _ = try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { stub })
    stub.cleanupFailure = true
    #expect(throws: CoreError.other) { try coordinator.invalidate(entryID: "entry") }
    let before = stub.events
    try coordinator.invalidate(entryID: "entry")
    let replacement = StubSession()
    _ = try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: { replacement.events.append("authorize") },
                             token: { "synthetic" }, makeSession: { replacement })
    #expect(stub.events == before)
    #expect(replacement.events == ["authorize", "begin", "sign-in", "invoke"])
}

@Test(arguments: [SDKFailure.Stage.signIn, .read])
func sdkInterruptedExportDiscardsAllCachedClientsAndWaitsForFreshAuthorization(stage: SDKFailure.Stage) throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    let read = SDKRead.list(vaultID: "vault")
    let other = SDKCredential(entryID: "other", vaultID: "vault", generation: UUID())
    let failed = stage == .signIn ? credential : other
    _ = try coordinator.read(read, credential: other, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { stub })

    stub.interruptedExport = SDKFailure(stage: stage, reason: .trap)
    let replacement = StubSession()
    let before = stub.events.count
    #expect(throws: SDKFailure.self) {
        try coordinator.read(read, credential: failed, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: {
            Issue.record("Failed approval loaded another interpreter"); return replacement
        })
    }
    #expect(stub.events.dropFirst(before) == ["begin", stage == .signIn ? "sign-in" : "invoke"])
    let after = stub.events
    #expect(throws: CoreError.auth) {
        try coordinator.read(read, credential: other, deadline: .now,
                             authorize: { throw CoreError.auth }, token: {
            Issue.record("Cancelled approval must not load a token"); return "synthetic"
        }, makeSession: {
            Issue.record("Cancelled approval must not reload the interpreter"); return replacement
        })
    }
    _ = try coordinator.read(read, credential: other, deadline: .now,
                             authorize: { replacement.events.append("authorize") },
                             token: { replacement.events.append("unwrap"); return "synthetic" },
                             makeSession: { replacement.events.append("load"); return replacement })
    #expect(stub.events == after)
    #expect(replacement.events == ["authorize", "load", "begin", "unwrap", "sign-in", "invoke"])
}

@Test func sdkEvictingOneEntryPreservesOtherAuthenticatedClient() throws {
    for authFailure in [false, true] {
        let coordinator = SDKReadCoordinator()
        let stub = StubSession()
        let first = SDKCredential(entryID: "first", vaultID: "first-vault", generation: UUID())
        let second = SDKCredential(entryID: "second", vaultID: "second-vault", generation: UUID())
        for identity in [first, second] {
            _ = try coordinator.read(.list(vaultID: identity.vaultID), credential: identity, deadline: .now,
                                     authorize: {}, token: { "synthetic" }, makeSession: { stub })
        }
        if authFailure {
            stub.invocationFailure = .auth
            #expect(throws: CoreError.auth) {
                try coordinator.read(.list(vaultID: first.vaultID), credential: first, deadline: .now,
                                     authorize: {}, token: { "synthetic" }, makeSession: { stub })
            }
            stub.invocationFailure = nil
        } else {
            try coordinator.invalidate(entryID: first.entryID)
        }
        #expect(stub.activeClients == [43])
        var approvals = 0
        _ = try coordinator.read(.item(vaultID: second.vaultID, itemID: "item"), credential: second, deadline: .now,
                                 authorize: { approvals += 1 }, token: {
            Issue.record("Unrelated entry eviction must not unwrap the second token"); return "synthetic"
        }, makeSession: { stub })
        #expect(approvals == 1)
        #expect(stub.invokedClients.last == 43)
        #expect(stub.events.filter { $0 == "sign-in" }.count == 2)
    }
}

@Test func sdkRejectsInvalidInputBeforeLoadingOrUnwrapping() throws {
    let coordinator = SDKReadCoordinator()
    for read in [SDKRead.list(vaultID: "../vault"), .item(vaultID: "vault", itemID: "op://reference"),
                 .item(vaultID: "vault", itemID: String(repeating: "a", count: 65))] {
        #expect(throws: CoreError.malformed) {
            try coordinator.read(read, credential: credential, deadline: .now, authorize: {
                Issue.record("Invalid input authorized")
            }, token: {
                Issue.record("Invalid input unwrapped token"); return "synthetic"
            }, makeSession: {
                Issue.record("Invalid input loaded module"); return StubSession()
            })
        }
    }
}

@Test func sdkFailedSignInDoesNotReadAndApprovalErrorsAreSanitized() throws {
    let coordinator = SDKReadCoordinator()
    let stub = StubSession()
    stub.signInFailure = .auth
    #expect(throws: CoreError.auth) {
        try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: {}, token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in"])
    #expect(throws: CoreError.other) {
        try coordinator.read(.list(vaultID: "vault"), credential: credential, deadline: .now,
                             authorize: { throw NSError(domain: "synthetic-secret", code: 1) },
                             token: { "synthetic" }, makeSession: { stub })
    }
    #expect(stub.events == ["begin", "sign-in"])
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
            try await OnePasswordCore.worker.read(moduleURL: moduleURL, read: .list(vaultID: "vault"),
                                                  credential: credential, authorize: {}, token: {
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

@Test func publicVaultBridgeCannotBypassAuthorization() async {
    await #expect(throws: CoreError.auth) {
        try await OnePasswordCore.read(moduleURL: URL(fileURLWithPath: "/nonexistent/core.wasm"),
                                       entryID: "unapproved-entry", vaultID: "vault", generation: UUID(), itemID: "item",
                                       authorize: { throw CoreError.auth }, token: {
            Issue.record("Failed biometric authorization must not load a token")
            return "ops_this-is-not-a-real-token"
        })
    }
}
