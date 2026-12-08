import Foundation
import Testing
@testable import RogerCore

private enum ConnectionFailure: Error { case refused }

private actor ConnectionReader: VaultReading {
    private(set) var lists: [(String, String)] = []
    private(set) var itemReads = 0
    let results: [VaultItemOverview]
    let fails: Bool
    init(results: [VaultItemOverview] = [], fails: Bool = false) {
        self.results = results; self.fails = fails
    }
    func item(vaultID: String, itemID: String, reason: String) async throws -> VaultItem {
        itemReads += 1
        throw ConnectionFailure.refused
    }
    func overviews(vaultID: String, reason: String) async throws -> [VaultItemOverview] {
        lists.append((vaultID, reason))
        if fails { throw ConnectionFailure.refused }
        return results
    }
}

@Test func vaultConnectionTestListsOnlyAndRequiresAnExplicitCallEachTime() async throws {
    let reader = ConnectionReader(results: [VaultItemOverview(id: "item", name: "ROGER-CANARY-private-title",
                                                            category: "Login", vaultID: "vault")])
    for _ in 0..<2 { try await VaultConnectionTest.run(reader: reader, vaultID: "vault") }
    let calls = await reader.lists
    #expect(calls.count == 2)
    #expect(calls.allSatisfy { $0.0 == "vault" && $0.1 == "Test the 1Password vault connection" })
    #expect(await reader.itemReads == 0)
    // run returns Void: no overview, count or provider title reaches the caller.
}

@Test func vaultConnectionTestAcceptsAnAccessibleEmptyVault() async throws {
    let reader = ConnectionReader()
    try await VaultConnectionTest.run(reader: reader, vaultID: "vault")
    #expect(await reader.lists.count == 1)
    #expect(await reader.itemReads == 0)
}

@Test func vaultConnectionTestDoesNotRetryFailure() async {
    let reader = ConnectionReader(fails: true)
    await #expect(throws: ConnectionFailure.refused) { try await VaultConnectionTest.run(reader: reader, vaultID: "vault") }
    #expect(await reader.lists.count == 1)
    #expect(await reader.itemReads == 0)
}

@Test func vaultConnectionTestRejectsInvalidPolicyAndWrongVaultResponses() async {
    let reader = ConnectionReader(results: [VaultItemOverview(id: "item", name: "ROGER-CANARY-private-title",
                                                            category: "Login", vaultID: "other-vault")])
    await #expect(throws: SecretProjectionError.malformed) { try await VaultConnectionTest.run(reader: reader, vaultID: "op://vault") }
    #expect(await reader.lists.isEmpty)
    await #expect(throws: SecretProjectionError.malformed) { try await VaultConnectionTest.run(reader: reader, vaultID: "vault") }
    #expect(await reader.lists.count == 1)
    #expect(await reader.itemReads == 0)
}
