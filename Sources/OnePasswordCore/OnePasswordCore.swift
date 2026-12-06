import Foundation

/// The vendored module pin is checked by scripts/fetch-op-core.sh before bundling.
/// The SDK worker reuses its lazily loaded instance while it remains usable.
public enum OnePasswordCore {
    // Raw SDK output goes only to the app's vault adapter for strict decoding
    // and RogerCore projection. No view, log or history may receive it.
    static let worker = SDKWorker()

    public static func read(moduleURL: URL, entryID: String, vaultID: String, generation: UUID,
                            itemID: String?, authorize: @escaping @Sendable () throws -> Void,
                            token: @escaping @Sendable () throws -> String) async throws -> Data {
        let read: SDKRead = itemID.map { .item(vaultID: vaultID, itemID: $0) } ?? .list(vaultID: vaultID)
        return try await worker.read(moduleURL: moduleURL, read: read,
                                     credential: SDKCredential(entryID: entryID, vaultID: vaultID, generation: generation),
                                     authorize: authorize, token: token)
    }

    public static func invalidateSession(entryID: String) async throws {
        try await worker.invalidate(entryID: entryID)
    }

    public static let sdkVersion = "v0.4.1"
    public static let moduleSHA256 = "23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23"
}
