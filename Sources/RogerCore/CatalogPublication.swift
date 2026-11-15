import Foundation

/// Explicit publication shares only the same ID/name/category projection as a
/// private list. The reader enforces fresh authorization even on a warm client.
/// Oversize or invalid overviews fail the whole operation before any upload.
public enum CatalogPublication {
    public static func read(reader: any VaultReading, vaultID: String) async throws -> Data {
        guard vaultID.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,63}/) != nil else {
            throw SecretProjectionError.malformed
        }
        let overviews = try await reader.overviews(vaultID: vaultID,
            reason: "Publish item metadata to the broker for authorized requesters")
        return try SecretProjection.list(overviews, vaultID: vaultID)
    }
}
