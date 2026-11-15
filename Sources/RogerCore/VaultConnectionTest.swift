/// Explicit operator-initiated connectivity check. The reader remains
/// responsible for fresh biometric authorization, including on cached sessions.
/// No item, count, name, field or other provider data is returned to the UI.
public enum VaultConnectionTest {
    public static func run(reader: any VaultReading, vaultID: String) async throws {
        guard vaultID.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,63}/) != nil else {
            throw SecretProjectionError.malformed
        }
        let overviews = try await reader.overviews(vaultID: vaultID, reason: "Test the 1Password vault connection")
        guard overviews.allSatisfy({ $0.vaultID == vaultID }) else { throw SecretProjectionError.malformed }
    }
}
