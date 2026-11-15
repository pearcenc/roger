import Foundation

/// The vendored module pin is checked by scripts/fetch-op-core.sh before bundling.
/// The SDK worker and its lazily loaded instance live until the app closes.
public enum OnePasswordCore {
    // Raw SDK output remains internal until the allowlisted projection and
    // sealing pipeline are connected. No app surface may display this data.
    static let worker = SDKWorker()

    public static let sdkVersion = "v0.4.1"
    public static let moduleSHA256 = "23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23"
}
