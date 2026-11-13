import Foundation
import WasmKit

/// The vendored module pin is checked by scripts/fetch-op-core.sh before bundling.
/// The SDK host and all vault operations are deferred to M5.
public enum OnePasswordCore {
    public static let sdkVersion = "v0.4.1"
    public static let moduleSHA256 = "23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23"
}
