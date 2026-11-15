/// The only error information permitted to leave the SDK host. Provider text,
/// URLs, headers and response bodies must never become diagnostics.
public enum CoreError: String, Error, Sendable, CustomStringConvertible {
    case auth
    case notFound = "not-found"
    case network
    case timeout
    case outputLimit = "output-limit"
    case malformed
    case other

    public var description: String { rawValue }
}
