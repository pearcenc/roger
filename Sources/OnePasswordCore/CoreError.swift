/// Provider error categories. Unclassified host failures may also carry the
/// fixed SDKFailure stage/code; provider text, URLs, headers and bodies never do.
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

/// Fixed host diagnostics for otherwise unclassified failures. No provider
/// error text, URL, request/response, token, key or vault content is retained.
public struct SDKFailure: Error, Sendable, CustomStringConvertible {
    public enum Stage: String, Sendable { case module, signIn = "sign-in", read, cleanup }
    public enum Reason: String, Sendable { case provider, trap, fuel, runtime, unusable }
    public let stage: Stage
    public let reason: Reason
    public let httpStatus: Int?
    public var category: CoreError { .other }

    init(stage: Stage, reason: Reason, httpStatus: Int = 0) {
        self.stage = stage; self.reason = reason
        self.httpStatus = (100...599).contains(httpStatus) ? httpStatus : nil
    }

    public var description: String {
        "sdk/\(stage.rawValue)/\(reason.rawValue)" + (httpStatus.map { "/http-\($0)" } ?? "")
    }
}
