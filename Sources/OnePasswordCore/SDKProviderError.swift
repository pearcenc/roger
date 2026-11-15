/// All SDK error output is deliberately ignored. Only the failed operation and
/// its own HTTP status can select a public category. Unknown provider failures
/// remain `other`, with fixed diagnostics, rather than guessing from text.
enum SDKProviderError {
    static func classify(stage: SDKFailure.Stage, httpStatus: Int, read: SDKRead? = nil) -> any Error {
        if stage == .signIn && httpStatus == 0 { return CoreError.auth }
        if stage == .signIn || stage == .read {
            switch httpStatus {
            case 401, 403: return CoreError.auth
            case 408, 504: return CoreError.timeout
            case 404:
                // A list or sign-in 404 cannot finalize an item denial.
                if stage == .read, case .item = read { return CoreError.notFound }
            default: break
            }
        }
        return SDKFailure(stage: stage, reason: .provider, httpStatus: httpStatus)
    }
}
