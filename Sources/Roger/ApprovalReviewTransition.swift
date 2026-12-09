import Foundation

/// Binds decision controls to the review that presented them.
struct ApprovalReviewTransition {
    enum ID: Hashable {
        case enrollment(String, fingerprint: String)
        case certificate(String)
        case secret(String)
        case aws(String)

        var requestID: String? {
            switch self {
            case .enrollment: nil
            case .certificate(let id), .secret(let id), .aws(let id): id
            }
        }
    }

    struct Review: Hashable {
        let id: ID
        let expiresAt: UInt64
    }

    enum End: Equatable {
        case expired, decided, unavailable

        var message: String {
            switch self {
            case .expired: "Previous request expired."
            case .decided: "Previous request was decided."
            case .unavailable: "Previous request is no longer pending."
            }
        }
    }

    private(set) var review: Review?
    private(set) var delay: UUID?
    private(set) var notice: String?

    mutating func show(_ next: Review?, previousEnd: End?, previousFailure: String? = nil) {
        guard next != review else { return }
        review = next
        delay = nil
        notice = nil
        if let previousEnd {
            if next != nil {
                delay = UUID()
                notice = (previousFailure ?? previousEnd.message) + " Showing a different request."
            } else if previousEnd != .decided, previousFailure == nil {
                notice = previousEnd.message
            }
        }
    }

    mutating func finishDelay(_ token: UUID) {
        if delay == token { delay = nil }
    }

    func permitsDecision(for displayed: Review) -> Bool {
        displayed == review && delay == nil
    }

    mutating func clearNotice() { notice = nil }
}
