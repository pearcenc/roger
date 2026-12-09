import Foundation
import RogerCore

struct ApprovalFeedback {
    private static let busyMessage = "Roger is finishing another operation. Try again when it finishes."
    var messages: [String: String] = [:]
    private(set) var notice: String?
    private(set) var noticeRequestID: String?
    private var activeRequestID: String?

    mutating func begin(_ id: String?, busy: Bool) -> Bool {
        guard !busy else {
            if let id, activeRequestID != id {
                messages[id] = Self.busyMessage
            }
            return false
        }
        activeRequestID = id
        if let id {
            messages[id] = nil
            clearNotice()
        }
        return true
    }

    mutating func end() { activeRequestID = nil }

    func status(for id: String, busy: Bool) -> String? {
        messages[id] ?? (busy && activeRequestID != id ? Self.busyMessage : nil)
    }

    mutating func finish(_ id: String, failure: String? = nil) {
        messages[id] = nil
        if activeRequestID == id, let failure {
            notice = failure
            noticeRequestID = id
        }
    }

    mutating func clearNotice() {
        notice = nil
        noticeRequestID = nil
    }
}

enum ApprovalDeliveryStage {
    case saving, submitting, acknowledged

    func failureMessage(for error: Error) -> String {
        switch self {
        case .saving:
            return "Roger couldn’t save the decision. Retry saving and delivery."
        case .acknowledged:
            return "The broker accepted the decision. Roger couldn’t update its local history."
        case .submitting:
            let reason: String
            switch error {
            case is URLError:
                reason = "The broker connection failed."
            case let failure as BrokerFailure where ["forbidden", "unauthenticated"].contains(failure.code):
                reason = "The broker refused access. Check the broker connection in Settings."
            case let failure as BrokerFailure where failure.code == "invalid_response":
                reason = "Roger couldn’t verify the broker’s reply."
            case ApprovalError.invalidRequest, is DecodingError:
                reason = "Roger couldn’t verify the broker’s reply."
            default:
                reason = "Roger couldn’t confirm that the broker accepted the decision."
            }
            return reason + " Retry delivery sends the saved decision."
        }
    }
}
