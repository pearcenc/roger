import Foundation

/// A refresh may finish after the operator has acted on the queue.
struct ApprovalQueueRefresh {
    private var active: UUID?

    mutating func begin() -> UUID? {
        guard active == nil else { return nil }
        let id = UUID()
        active = id
        return id
    }

    func isCurrent(_ id: UUID) -> Bool { active == id }

    mutating func finish(_ id: UUID) {
        if isCurrent(id) { active = nil }
    }

    mutating func invalidate() { active = nil }
}
