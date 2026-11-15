import Foundation

/// Enrollment syntax only: no network, decoding, trimming or credential storage.
/// A syntactically valid token is authenticated only on the first approved read.
public enum ServiceAccountTokenFormat {
    public static func isValid(_ token: String) -> Bool {
        token.hasPrefix("ops_") && (20...8192).contains(token.utf8.count)
            && !token.unicodeScalars.contains { CharacterSet.whitespacesAndNewlines.contains($0) }
    }
}

/// Ephemeral, one-use authorization for a token replacement. This records the
/// result of the app's fresh biometric check; it never performs that check or
/// contains a token. Generation binding prevents approval surviving replacement.
public struct TokenReplacementAuthorization: Sendable {
    private struct Grant: Sendable {
        let entryID: String
        let generation: UUID
        let permit: UUID
        let deadline: ContinuousClock.Instant
    }
    private var grant: Grant?
    public init() {}
    public mutating func clear() { grant = nil }
    public mutating func approve(entryID: String, generation: UUID, now: ContinuousClock.Instant = .now) -> UUID {
        let permit = UUID()
        grant = Grant(entryID: entryID, generation: generation, permit: permit, deadline: now.advanced(by: .seconds(60)))
        return permit
    }
    public mutating func consume(_ permit: UUID?, entryID: String, generation: UUID,
                                 now: ContinuousClock.Instant = .now) -> Bool {
        let previous = grant
        grant = nil
        guard let previous else { return false }
        return previous.permit == permit && previous.entryID == entryID
            && previous.generation == generation && now < previous.deadline
    }
}
