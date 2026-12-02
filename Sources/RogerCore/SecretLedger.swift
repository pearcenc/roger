import Foundation

public enum SecretReadFailure: String, Error, Sendable {
    case auth, network, timeout, malformed, other, cancelled
    case outputLimit = "output-limit"
    case notFound = "not-found"
}
public struct SecretAttempt: Codable, Sendable {
    public let time: UInt64
    public var outcome: String
}
public struct SecretHistoryRecord: Codable, Sendable, Identifiable {
    public var id: String { request.requestId }
    public let request: SecretRequest
    public let audience: String
    public let intentDigest: String?
    public var reviewedCredential: VaultCredentialReference?
    public var attempts: [SecretAttempt] = []
    public var decision: String?
    public var decidedAt: UInt64?
    public var denialCode: String?
    public var denialReason: String?
    public var sealedResult: Data?
    public var sealedDigest: String?
    public var delivery: DecisionDeliveryStatus = .pending
    public var needsDelivery: Bool { decision != nil && delivery == .pending }
}
public struct SecretArchive: Codable, Sendable {
    public var records: [SecretHistoryRecord]
    public var retired: Set<String>
    public init(records: [SecretHistoryRecord] = [], retired: Set<String> = []) { self.records = records; self.retired = retired }
}
public protocol SecretDecisionStorage: Sendable { func save(_ archive: SecretArchive) async throws }

/// Only ciphertext is durable. A failed save retains the decision in memory and
/// blocks another read; delivery always flushes that exact decision first.
public actor SecretLedger {
    private var archive: SecretArchive
    private let storage: any SecretDecisionStorage
    private var busy = false
    private var unsaved = false
    public init(archive: SecretArchive, storage: any SecretDecisionStorage) throws {
        guard Set(archive.records.map(\.id)).count == archive.records.count else { throw ApprovalError.invalidRequest }
        self.archive = archive; self.storage = storage
    }
    private func persist() async throws {
        unsaved = true
        try await storage.save(archive)
        unsaved = false
    }
    public func all() -> [SecretHistoryRecord] { archive.records.reversed() }
    public func record(_ id: String) -> SecretHistoryRecord? { archive.records.first { $0.id == id } }
    public func isRetired(_ id: String) -> Bool { archive.retired.contains(id) }
    private func index(_ request: SecretRequest, audience: String) throws -> Int {
        guard !archive.retired.contains(request.id) else { throw ApprovalError.alreadyDecided }
        if let i = archive.records.firstIndex(where: { $0.id == request.id }) {
            guard archive.records[i].request == request, archive.records[i].audience == audience else { throw ApprovalError.alreadyDecided }
            return i
        }
        archive.records.append(.init(request: request, audience: audience, intentDigest: (try? SecretIntent(request.fields(audience: audience))).map { RogerCore.digest($0.message) }))
        return archive.records.count - 1
    }
    public func approve(_ review: SecretReview, reader: any VaultReading,
                        clock: @Sendable () -> UInt64 = { UInt64(Date().timeIntervalSince1970) }) async throws -> SecretHistoryRecord {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        let r = review.request
        try r.checkTime(clock())
        let i = try index(r, audience: review.audience)
        if archive.records[i].decision != nil {
            try await persist()
            return archive.records[i]
        }
        archive.records[i].reviewedCredential = review.credential
        archive.records[i].attempts.append(.init(time: clock(), outcome: "read_started"))
        try await persist()
        do {
            let plaintext: Data
            if let id = r.itemId, let name = r.itemName {
                let item = try await reader.item(vaultID: review.credential.entry.vaultID, itemID: id, reason: "Release 1Password item: " + name)
                try r.checkTime(clock())
                plaintext = try SecretProjection.item(item, vaultID: review.credential.entry.vaultID, expectedID: id, approvedName: name)
            } else {
                let items = try await reader.overviews(vaultID: review.credential.entry.vaultID, reason: "List 1Password item names in " + review.credential.entry.name)
                try r.checkTime(clock())
                plaintext = try SecretProjection.list(items, vaultID: review.credential.entry.vaultID)
            }
            let sealed = try SealedSecret.seal(plaintext, request: r.fields(audience: review.audience))
            try r.checkTime(clock())
            archive.records[i].sealedResult = sealed
            archive.records[i].sealedDigest = RogerCore.digest(sealed)
            archive.records[i].decision = "approved"; archive.records[i].decidedAt = clock()
            archive.records[i].attempts[archive.records[i].attempts.count - 1].outcome = "read_and_sealed"
        } catch {
            let code: String
            if error as? SecretProjectionError == .nameMismatch { code = "name_mismatch" }
            else if error as? SecretReadFailure == .notFound, r.itemId != nil { code = "item_not_found" }
            else if let e = error as? SecretReadFailure { code = e.rawValue }
            else if let e = error as? SecretProjectionError { code = e.rawValue }
            else if error as? ApprovalError == .expired { code = "expired" }
            else { code = "other" }
            archive.records[i].attempts[archive.records[i].attempts.count - 1].outcome = code
            if ["name_mismatch", "item_not_found"].contains(code), clock() < r.expiresAt {
                archive.records[i].decision = "denied"; archive.records[i].denialCode = code; archive.records[i].decidedAt = clock()
            }
            try await persist()
            if archive.records[i].decision == nil { throw error }
        }
        try await persist()
        return archive.records[i]
    }
    public func releaseDirectory(_ review: VaultDirectory, now: UInt64) async throws -> SecretHistoryRecord {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        try review.request.checkTime(now)
        let i = try index(review.request, audience: review.audience)
        if archive.records[i].decision == nil {
            struct Directory: Encodable { let v = 1; let vaults: [String] }
            let plaintext = try JSONEncoder().encode(Directory(vaults: review.entryIDs))
            let sealed = try SealedSecret.seal(plaintext, request: review.request.fields(audience: review.audience))
            archive.records[i].sealedResult = sealed
            archive.records[i].sealedDigest = RogerCore.digest(sealed)
            archive.records[i].decision = "approved"
            archive.records[i].decidedAt = now
        }
        try await persist()
        return archive.records[i]
    }

    public func deny(_ request: SecretRequest, audience: String, note: String, now: UInt64,
                     code: String = "user_denied") async throws -> SecretHistoryRecord {
        guard !busy, note.utf8.count <= 4096 else { throw ApprovalError.invalidRequest }
        busy = true; defer { busy = false }
        try request.checkTime(now)
        let i = try index(request, audience: audience)
        guard archive.records[i].decision == nil else { throw ApprovalError.alreadyDecided }
        archive.records[i].decision = "denied"; archive.records[i].denialCode = code; archive.records[i].decidedAt = now
        archive.records[i].denialReason = note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : note
        try await persist()
        return archive.records[i]
    }
    public func pending(audience: String, now: UInt64) async throws -> [SecretHistoryRecord] {
        try await expire(now)
        return archive.records.filter { $0.audience == audience && $0.needsDelivery }
    }
    public func flush() async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        try await persist()
    }
    public func delivered(_ id: String, outcome: DecisionDeliveryStatus) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        guard let i = archive.records.firstIndex(where: { $0.id == id }) else { throw ApprovalError.invalidRequest }
        archive.records[i].sealedResult = nil; archive.records[i].delivery = outcome
        try await persist()
    }
    public func expire(_ now: UInt64) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        var changed = false
        for i in archive.records.indices where archive.records[i].request.expiresAt <= now {
            changed = changed || archive.records[i].sealedResult != nil || archive.records[i].delivery == .pending
            archive.records[i].sealedResult = nil
            if archive.records[i].delivery == .pending { archive.records[i].delivery = .rejected }
        }
        if changed || unsaved { try await persist() }
    }
    public func delete(_ id: String) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        archive.records.removeAll { $0.id == id }; archive.retired.insert(id)
        try await persist()
    }
}
