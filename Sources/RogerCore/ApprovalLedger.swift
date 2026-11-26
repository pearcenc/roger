import Foundation

public enum DecisionDeliveryStatus: String, Codable, Sendable {
    case pending, acknowledged, rejected
}

public struct HistoryRecord: Codable, Identifiable, Sendable {
    public var id: String { request.requestId }
    public let request: CertificateRequest
    public let offline: Bool
    public let audience: String?
    public let decision: String
    public let decidedAt: UInt64
    public let intentDigest: String?
    public let caFingerprint: String?
    public let serial: String?
    public let certificate: String?
    public let validBefore: UInt64?
    public var delivery: String
    public var deliveryStatus: DecisionDeliveryStatus? = nil
    // Runtime-only: a decoded archive is already durable; unsaved new decisions are not.
    public var isDurable = true
    public let denialCode: String?
    public let denialReason: String?
    enum CodingKeys: String, CodingKey {
        case request, offline, audience, decision, decidedAt, intentDigest, caFingerprint,
             serial, certificate, validBefore, delivery, deliveryStatus, denialCode, denialReason
    }
    public var needsDelivery: Bool {
        guard !offline, audience != nil else { return false }
        // Archives from the initial online build did not carry the typed status.
        if let deliveryStatus { return deliveryStatus == .pending }
        return delivery != "Broker acknowledged; requester receipt and SSH login unknown"
    }
    public var deliveryDescription: String {
        guard isDurable else {
            return certificate == nil ? "Denial held in memory; durable storage failed. Nothing sent."
                : "Certificate signed but not saved durably. Nothing sent."
        }
        return delivery
    }
}


/// Storage is injected so signing, persistence failure and replay can be tested independently of iOS.
public struct DecisionArchive: Codable, Sendable {
    public let records: [HistoryRecord]
    public let retiredRequestIDs: Set<String>
    public init(records: [HistoryRecord], retiredRequestIDs: Set<String> = []) {
        self.records = records; self.retiredRequestIDs = retiredRequestIDs
    }
}
public protocol DecisionStorage: Sendable {
    func save(_ archive: DecisionArchive) async throws
}

public actor ApprovalLedger {
    private let storage: any DecisionStorage
    private var records: [HistoryRecord]
    private var retired: Set<String>
    private var unsaved = false
    private var busy = false
    public init(records: [HistoryRecord], retiredRequestIDs: Set<String> = [], storage: any DecisionStorage) throws {
        guard Set(records.map(\.id)).count == records.count else { throw ApprovalError.invalidRequest }
        self.records = records.map { var record = $0; record.isDurable = true; return record }; self.retired = retiredRequestIDs; self.storage = storage
    }
    /// Removes history and its artifact, retaining only the ID to prevent a deleted decision being replayed.
    public func deleteHistory(_ id: String) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        guard records.contains(where: { $0.id == id }) else { if unsaved { try await flush() }; return }
        records.removeAll { $0.id == id }; retired.insert(id); unsaved = true
        try await flush()
    }
    public func delivery(_ id: String, status: String, outcome: DecisionDeliveryStatus) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        guard let index = records.firstIndex(where: { $0.id == id }) else { throw ApprovalError.invalidRequest }
        records[index].delivery = status; records[index].deliveryStatus = outcome; unsaved = true; try await flush()
    }
    public func acknowledge(_ id: String) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        guard let index = records.firstIndex(where: { $0.id == id }) else { throw ApprovalError.invalidRequest }
        records[index].delivery = "Broker acknowledged; requester receipt and SSH login unknown"
        records[index].deliveryStatus = .acknowledged
        unsaved = true; try await flush()
    }
    /// Recover decisions from local history, including requests absent from the broker's pending list.
    /// A lost response may mean the broker already committed the decision; replay is idempotent.
    public func pendingDeliveries(audience: String) async throws -> [HistoryRecord] {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        if unsaved { try await flush() }
        return records.filter { $0.audience == audience && $0.needsDelivery }
    }
    public func isRetired(_ id: String) -> Bool { retired.contains(id) }
    public func all() -> [HistoryRecord] { records.sorted { $0.decidedAt > $1.decidedAt } }
    public func record(_ id: String) async throws -> HistoryRecord? {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        if unsaved { try await flush() }
        return records.first { $0.id == id }
    }
    public func flushPending() async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        if unsaved { try await flush() }
    }
    private func flush() async throws {
        try await storage.save(DecisionArchive(records: records, retiredRequestIDs: retired))
        for index in records.indices { records[index].isDurable = true }
        unsaved = false
    }
    public func approve(_ review: CertificateReview, signer: any P256MessageSigner, now: UInt64) async throws -> HistoryRecord {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        guard !retired.contains(review.request.requestId) else { throw ApprovalError.alreadyDecided }
        if let index = records.firstIndex(where: { $0.id == review.request.requestId }) {
            let old = records[index]
            guard old.request == review.request, old.certificate != nil else { throw ApprovalError.alreadyDecided }
            if unsaved { try await flush() }
            return records[index]
        }
        let cert = try await review.approve(using: signer, now: now)
        let record = HistoryRecord(request: review.request, offline: false, audience: review.audience, decision: "signed", decidedAt: now,
            intentDigest: try RogerCore.digest(review.request.intent(audience: review.audience).message), caFingerprint: cert.contents.caKey.fingerprint, serial: String(cert.contents.serial),
            certificate: cert.text, validBefore: cert.contents.validBefore, delivery: "Signed and stored; awaiting broker acknowledgment", deliveryStatus: .pending, isDurable: false,
            denialCode: nil, denialReason: nil)
        records.append(record); unsaved = true
        try await flush()
        return records.last!
    }
    public func deny(_ request: CertificateRequest, note: String, now: UInt64, audience: String? = nil, code: String = "user_denied") async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        guard !retired.contains(request.requestId), !records.contains(where: { $0.id == request.requestId }) else {
            if unsaved { try await flush() }
            throw ApprovalError.alreadyDecided
        }
        try request.checkTime(now)
        guard note.utf8.count <= 4096 else { throw ApprovalError.invalidRequest }
        let note = note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : note
        records.append(HistoryRecord(request: request, offline: false, audience: audience, decision: "denied", decidedAt: now,
            intentDigest: audience.flatMap { origin in (try? request.intent(audience: origin)).map { RogerCore.digest($0.message) } }, caFingerprint: nil, serial: nil, certificate: nil, validBefore: nil,
            delivery: "Denial recorded; awaiting broker acknowledgment", deliveryStatus: .pending, isDurable: false, denialCode: code, denialReason: note))
        unsaved = true; try await flush()
    }
}
