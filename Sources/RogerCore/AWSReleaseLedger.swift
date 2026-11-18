import Foundation

public struct AWSReleasedCredentials: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let accessKeyId: String
    public let secretAccessKey: String
    public let sessionToken: String
    public let expiration: UInt64
    public let roleArn: String
    public var description: String { "[AWS released credentials redacted]" }
    public var debugDescription: String { description }
    public init(accessKeyId: String, secretAccessKey: String, sessionToken: String,
                expiration: UInt64, roleArn: String) throws {
        guard accessKeyId.wholeMatch(of: /[A-Z0-9]{16,128}/) != nil,
              !secretAccessKey.isEmpty, secretAccessKey.utf8.count <= 4096,
              !sessionToken.isEmpty, sessionToken.utf8.count <= 16_384,
              !secretAccessKey.contains(where: { $0 == "\n" || $0 == "\r" || $0 == "\0" }),
              !sessionToken.contains(where: { $0 == "\n" || $0 == "\r" || $0 == "\0" }),
              !roleArn.isEmpty, roleArn.utf8.count <= 2048 else { throw ApprovalError.invalidRequest }
        self.accessKeyId = accessKeyId; self.secretAccessKey = secretAccessKey
        self.sessionToken = sessionToken; self.expiration = expiration; self.roleArn = roleArn
    }
}

public struct AWSReleaseAttempt: Codable, Sendable { public let time: UInt64; public var outcome: String }

public struct AWSReleaseRecord: Codable, Sendable, Identifiable {
    public var id: String { request.requestId }
    public let request: AWSRequest
    public let audience: String
    public var attempts: [AWSReleaseAttempt] = []
    public var decision: String?
    public var decidedAt: UInt64?
    public var denialCode: String?
    public var denialReason: String?
    public var sealedResult: Data?
    public var delivery: DecisionDeliveryStatus = .pending
    public var needsDelivery: Bool { decision != nil && delivery == .pending }
}

public struct AWSReleaseArchive: Codable, Sendable {
    public let v: Int
    public var records: [AWSReleaseRecord]
    public var retired: Set<String>
    public init(records: [AWSReleaseRecord] = [], retired: Set<String> = []) { v = 1; self.records = records; self.retired = retired }
    public static func load(_ data: Data) throws -> Self {
        let value = try StrictJSON.decodeBounded(Self.self, from: data, maximumBytes: 1_048_576, root: 123)
        let source = try JSONSerialization.jsonObject(with: data)
        let output = try JSONSerialization.jsonObject(with: JSONEncoder().encode(value))
        guard sameKeys(source, output) else { throw ApprovalError.invalidRequest }
        try value.validate(); return value
    }
    private static func sameKeys(_ lhs: Any, _ rhs: Any) -> Bool {
        if let a = lhs as? [String: Any], let b = rhs as? [String: Any] {
            return Set(a.keys) == Set(b.keys) && a.allSatisfy { key, value in sameKeys(value, b[key]!) }
        }
        if let a = lhs as? [Any], let b = rhs as? [Any] {
            return a.count == b.count && zip(a, b).allSatisfy { sameKeys($0, $1) }
        }
        return true
    }
    public func encoded() throws -> Data {
        try validate()
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(self)
        guard data.count <= 1_048_576 else { throw ApprovalError.invalidRequest }
        return data
    }
    private func validate() throws {
        guard v == 1, records.count <= 512, retired.count <= 2048,
              Set(records.map(\.id)).count == records.count,
              retired.allSatisfy({ $0.wholeMatch(of: /[0-9a-f]{32}/) != nil }) else { throw ApprovalError.invalidRequest }
        for record in records {
            _ = try record.request.intent(audience: record.audience)
            guard record.attempts.count <= 16, record.attempts.allSatisfy({ $0.outcome.utf8.count <= 64 }),
                  record.sealedResult == nil || record.sealedResult!.count <= SealedSecret.maximumPlaintextBytes + SealedSecret.overheadBytes,
                  record.decision == nil || ["approved", "denied"].contains(record.decision!),
                  record.decision != nil || (record.decidedAt == nil && record.sealedResult == nil && record.denialCode == nil && record.denialReason == nil),
                  record.decision != "approved" || (record.decidedAt != nil && record.denialCode == nil && record.denialReason == nil &&
                    (record.delivery == .pending ? record.sealedResult != nil : record.sealedResult == nil)),
                  record.decision != "denied" || (record.decidedAt != nil && record.sealedResult == nil && record.denialCode != nil)
            else { throw ApprovalError.invalidRequest }
        }
    }
}

public protocol AWSReleaseStorage: Sendable { func save(_ archive: AWSReleaseArchive) async throws }

/// Durable immutable AWS release decisions. Provider credentials exist only in
/// the approval call; the archive retains only request metadata and ciphertext.
public actor AWSReleaseLedger {
    private var archive: AWSReleaseArchive
    private let storage: any AWSReleaseStorage
    private var busy = false
    private var unsaved = false
    public init(archive: AWSReleaseArchive, storage: any AWSReleaseStorage) throws {
        _ = try archive.encoded(); self.archive = archive; self.storage = storage
    }
    private func persist() async throws { unsaved = true; try await storage.save(archive); unsaved = false }
    public func all() -> [AWSReleaseRecord] { archive.records.reversed() }
    public func record(_ id: String) -> AWSReleaseRecord? { archive.records.first { $0.id == id } }
    public func isRetired(_ id: String) -> Bool { archive.retired.contains(id) }
    private func index(_ request: AWSRequest, audience: String) throws -> Int {
        guard !archive.retired.contains(request.requestId) else { throw ApprovalError.alreadyDecided }
        if let i = archive.records.firstIndex(where: { $0.id == request.requestId }) {
            guard archive.records[i].request == request, archive.records[i].audience == audience else { throw ApprovalError.alreadyDecided }
            return i
        }
        archive.records.append(.init(request: request, audience: audience)); return archive.records.count - 1
    }
    public func approve(_ verified: AWSVerifiedRequest,
                        acquire: @Sendable () async throws -> AWSReleasedCredentials,
                        clock: @Sendable () -> UInt64 = { UInt64(Date().timeIntervalSince1970) }) async throws -> AWSReleaseRecord {
        guard !busy else { throw ApprovalError.alreadyDecided }
        busy = true; defer { busy = false }
        try verified.request.checkTime(clock())
        let i = try index(verified.request, audience: verified.audience)
        if archive.records[i].decision != nil { try await persist(); return archive.records[i] }
        if archive.records[i].attempts.count >= 16 { throw ApprovalError.alreadyDecided }
        archive.records[i].attempts.append(.init(time: clock(), outcome: "session_started")); try await persist()
        do {
            let credentials = try await acquire()
            let current = clock()
            try verified.request.checkTime(current)
            guard credentials.roleArn.utf8.count <= 2048, credentials.expiration > current,
                  credentials.expiration <= current + UInt64(verified.request.duration) + 90 else { throw ApprovalError.invalidRequest }
            struct Plaintext: Encodable {
                let v = 1; let requestId: String; let profileId: String; let profileRevision: Data
                let roleArn: String; let accessKeyId: String; let secretAccessKey: String
                let sessionToken: String; let expiration: UInt64
            }
            let value = Plaintext(requestId: verified.request.requestId, profileId: verified.request.profileId,
                profileRevision: verified.request.profileRevision, roleArn: credentials.roleArn,
                accessKeyId: credentials.accessKeyId, secretAccessKey: credentials.secretAccessKey,
                sessionToken: credentials.sessionToken, expiration: credentials.expiration)
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
            let plaintext = try encoder.encode(value)
            let fields = try verified.request.intent(audience: verified.audience)
            _ = fields
            let sealed = try SealedAWSCredentials.seal(plaintext, request: .init(requestId: verified.request.requestId,
                nonce: verified.request.nonce, audience: verified.audience, requesterId: verified.request.requesterId,
                createdAt: verified.request.createdAt, expiresAt: verified.request.expiresAt,
                profileId: verified.request.profileId, profileRevision: verified.request.profileRevision,
                duration: verified.request.duration, reason: verified.request.reason,
                recipientKey: verified.request.recipientKey))
            try verified.request.checkTime(clock())
            archive.records[i].sealedResult = sealed; archive.records[i].decision = "approved"
            archive.records[i].decidedAt = clock(); archive.records[i].attempts[archive.records[i].attempts.count - 1].outcome = "session_and_sealed"
            try await persist(); return archive.records[i]
        } catch {
            archive.records[i].attempts[archive.records[i].attempts.count - 1].outcome = "failed"
            try await persist(); throw error
        }
    }
    public func deny(_ request: AWSRequest, audience: String, note: String, now: UInt64,
                     code: String = "user_denied") async throws -> AWSReleaseRecord {
        guard !busy, note.utf8.count <= 4096 else { throw ApprovalError.invalidRequest }
        busy = true; defer { busy = false }
        try request.checkTime(now)
        let i = try index(request, audience: audience)
        guard archive.records[i].decision == nil else { throw ApprovalError.alreadyDecided }
        archive.records[i].decision = "denied"; archive.records[i].decidedAt = now; archive.records[i].denialCode = code
        archive.records[i].denialReason = note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : note
        try await persist(); return archive.records[i]
    }
    public func pending(audience: String, now: UInt64) async throws -> [AWSReleaseRecord] {
        try await expire(now); return archive.records.filter { $0.audience == audience && $0.needsDelivery }
    }
    public func flush() async throws { guard !busy else { throw ApprovalError.alreadyDecided }; busy = true; defer { busy = false }; try await persist() }
    public func delivered(_ id: String, outcome: DecisionDeliveryStatus) async throws {
        guard !busy, let i = archive.records.firstIndex(where: { $0.id == id }) else { throw ApprovalError.invalidRequest }
        busy = true; defer { busy = false }; archive.records[i].sealedResult = nil; archive.records[i].delivery = outcome; try await persist()
    }
    public func expire(_ now: UInt64) async throws {
        guard !busy else { throw ApprovalError.alreadyDecided }; busy = true; defer { busy = false }
        var changed = unsaved
        for i in archive.records.indices where archive.records[i].request.expiresAt <= now {
            changed = changed || archive.records[i].sealedResult != nil || archive.records[i].delivery == .pending
            archive.records[i].sealedResult = nil
            if archive.records[i].delivery == .pending { archive.records[i].delivery = .rejected }
        }
        if changed { try await persist() }
    }
}
