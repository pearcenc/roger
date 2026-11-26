import Foundation

public enum AWSTrustError: Error, Sendable {
    case staleReview, storageUnavailable, busy, invalidArchive
}

/// Public identity explicitly granted access to one accepted profile revision.
public struct AWSGrantedRequester: Codable, Sendable {
    public let requesterId: String
    public let publicKey: String
    enum CodingKeys: String, CodingKey, CaseIterable { case requesterId, publicKey }
    public init(requesterId: String, publicKey: SSHPublicKey) throws {
        guard CertificateIntent.identifier(requesterId), publicKey.algorithm == "ssh-ed25519"
        else { throw WireError.invalid }
        self.requesterId = requesterId; self.publicKey = publicKey.text
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(requesterId: c.decode(String.self, forKey: .requesterId),
                      publicKey: SSHPublicKey(text: c.decode(String.self, forKey: .publicKey)))
    }
}

public struct AWSProfileTrust: Codable, Sendable {
    public let origin: String
    public let profile: AWSProfileFields
    public let grants: [AWSGrantedRequester]
    enum CodingKeys: String, CodingKey, CaseIterable { case origin, profile, grants }
    init(origin: String, profile: AWSProfileFields, grants: [AWSGrantedRequester]) {
        self.origin = origin; self.profile = profile; self.grants = grants
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        origin = try c.decode(String.self, forKey: .origin)
        profile = try c.decode(AWSProfileFields.self, forKey: .profile)
        grants = try c.decode([AWSGrantedRequester].self, forKey: .grants)
    }
}

/// Protected local state only. Never load a broker-supplied archive as phone trust.
public struct AWSTrustArchive: Codable, Sendable {
    public let v: Int
    public let sequence: UInt64
    public let profiles: [AWSProfileTrust]
    public let handledProposals: [AWSHandledProposal]
    public init() { v = 2; sequence = 0; profiles = []; handledProposals = [] }
    init(sequence: UInt64, profiles: [AWSProfileTrust], handledProposals: [AWSHandledProposal] = []) {
        v = 2; self.sequence = sequence; self.profiles = profiles; self.handledProposals = handledProposals
    }
    enum CodingKeys: String, CodingKey, CaseIterable { case v, sequence, profiles, handledProposals }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let version = try c.decode(Int.self, forKey: .v)
        guard version == 1 || version == 2 else { throw AWSTrustError.invalidArchive }
        v = 2
        if version == 1 {
            guard !c.contains(.handledProposals) else { throw AWSTrustError.invalidArchive }
            handledProposals = []
        } else { handledProposals = try c.decode([AWSHandledProposal].self, forKey: .handledProposals) }
        sequence = try c.decode(UInt64.self, forKey: .sequence)
        profiles = try c.decode([AWSProfileTrust].self, forKey: .profiles)
    }
    public static func load(_ data: Data) throws -> Self {
        let archive = try StrictJSON.decodeBounded(Self.self, from: data, maximumBytes: 1_048_576, root: 123)
        try archive.validate()
        return archive
    }
    public func encoded() throws -> Data {
        try validate()
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(self)
        guard data.count <= 1_048_576 else { throw AWSTrustError.invalidArchive }
        return data
    }
    func validate() throws {
        guard v == 2, handledProposals.count <= 128, profiles.count <= 32, profiles.reduce(0, { $0 + $1.grants.count }) <= 512
        else { throw AWSTrustError.invalidArchive }
        var handled = Set<String>()
        for record in handledProposals {
            guard CertificateIntent.audience(record.origin), record.origin != "offline",
                  ["accepted", "denied"].contains(record.decision),
                  handled.insert(record.origin + "\n" + record.proposal.proposalId).inserted
            else { throw AWSTrustError.invalidArchive }
            _ = try record.proposal.message(audience: record.origin)
        }
        var entries = Set<String>()
        for entry in profiles {
            guard entry.origin.utf8.count <= 512, entry.origin != "offline",
                  CertificateIntent.audience(entry.origin),
                  entries.insert(entry.origin + "\n" + entry.profile.profileId).inserted,
                  entry.grants.count <= 64,
                  Set(entry.grants.map(\.requesterId)).count == entry.grants.count
            else { throw AWSTrustError.invalidArchive }
            _ = try AWSProfile(entry.profile)
            for grant in entry.grants {
                _ = try AWSGrantedRequester(requesterId: grant.requesterId,
                                             publicKey: SSHPublicKey(text: grant.publicKey))
            }
        }
    }
}

public protocol AWSTrustStorage: Sendable {
    /// Atomically replace the protected archive. An error can mean uncertain disk state.
    func save(_ archive: AWSTrustArchive) async throws
}

/// Local configuration acceptance, separate from AWS key enrollment and issuance.
/// Mutations require the sequence reviewed by the operator. No update is usable
/// until durable save succeeds; uncertain writes block verification and mutations.
public actor AWSTrustLedger {
    private var archive: AWSTrustArchive
    private var pending: AWSTrustArchive?
    private var busy = false
    private let storage: any AWSTrustStorage
    public init(archive: AWSTrustArchive, storage: any AWSTrustStorage) throws {
        _ = try archive.encoded()
        self.archive = archive; self.storage = storage
    }
    public func snapshot() -> AWSTrustArchive { archive }
    public var hasPendingWrite: Bool { pending != nil }
    private func check(_ expected: UInt64) throws {
        guard !busy else { throw AWSTrustError.busy }
        guard pending == nil else { throw AWSTrustError.storageUnavailable }
        guard expected == archive.sequence, expected < UInt64.max else { throw AWSTrustError.staleReview }
    }
    private func persist(_ profiles: [AWSProfileTrust], expectedSequence: UInt64, handled: [AWSHandledProposal]? = nil) async throws {
        try check(expectedSequence)
        let candidate = AWSTrustArchive(sequence: archive.sequence + 1, profiles: profiles, handledProposals: handled ?? archive.handledProposals)
        _ = try candidate.encoded()
        busy = true; pending = candidate
        defer { busy = false }
        try await storage.save(candidate)
        archive = candidate; pending = nil
    }
    /// Atomic snapshot validation for local-only key staging. This returns
    /// configuration, never permission to enroll remotely or release credentials.
    public func profileForLocalStaging(_ profileId: String, origin: String, expectedSequence: UInt64) throws -> AWSProfile {
        try check(expectedSequence)
        guard let entry = archive.profiles.first(where: { $0.origin == origin && $0.profile.profileId == profileId })
        else { throw AWSTrustError.staleReview }
        return try AWSProfile(entry.profile)
    }
    /// Invoke only after explicit local review. Replacement clears all old grants,
    /// including when the same configuration is deliberately accepted again.
    public func accept(_ profile: AWSProfile, origin: String, expectedSequence: UInt64) async throws {
        try check(expectedSequence)
        var profiles = archive.profiles.filter { !($0.origin == origin && $0.profile.profileId == profile.fields.profileId) }
        profiles.append(.init(origin: origin, profile: profile.fields, grants: []))
        try await persist(profiles, expectedSequence: expectedSequence)
    }
    /// Returns the immutable saved decision, rejecting an ID reused with changed
    /// signed content. This lookup never mutates profiles or needs renewed trust.
    public func handled(_ proposal: AWSProfileProposal, origin: String) throws -> AWSHandledProposal? {
        guard !busy, pending == nil else { throw AWSTrustError.storageUnavailable }
        guard let old = archive.handledProposals.first(where: { $0.origin == origin && $0.proposal.proposalId == proposal.proposalId })
        else { return nil }
        guard try old.proposal.message(audience: origin) == proposal.message(audience: origin),
              old.proposal.intentSignature == proposal.intentSignature else { throw AWSTrustError.staleReview }
        return old
    }
    /// The profile replacement and handled ID commit together. No acknowledgment
    /// or retry can invoke replacement again, including through the paste path.
    public func decideProposal(_ proposal: AWSProfileProposal, decision: String, requesters: [RequesterIdentity],
                               origin: String, now: UInt64, expectedSequence: UInt64) async throws {
        if let old = try handled(proposal, origin: origin) {
            guard old.decision == decision else { throw AWSTrustError.staleReview }
            return
        }
        try check(expectedSequence)
        guard ["accepted", "denied"].contains(decision) else { throw WireError.invalid }
        let verified = try AWSVerifiedProfileProposal(proposal: proposal, requesters: requesters, audience: origin, now: now)
        var profiles = archive.profiles
        if decision == "accepted" {
            profiles.removeAll { $0.origin == origin && $0.profile.profileId == verified.profile.fields.profileId }
            profiles.append(.init(origin: origin, profile: verified.profile.fields, grants: []))
        }
        // Expired proposals can never create another decision. Retain a further
        // 90 seconds for skew; capacity/serialization limits refuse new decisions.
        var handled = archive.handledProposals.filter {
            now <= $0.proposal.expiresAt || now - $0.proposal.expiresAt <= 90
        }
        handled.append(.init(origin: origin, proposal: proposal, decision: decision))
        try await persist(profiles, expectedSequence: expectedSequence, handled: handled)
    }
    /// Invoke only after a separate local requester/key review; no broker assertion is trust.
    public func grant(_ requester: AWSGrantedRequester, profileId: String, profileRevision: Data, origin: String,
                      expectedSequence: UInt64) async throws {
        try check(expectedSequence)
        guard let i = archive.profiles.firstIndex(where: { $0.origin == origin && $0.profile.profileId == profileId })
        else { throw ApprovalError.policyRejected }
        var profiles = archive.profiles
        let entry = profiles[i]
        guard try AWSProfile(entry.profile).revision == profileRevision else { throw ApprovalError.policyRejected }
        let grants = entry.grants.filter { $0.requesterId != requester.requesterId } + [requester]
        profiles[i] = .init(origin: origin, profile: entry.profile, grants: grants)
        try await persist(profiles, expectedSequence: expectedSequence)
    }
    public func revokeGrant(_ requesterId: String, profileId: String, origin: String,
                            expectedSequence: UInt64) async throws {
        try check(expectedSequence)
        guard let i = archive.profiles.firstIndex(where: { $0.origin == origin && $0.profile.profileId == profileId })
        else { throw ApprovalError.policyRejected }
        var profiles = archive.profiles
        let entry = profiles[i]
        profiles[i] = .init(origin: origin, profile: entry.profile,
                           grants: entry.grants.filter { $0.requesterId != requesterId })
        try await persist(profiles, expectedSequence: expectedSequence)
    }
    /// Removes local permission only; never claims to disable an AWS anchor/session.
    public func removeProfile(_ profileId: String, origin: String, expectedSequence: UInt64) async throws {
        try check(expectedSequence)
        try await persist(archive.profiles.filter { !($0.origin == origin && $0.profile.profileId == profileId) }, expectedSequence: expectedSequence)
    }
    /// Retries precisely the uncertain update, never a new trust decision.
    public func flush() async throws {
        guard !busy else { throw AWSTrustError.busy }
        guard let pending else { return }
        busy = true; defer { busy = false }
        try await storage.save(pending)
        archive = pending; self.pending = nil
    }
    public func verify(_ request: AWSRequest, origin: String, serverTime: UInt64, now: UInt64) throws -> AWSVerifiedRequest {
        guard !busy, pending == nil else { throw AWSTrustError.storageUnavailable }
        guard let entry = archive.profiles.first(where: { $0.origin == origin && $0.profile.profileId == request.profileId }),
              let grant = entry.grants.first(where: { $0.requesterId == request.requesterId })
        else { throw ApprovalError.policyRejected }
        return try AWSVerifiedRequest(request: request,
            grant: AWSLocalGrant(profile: AWSProfile(entry.profile), requesterId: grant.requesterId,
                                 requesterKey: SSHPublicKey(text: grant.publicKey)),
            audience: origin, serverTime: serverTime, now: now)
    }
}

/// Public signed content and the operator's immutable local configuration decision.
public struct AWSHandledProposal: Codable, Sendable {
    public let origin: String
    public let proposal: AWSProfileProposal
    public let decision: String
    enum CodingKeys: String, CodingKey, CaseIterable { case origin, proposal, decision }
    init(origin: String, proposal: AWSProfileProposal, decision: String) {
        self.origin = origin; self.proposal = proposal; self.decision = decision
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, CodingKeys.allCases.map(\.rawValue))
        let c = try decoder.container(keyedBy: CodingKeys.self)
        origin = try c.decode(String.self, forKey: .origin)
        proposal = try c.decode(AWSProfileProposal.self, forKey: .proposal)
        decision = try c.decode(String.self, forKey: .decision)
    }
}
