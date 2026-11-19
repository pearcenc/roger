import Foundation

/// Presentation derived from protected local state. This does not authorize a release.
public struct AWSSetupStatus: Sendable {
    public enum Generation: Equatable, Sendable {
        case absent, staged, enrolling, uncertain, enrolled, leafExpired, recovery
    }

    public enum Next: Equatable, Sendable {
        case grant, stage, enroll, renew, recover, ready
    }

    public let generation: Generation
    public let active: AWSLocalGeneration?
    public let next: Next
    public let canRenew: Bool

    public init(profile: AWSProfile, origin: String, sequence: UInt64, hasGrant: Bool,
                archive: AWSGenerationArchive, now: UInt64) {
        let local = archive.generations.filter { $0.origin == origin && $0.profile.profileId == profile.fields.profileId }
        let exact = local.filter { (try? AWSProfile($0.profile).revision) == profile.revision }
        let remote = archive.generations.filter {
            [.enrolling, .uncertain, .enrolled].contains($0.state) &&
                ($0.profile.trustAnchorArn == profile.fields.trustAnchorArn ||
                    ($0.origin == origin && $0.profile.profileId == profile.fields.profileId))
        }
        let stages = exact.filter { $0.state == .staged && $0.trustSequence == sequence }
        let current = remote.isEmpty ? (stages.count == 1 ? stages.first : nil) :
            (remote.count == 1 ? exact.first(where: { $0.id == remote[0].id }) : nil)
        active = current
        canRenew = current?.state == .enrolled && current?.enrollment?.phase == .usable &&
            current?.plan?.nextLeafExpiry(at: now) != nil
        switch current?.state {
        case .enrolling: generation = .enrolling
        case .uncertain: generation = .uncertain
        case .enrolled:
            if current?.enrollment?.phase == .usable, let plan = current?.plan, plan.leafNotBefore <= now {
                if now < plan.leafNotAfter { generation = .enrolled }
                else { generation = canRenew ? .leafExpired : .recovery }
            } else { generation = .recovery }
        case .staged: generation = .staged
        default: generation = local.isEmpty && remote.isEmpty ? .absent : .recovery
        }
        switch generation {
        case .enrolling, .uncertain, .recovery: next = .recover
        case .leafExpired: next = .renew
        case .enrolled where canRenew && (current?.plan?.leafNotAfter ?? 0) <= now + 14 * 86400: next = .renew
        default:
            if !hasGrant { next = .grant }
            else if generation == .absent { next = .stage }
            else if generation == .staged { next = .enroll }
            else { next = .ready }
        }
    }
}
