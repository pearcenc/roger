#if os(iOS)
import AWSAuth
import Foundation
import RogerCore

struct AWSReleaseReview {
    let verified: AWSVerifiedRequest
    let profile: AWSProfileFields
    let requesterLabel: String
    let generation: AWSLocalGeneration
}

extension AppModel {
    func awsReleaseRecord(_ id: String) -> AWSReleaseRecord? { awsReleaseHistory.first { $0.id == id } }
    func awsReleaseReview(_ request: AWSRequest) async throws -> AWSReleaseReview {
        guard let trust = awsTrust, let origin = configuredOrigin, let serverTime else { throw ApprovalError.policyRejected }
        let verified = try await trust.verify(request, origin: origin, serverTime: serverTime, now: now)
        let snapshot = await trust.snapshot()
        guard let entry = snapshot.profiles.first(where: { $0.origin == origin && $0.profile.profileId == request.profileId }),
              try AWSProfile(entry.profile).revision == request.profileRevision,
              let requester = activeRequesters.first(where: { $0.id == request.requesterId }),
              let grant = entry.grants.first(where: { $0.requesterId == requester.id }),
              try SSHPublicKey(text: grant.publicKey).fingerprint == requester.fingerprint
        else { throw ApprovalError.policyRejected }
        guard let generations = awsGenerations, !(await generations.hasPendingWrite) else {
            throw ApprovalError.policyRejected
        }
        let timestamp = now
        let candidates = await generations.snapshot().generations.filter { generation in
            guard generation.origin == origin, generation.state == .enrolled,
                  generation.enrollment?.phase == .usable,
                  let profile = try? AWSProfile(generation.profile) else { return false }
            return profile.fields.profileId == request.profileId && profile.revision == request.profileRevision
        }
        guard candidates.count == 1, let generation = candidates.first,
              let plan = generation.plan, plan.leafNotBefore <= timestamp, timestamp < plan.leafNotAfter
        else { throw ApprovalError.policyRejected }
        return AWSReleaseReview(verified: verified, profile: entry.profile,
                                requesterLabel: requester.label, generation: generation)
    }

    func receiveAWS(_ request: AWSRequest, origin: String, isCurrent: () -> Bool) async {
        guard let store = awsReleaseStore else { return }
        do {
            _ = try await awsReleaseReview(request)
            guard isCurrent() else { return }
            if !pendingAWS.contains(where: { $0.requestId == request.requestId }) { pendingAWS.append(request) }
        } catch {
            guard isCurrent() else { return }
            busy = true; defer { busy = false }
            do {
                let record = try await store.deny(request, audience: origin, note: "", now: now, code: "policy_rejected")
                await deliverAWS(record)
            } catch { approvalFeedback.messages[request.requestId] = "AWS request rejected. The decision is waiting to be sent." }
        }
        let records = await store.all()
        if isCurrent() { awsReleaseHistory = records }
    }

    func approveAWS(_ request: AWSRequest) async {
        let id = request.requestId
        guard beginApprovalAction(for: id) else { return }
        defer { endApprovalAction() }
        guard let store = awsReleaseStore, let keys = awsKeys else {
            approvalFeedback.messages[id] = "Roger couldn’t open the AWS signing key or approval history. Check AWS setup in Settings."
            return
        }
        approvalTime = now
        do {
            let review = try await awsReleaseReview(request)
            approvalFeedback.messages[id] = "Authorizing and requesting an AWS session…"
            let record = try await store.approve(review.verified) { [weak self] in
                guard let self else { throw ApprovalError.policyRejected }
                // Resolve current trust and the one usable generation again at
                // the provider boundary; a previously rendered review is no permit.
                let current = try await self.awsReleaseReview(request)
                guard current.generation.id == review.generation.id else { throw ApprovalError.policyRejected }
                let currentTime = await self.now
                let remaining = request.expiresAt > currentTime ? request.expiresAt - currentTime : 0
                guard remaining > 0 else { throw ApprovalError.expired }
                let result = try await AWSRolesAnywhereSessions(keys: keys).createSession(
                    generation: current.generation, reason: request.reason,
                    deadline: ContinuousClock.now.advanced(by: .seconds(Int64(remaining))))
                return try AWSReleasedCredentials(accessKeyId: result.accessKeyId,
                    secretAccessKey: result.secretAccessKey, sessionToken: result.sessionToken,
                    expiration: result.expiration, roleArn: result.roleArn)
            }
            awsReleaseHistory = await store.all(); await deliverAWS(record)
        } catch {
            awsReleaseHistory = await store.all()
            if awsReleaseRecord(id)?.decision != nil {
                approvalFeedback.messages[id] = ApprovalDeliveryStage.saving.failureMessage(for: error)
            } else if let failure = error as? AWSProviderFailure {
                switch failure {
                case .invalidConfiguration: approvalFeedback.messages[id] = "AWS session configuration is invalid. Check AWS setup in Settings."
                case .invalidResponse: approvalFeedback.messages[id] = "Roger couldn’t verify the AWS session response."
                case .rejected: approvalFeedback.messages[id] = "AWS Roles Anywhere refused the session request."
                case .expired: approvalFeedback.finish(id, failure: "The request expired while Roger was contacting AWS.")
                case .unavailable: approvalFeedback.messages[id] = "Roger couldn’t contact AWS Roles Anywhere. Try again or deny the request."
                }
            } else {
                reportApprovalError(error, for: id)
            }
        }
    }

    func denyAWS(_ request: AWSRequest, note: String) async {
        guard let store = awsReleaseStore, let origin = configuredOrigin, beginApprovalAction(for: request.requestId) else { return }
        defer { endApprovalAction() }
        do { await deliverAWS(try await store.deny(request, audience: origin, note: note, now: now)) }
        catch { reportApprovalError(error, for: request.requestId) }
        awsReleaseHistory = await store.all()
    }

    func retryAWS(_ request: AWSRequest) async {
        guard let store = awsReleaseStore, beginApprovalAction(for: request.requestId) else { return }
        defer { endApprovalAction() }
        if let record = await store.record(request.requestId) { await deliverAWS(record) }
    }

    func recoverAWSDeliveries(origin: String, isCurrent: () -> Bool) async throws {
        guard let store = awsReleaseStore else { return }
        for record in try await store.pending(audience: origin, now: now) {
            guard isCurrent() else { return }
            busy = true
            await deliverAWS(record)
            let updated = await store.record(record.id)
            busy = false
            guard isCurrent() else { return }
            if updated?.needsDelivery == true,
               !pendingAWS.contains(where: { $0.requestId == record.id }) { pendingAWS.append(record.request) }
        }
        let records = await store.all()
        if isCurrent() { awsReleaseHistory = records }
    }

    func deliverAWS(_ record: AWSReleaseRecord) async {
        guard record.needsDelivery else { return }
        guard let client, let store = awsReleaseStore, record.audience == configuredOrigin else {
            approvalFeedback.messages[record.id] = "Roger couldn’t connect to the broker for this decision. Check Settings and retry delivery."
            return
        }
        var stage = ApprovalDeliveryStage.saving
        let deliveryFailure: String?
        do {
            guard record.request.expiresAt > now else { try await store.expire(now); throw ApprovalError.expired }
            try await store.flush()
            stage = .submitting
            let state = try await client.submit(record)
            guard state.v == 1, state.requestId == record.id,
                  state.createdAt == record.request.createdAt, state.expiresAt == record.request.expiresAt,
                  state.state == (record.decision == "approved" ? "released" : "denied"),
                  state.sealedResult == record.sealedResult?.base64EncodedString(),
                  state.denialCode == record.denialCode, state.denialReason == record.denialReason
            else { throw ApprovalError.invalidRequest }
            stage = .acknowledged
            try await store.delivered(record.id, outcome: .acknowledged)
            deliveryFailure = nil
        } catch {
            if let failure = error as? BrokerFailure, ["expired", "denied", "released"].contains(failure.state ?? "") {
                try? await store.delivered(record.id, outcome: .rejected)
                deliveryFailure = failure.state == "expired" ? "The request expired before the broker accepted the decision. See History."
                    : "The broker already has a conflicting decision. See History."
            } else if error as? ApprovalError == .expired {
                deliveryFailure = "The request expired before Roger could send the decision."
            } else if stage == .acknowledged {
                deliveryFailure = stage.failureMessage(for: error)
            } else {
                approvalFeedback.messages[record.id] = stage.failureMessage(for: error)
                awsReleaseHistory = await store.all()
                return
            }
        }
        pendingAWS.removeAll { $0.requestId == record.id }
        if selected == record.id { selected = nil }
        approvalFeedback.finish(record.id, failure: deliveryFailure)
        awsReleaseHistory = await store.all()
    }
}
#endif
