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

    func receiveAWS(_ request: AWSRequest, origin: String) async {
        guard let store = awsReleaseStore else { return }
        do {
            _ = try await awsReleaseReview(request)
            if !pendingAWS.contains(where: { $0.requestId == request.requestId }) { pendingAWS.append(request) }
        } catch {
            do {
                let record = try await store.deny(request, audience: origin, note: "", now: now, code: "policy_rejected")
                await deliverAWS(record)
            } catch { awsReleaseMessages[request.requestId] = "AWS request rejected; decision delivery is pending." }
        }
        awsReleaseHistory = await store.all()
    }

    func approveAWS(_ request: AWSRequest) async {
        guard !busy, let store = awsReleaseStore, let keys = awsKeys else { return }
        busy = true; approvalTime = now
        defer { busy = false; approvalTime = nil }
        do {
            let review = try await awsReleaseReview(request)
            awsReleaseMessages[request.requestId] = "Authorizing the Secure Enclave key and requesting a 15-minute AWS session…"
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
            if let record = await store.record(request.requestId), record.decision != nil {
                awsReleaseMessages[request.requestId] = "Decision held locally. Retry sends the same encrypted result without another AWS session."
            } else {
                awsReleaseMessages[request.requestId] = "AWS session was not released. You can try again with fresh biometric approval, or deny."
            }
        }
    }

    func denyAWS(_ request: AWSRequest, note: String) async {
        guard !busy, let store = awsReleaseStore, let origin = configuredOrigin else { return }
        busy = true; defer { busy = false }
        do { await deliverAWS(try await store.deny(request, audience: origin, note: note, now: now)) }
        catch { awsReleaseMessages[request.requestId] = explain(error) }
        awsReleaseHistory = await store.all()
    }

    func retryAWS(_ request: AWSRequest) async {
        guard !busy, let store = awsReleaseStore else { return }
        busy = true; defer { busy = false }
        if let record = await store.record(request.requestId) { await deliverAWS(record) }
    }

    func recoverAWSDeliveries(origin: String) async throws {
        guard let store = awsReleaseStore else { return }
        for record in try await store.pending(audience: origin, now: now) {
            guard !busy, configuredOrigin == origin else { return }
            busy = true; await deliverAWS(record); busy = false
            if let updated = await store.record(record.id), updated.needsDelivery,
               !pendingAWS.contains(where: { $0.requestId == record.id }) { pendingAWS.append(record.request) }
        }
        awsReleaseHistory = await store.all()
    }

    func deliverAWS(_ record: AWSReleaseRecord) async {
        guard let client, let store = awsReleaseStore, record.audience == configuredOrigin, record.needsDelivery else { return }
        do {
            guard record.request.expiresAt > now else { try await store.expire(now); throw ApprovalError.expired }
            try await store.flush()
            let state = try await client.submit(record)
            guard state.v == 1, state.requestId == record.id,
                  state.createdAt == record.request.createdAt, state.expiresAt == record.request.expiresAt,
                  state.state == (record.decision == "approved" ? "released" : "denied"),
                  state.sealedResult == record.sealedResult?.base64EncodedString(),
                  state.denialCode == record.denialCode, state.denialReason == record.denialReason
            else { throw ApprovalError.invalidRequest }
            try await store.delivered(record.id, outcome: .acknowledged)
            pendingAWS.removeAll { $0.requestId == record.id }; selected = nil
            awsReleaseMessages[record.id] = record.decision == "approved"
                ? "Broker acknowledged the encrypted AWS session. Requester receipt is unknown."
                : "Denial acknowledged by the broker."
        } catch {
            if let failure = error as? BrokerFailure, ["expired", "denied", "released"].contains(failure.state ?? "") {
                try? await store.delivered(record.id, outcome: .rejected)
                pendingAWS.removeAll { $0.requestId == record.id }; selected = nil
                awsReleaseMessages[record.id] = "Broker refused the stored decision; encrypted delivery stopped."
            } else if error as? ApprovalError == .expired {
                pendingAWS.removeAll { $0.requestId == record.id }; selected = nil
                awsReleaseMessages[record.id] = "Request expired. Encrypted result removed."
            } else {
                awsReleaseMessages[record.id] = "Decision awaiting acknowledgment. Retry sends the stored ciphertext without another AWS session."
            }
        }
        awsReleaseHistory = await store.all()
    }
}
#endif
