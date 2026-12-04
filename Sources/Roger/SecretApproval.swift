#if os(iOS)
import Foundation
import RogerCore
import OnePasswordCore

// Provider failures cross into the ledger only as fixed categories.
struct ApprovalVaultReader: VaultReading {
    let reader: OnePasswordVaultReader
    private func mapped(_ error: Error) -> SecretReadFailure {
        if let e = error as? CoreError { return SecretReadFailure(rawValue: e.rawValue) ?? .other }
        if let e = error as? TokenFailure { return e == .biometric ? .cancelled : .auth }
        if let e = error as? SecretProjectionError { return e == .outputLimit ? .outputLimit : .malformed }
        return .other
    }
    func item(vaultID: String, itemID: String, reason: String) async throws -> VaultItem {
        do { return try await reader.item(vaultID: vaultID, itemID: itemID, reason: reason) }
        catch { throw mapped(error) }
    }
    func overviews(vaultID: String, reason: String) async throws -> [VaultItemOverview] {
        do { return try await reader.overviews(vaultID: vaultID, reason: reason) }
        catch { throw mapped(error) }
    }
}

extension AppModel {
    func secretReview(_ request: SecretRequest) throws -> SecretReview {
        let ids = Set(tokenStates.keys)
        guard let origin = configuredOrigin, let serverTime,
              tokenStorageReady, let id = try? request.selectedEntry(in: ids),
              let state = tokenStates[id], !state.invalidated else { throw ApprovalError.policyRejected }
        return try SecretReview(request: request, requesters: activeRequesters.map(\.identity), credential: state.credential,
                                audience: origin, serverTime: serverTime, now: now, configuredIDs: ids)
    }
    func secretRecord(_ id: String) -> SecretHistoryRecord? { secretHistory.first { $0.id == id } }
    func receiveSecret(_ request: SecretRequest, origin: String) async {
        guard !busy, let secretStore else { return }
        busy = true; defer { busy = false }
        do {
            guard let serverTime, abs(Double(now) - Double(serverTime)) <= 90 else { throw ApprovalError.clockSkew }
            if request.isDirectory {
                guard tokenStorageReady else { throw ApprovalError.policyRejected }
                let directory = try VaultDirectory(request: request, requesters: activeRequesters.map(\.identity),
                                                   audience: origin, serverTime: serverTime, now: now,
                                                   entryIDs: Array(tokenStates.keys))
                let record = try await secretStore.releaseDirectory(directory, now: now)
                await deliverSecret(record)
                secretHistory = await secretStore.all()
                return
            }
            _ = try request.verifyRequester(activeRequesters.map(\.identity), audience: origin, now: now)
            if request.hostId == SecretIntent.onlyVault, tokenStorageReady, tokenStates.count != 1 {
                let note = tokenStates.isEmpty ? "No vault entries configured on the phone." :
                    "Multiple vault entries configured. Run roger secrets vaults and supply --vault ENTRY_ID."
                let record = try await secretStore.deny(request, audience: origin, note: note, now: now, code: "policy_rejected")
                await deliverSecret(record)
            } else {
                pendingSecrets.append(request)
            }
        }
        catch {
            let code: String
            switch error as? ApprovalError {
            case .unknownRequester: code = "unknown_requester"
            case .clockSkew: code = "clock_skew"
            default: code = "policy_rejected"
            }
            do {
                let record = try await secretStore.deny(request, audience: origin, note: "", now: now, code: code)
                await deliverSecret(record)
            } catch { approvalFeedback.messages[request.id] = "Secret request rejected. The decision is waiting to be sent." }
        }
        secretHistory = await secretStore.all()
    }
    func approveSecret(_ shown: SecretReview) async {
        let request = shown.request
        guard beginApprovalAction(for: request.id) else { return }
        defer { endApprovalAction() }
        guard let secretStore else {
            approvalFeedback.messages[request.id] = "Roger couldn’t open the vault approval history. Unlock the phone and try again."
            return
        }
        approvalTime = now
        do {
            let review = try secretReview(request)
            guard review.matchesAuthorization(of: shown) else { throw TokenFailure.staleReview }
            approvalFeedback.messages[request.id] = "Authorizing and reading 1Password…"
            let reader = ApprovalVaultReader(reader: try vaultReader(entryID: review.credential.entry.id))
            let record = try await secretStore.approve(review, reader: reader)
            secretHistory = await secretStore.all()
            await deliverSecret(record)
            if record.denialCode == "name_mismatch" {
                secretRejectionNotice = "The item's name does not match the name in this request. No secret was released. (name_mismatch)"
            } else if record.denialCode == "item_not_found" {
                secretRejectionNotice = "The requested item could not be found in this vault. No secret was released. (item_not_found)"
            }
        } catch {
            secretHistory = await secretStore.all()
            if secretRecord(request.id)?.decision != nil {
                approvalFeedback.messages[request.id] = ApprovalDeliveryStage.saving.failureMessage(for: error)
            } else if error as? SecretReadFailure == .cancelled {
                approvalFeedback.messages[request.id] = "Biometric approval was cancelled or failed. Try again or deny the request."
            } else if let e = error as? SecretReadFailure {
                approvalFeedback.messages[request.id] = "1Password read failed (\(e.rawValue)). Nothing sent. Try again or deny the request."
            } else { reportApprovalError(error, for: request.id) }
        }
        await refreshTokens()
    }
    func denySecret(_ request: SecretRequest, note: String) async {
        guard let secretStore, let origin = configuredOrigin, beginApprovalAction(for: request.id) else { return }
        defer { endApprovalAction() }
        do {
            let record = try await secretStore.deny(request, audience: origin, note: note, now: now)
            await deliverSecret(record)
        } catch { reportApprovalError(error, for: request.id) }
        secretHistory = await secretStore.all()
    }
    func retrySecret(_ request: SecretRequest) async {
        guard let secretStore, beginApprovalAction(for: request.id) else { return }
        defer { endApprovalAction() }
        if let record = await secretStore.record(request.id) { await deliverSecret(record) }
    }
    func recoverSecretDeliveries(origin: String, isCurrent: () -> Bool) async throws {
        guard let secretStore else { return }
        for record in try await secretStore.pending(audience: origin, now: now) {
            guard isCurrent() else { return }
            busy = true
            await deliverSecret(record)
            let updated = await secretStore.record(record.id)
            busy = false
            guard isCurrent() else { return }
            if updated?.needsDelivery == true,
               !pendingSecrets.contains(where: { $0.id == record.id }) { pendingSecrets.append(record.request) }
        }
        let records = await secretStore.all()
        if isCurrent() { secretHistory = records }
    }
    func deliverSecret(_ record: SecretHistoryRecord) async {
        guard record.needsDelivery else { return }
        guard let client, let secretStore, record.audience == configuredOrigin else {
            approvalFeedback.messages[record.id] = "Roger couldn’t connect to the broker for this decision. Check Settings and retry delivery."
            return
        }
        var stage = ApprovalDeliveryStage.saving
        let deliveryFailure: String?
        do {
            guard record.request.expiresAt > now else {
                try await secretStore.expire(now); throw ApprovalError.expired
            }
            try await secretStore.flush()
            stage = .submitting
            let state = try await client.submit(record)
            guard state.v == 1, state.requestId == record.id, state.createdAt == record.request.createdAt,
                  state.expiresAt == record.request.expiresAt,
                  state.state == (record.decision == "approved" ? "released" : "denied"),
                  state.sealedResult == record.sealedResult?.base64EncodedString(),
                  state.denialCode == record.denialCode, state.denialReason == record.denialReason else { throw ApprovalError.invalidRequest }
            stage = .acknowledged
            try await secretStore.delivered(record.id, outcome: .acknowledged)
            deliveryFailure = nil
        } catch {
            if let failure = error as? BrokerFailure, ["expired", "denied", "released", "issued"].contains(failure.state ?? "") {
                try? await secretStore.delivered(record.id, outcome: .rejected)
                deliveryFailure = failure.state == "expired" ? "The request expired before the broker accepted the decision. See History."
                    : "The broker already has a conflicting decision. See History."
            } else if error as? ApprovalError == .expired {
                deliveryFailure = "The request expired before Roger could send the decision."
            } else if stage == .acknowledged {
                deliveryFailure = stage.failureMessage(for: error)
            } else {
                approvalFeedback.messages[record.id] = stage.failureMessage(for: error)
                secretHistory = await secretStore.all()
                return
            }
        }
        pendingSecrets.removeAll { $0.id == record.id }
        if selected == record.id { selected = nil }
        approvalFeedback.finish(record.id, failure: deliveryFailure)
        secretHistory = await secretStore.all()
    }
    func deleteSecretHistory(_ record: SecretHistoryRecord) async {
        guard !busy else { return }
        do { try await secretStore?.delete(record.id); secretHistory = await secretStore?.all() ?? [] }
        catch { message = explain(error) }
    }
}
#endif
