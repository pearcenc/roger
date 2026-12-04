#if os(iOS)
import Foundation
import Observation
import UserNotifications
import UIKit
import os
import RogerCore
import OnePasswordCore
import AWSAuth

enum QueueStatus {
    case checking, current, unreachable
}

enum VaultConnectionStatus {
    case testing
    case succeeded(Date)
    case failed(String)
}

@MainActor @Observable final class AppModel {
    private let logger = Logger(subsystem: "Roger", category: "approval")
    var loaded = false
    private var loading = false
    var ca: SSHPublicKey?
    var keyInvalidated = false
    var pending: [CertificateApprovalRequest] = []
    var pendingSecrets: [SecretRequest] = []
    var approvalFeedback = ApprovalFeedback()
    var secretRejectionNotice: String?
    var secretHistory: [SecretHistoryRecord] = []
    var secretStore: SecretLedger?
    var pendingAWS: [AWSRequest] = []
    var awsReleaseHistory: [AWSReleaseRecord] = []
    var awsReleaseStore: AWSReleaseLedger?
    var selected: String?
    var enrollments: [RequesterEnrollment] = []
    var awsGenerations: AWSGenerationLedger?
    var awsKeys: AWSKeyStore?
    var awsGenerationArchive = AWSGenerationArchive()
    var awsGenerationWritePending = false
    var awsGenerationProtectionVerified = false
    var awsGenerationMessage: String?
    var awsTrust: AWSTrustLedger?
    var awsArchive = AWSTrustArchive()
    var awsWritePending = false
    var awsMessage: String?
    var awsProposals: [AWSProfileProposal] = []
    var localDataResetMessage: String?
    var requesterTrust: [RequesterTrust] = []
    var activeRequesters: [RequesterEnrollment] {
        RequesterRegistry.active(requesterTrust, origin: configuredOrigin)
    }
    private var trustURL: URL?
    var history: [HistoryRecord] = []
    var message: String?
    var fatal: String?
    var busy = false
    var approvalTime: UInt64?
    var share: SharedFile?
    var brokerURLInput = ""
    var configuredOrigin: String?
    var connection = "Not configured"
    var queueStatus = QueueStatus.checking
    var registered = false
    var hasBrokerRegistration = false
    var lastContact: Date?
    var pushSetup = PushSetup()
    var notificationOpenCount = 0
    @ObservationIgnored private var deviceToken: String?
    @ObservationIgnored private var uploadingPushToken = false
    @ObservationIgnored private var pushUploadTask: Task<Void, Never>?
    @ObservationIgnored private var lastApprovalBadge: Int?
    var notificationPermission = "Not requested"
    var notificationsAllowed = false
    var notificationsDenied = false
    var serverTime: UInt64?
    var tokenStates: [String: TokenStatus] = [:]
    var tokenMessage: String?
    var tokenStorageReady = false
    var vaultConnectionStatus: [String: VaultConnectionStatus] = [:]
    private var tokens: TokenStore?
    private var keys: KeyStore?
    private var localDataResetter: RogerLocalDataResetter?
    private var applicationDirectory: URL?
    private var store: ApprovalLedger?
    var client: BrokerClient?
    private var exportDirectory: URL?
    @ObservationIgnored private var approvalRefresh = ApprovalQueueRefresh()
    var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    func load() async {
        guard !loaded, !loading else { return }
        loading = true; defer { loading = false }
        var loadStage = "preparing protected app storage"
        do {
            let fm = FileManager.default
            let directory = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("Roger", isDirectory: true)
            try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.complete])
            var protected = directory; var values = URLResourceValues(); values.isExcludedFromBackup = true
            try protected.setResourceValues(values)
            applicationDirectory = directory
            localDataResetter = try RogerLocalDataResetter(directory: directory)
            do {
                let awsDisk = AWSTrustStore(directory: directory)
                let awsTrust = try AWSTrustLedger(archive: await awsDisk.load(), storage: awsDisk)
                self.awsTrust = awsTrust; awsArchive = await awsTrust.snapshot()
            } catch { awsMessage = "AWS configuration storage is unavailable. Existing SSH and vault approvals are unaffected." }
            do {
                let disk = AWSGenerationStore(directory: directory)
                let awsKeys = try AWSKeyStore()
                let ledger = try AWSGenerationLedger(archive: await disk.load(), storage: disk, keys: awsKeys)
                let protectionVerified = try await disk.verifyProtection()
                self.awsKeys = awsKeys; awsGenerations = ledger; awsGenerationArchive = await ledger.snapshot()
                awsGenerationProtectionVerified = protectionVerified
            } catch { awsGenerationMessage = "Local AWS key storage is unavailable. No enrollment is usable." }
            loadStage = "loading SSH approval history"
            let disk = HistoryStore(directory: directory)
            let archive = try await disk.load()
            let store = try ApprovalLedger(records: archive.records, retiredRequestIDs: archive.retiredRequestIDs, storage: disk)
            loadStage = "loading 1Password approval history"
            let secretDisk = SecretHistoryStore(directory: directory)
            let secretStore = try SecretLedger(archive: await secretDisk.load(), storage: secretDisk)
            try await secretStore.expire(now)
            self.secretStore = secretStore; secretHistory = await secretStore.all()
            do {
                let awsReleaseDisk = AWSReleaseHistoryStore(directory: directory)
                let awsReleaseStore = try AWSReleaseLedger(archive: try await awsReleaseDisk.load(), storage: awsReleaseDisk)
                try await awsReleaseStore.expire(now)
                self.awsReleaseStore = awsReleaseStore; awsReleaseHistory = await awsReleaseStore.all()
            } catch {
                awsMessage = "AWS release history is unavailable."
            }
            loadStage = "loading phone signing keys"
            let keys = try KeyStore(directory: directory)
            do {
                let tokens = try TokenStore()
                try await tokens.load()
                self.tokens = tokens; tokenStorageReady = true
                tokenStates = await tokens.states()
            } catch { tokenMessage = "1Password token storage is unavailable. SSH approvals are still available." }
            trustURL = directory.appendingPathComponent("requester-trust.json")
            loadStage = "loading requester trust"
            if fm.fileExists(atPath: trustURL!.path) {
                let data = try Data(contentsOf: trustURL!)
                let saved = try JSONDecoder().decode([RequesterTrust].self, from: data)
                try RequesterRegistry.validate(saved)
                requesterTrust = saved
            }
            self.store = store; self.keys = keys
            loadStage = "loading the phone CA and local history"
            ca = try await keys.publicKey(); keyInvalidated = await keys.isInvalidated(); history = await store.all()
            exportDirectory = directory.appendingPathComponent("PublicCA", isDirectory: true)
            try fm.createDirectory(at: exportDirectory!, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
            if let origin = UserDefaults.standard.string(forKey: "brokerOrigin") {
                brokerURLInput = origin; configuredOrigin = origin
                hasBrokerRegistration = ca.map { $0.fingerprint == UserDefaults.standard.string(forKey: "registeredBrokerCA") } ?? false
                client = try BrokerClient(origin: origin, keys: keys)
                connection = "Configured; checking registration"
                await checkConnection()
            }
        } catch { fatal = "Approvals disabled while \(loadStage): \(error.localizedDescription)" }
        let environment = Bundle.main.object(forInfoDictionaryKey: "RogerAPNSEnvironment") as? String
        pushSetup.environment = environment == "development" ? "sandbox" : (environment == "production" ? "production" : nil)
        await refreshNotificationPermission()
        if registered { registerForPushToken() }
        loaded = true
    }
    func vaultReader(entryID: String) throws -> OnePasswordVaultReader {
        guard let tokens, let state = tokenStates[entryID], !state.invalidated else { throw TokenFailure.invalidated }
        return OnePasswordVaultReader(store: tokens, credential: state.credential)
    }
    func refreshTokens() async {
        if let tokens { tokenStates = await tokens.states() }
        vaultConnectionStatus = vaultConnectionStatus.filter { tokenStates[$0.key]?.invalidated == false }
    }
    func testVaultConnection(entryID: String) async {
        guard !busy, tokenStorageReady, tokenStates[entryID]?.invalidated == false,
              let vaultID = tokenStates[entryID]?.credential.entry.vaultID else { return }
        busy = true
        vaultConnectionStatus[entryID] = .testing
        defer { busy = false }
        do {
            try await VaultConnectionTest.run(reader: vaultReader(entryID: entryID), vaultID: vaultID)
            vaultConnectionStatus[entryID] = .succeeded(Date())
        } catch let error as TokenFailure {
            vaultConnectionStatus[entryID] = .failed(error.rawValue)
        } catch let error as SDKFailure {
            let action = error.reason == .provider ? "Check the service account’s vault access." : "Close and reopen Roger before trying again."
            vaultConnectionStatus[entryID] = .failed("The 1Password SDK failed during \(error.stage.rawValue). \(action) Diagnostic: \(error.description)")
        } catch let error as CoreError {
            let detail: String
            switch error {
            case .auth: detail = "1Password sign-in failed. Check the service account’s token, access and expiry."
            case .network: detail = "Could not reach 1Password. Check your connection and try again."
            case .timeout: detail = "The connection test timed out. Tap Test connection to try again."
            case .outputLimit: detail = "1Password’s response exceeded the supported size."
            case .malformed: detail = "1Password returned an unsupported response."
            case .notFound, .other: detail = "Could not verify access to this vault. Check the service account’s vault access and try again."
            }
            vaultConnectionStatus[entryID] = .failed(detail)
        } catch {
            // Never surface provider text or an error's description.
            vaultConnectionStatus[entryID] = .failed("Could not verify the vault connection. Reopen Roger and try again.")
        }
        if let tokens { tokenStates = await tokens.states() }
    }
    func beginTokenReplacement(entryID: String) async -> UUID? {
        guard !busy, let tokens else { return nil }
        busy = true; tokenMessage = nil
        defer { busy = false }
        do { return try await tokens.beginReplacement(entryID: entryID) }
        catch { tokenMessage = (error as? TokenFailure)?.rawValue ?? "Replacement approval failed."; return nil }
    }
    func enrollToken(_ token: String, entry: VaultEntry, replacementPermit: UUID?) async -> Bool {
        guard !busy, let tokens else { return false }
        busy = true; tokenMessage = nil
        vaultConnectionStatus[entry.id] = nil
        defer { busy = false }
        do {
            try await tokens.enroll(token, entry: entry, replacementPermit: replacementPermit)
            tokenStates = await tokens.states()
            return true
        } catch {
            tokenStates = await tokens.states()
            tokenMessage = (error as? TokenFailure)?.rawValue ?? "Token enrollment failed. Reopen Roger and try again."
            return false
        }
    }
    func forgetToken(entryID: String) async {
        guard !busy, let tokens else { return }
        busy = true; tokenMessage = nil
        vaultConnectionStatus[entryID] = nil
        defer { busy = false }
        do { try await tokens.forget(entryID: entryID) }
        catch { tokenMessage = (error as? TokenFailure)?.rawValue ?? "Could not clear the vault session. Reopen Roger and try again." }
        tokenStates = await tokens.states()
    }

    func refreshNotificationPermission() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        notificationsAllowed = [.authorized, .provisional, .ephemeral].contains(settings.authorizationStatus)
        notificationsDenied = settings.authorizationStatus == .denied
        pushSetup.permissionAllowed = notificationsAllowed
        switch settings.authorizationStatus {
        case .notDetermined: notificationPermission = "Not requested"
        case .denied: notificationPermission = "Off"
        case .authorized: notificationPermission = "On"
        case .provisional: notificationPermission = "Quiet delivery"
        case .ephemeral: notificationPermission = "Temporary permission"
        @unknown default: notificationPermission = "Unknown"
        }
    }

    func refreshApprovalBadge(force: Bool = false) async {
        let now = self.now
        let hasApproval = configuredOrigin != nil && (
            pending.contains { $0.expiresAt > now && stored($0.requestId) == nil }
            || pendingSecrets.contains { $0.expiresAt > now && secretRecord($0.id)?.decision == nil }
            || pendingAWS.contains { $0.expiresAt > now && awsReleaseRecord($0.requestId)?.decision == nil }
        )
        let count = hasApproval ? 1 : 0
        guard force || lastApprovalBadge != count else { return }
        lastApprovalBadge = count
        try? await UNUserNotificationCenter.current().setBadgeCount(count)
    }
    func requestNotifications() async {
        do {
            _ = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
            await refreshNotificationPermission()
            registerForPushToken()
            await uploadPushToken()
        } catch { message = "Could not request notification permission. Check iOS Settings." }
    }
    private func registerForPushToken() {
        guard registered, notificationsAllowed, pushSetup.environment != nil else { return }
        UIApplication.shared.registerForRemoteNotifications()
    }
    func receivedPushToken(_ token: String) async {
        if deviceToken != token { pushSetup.tokenAccepted = false }
        deviceToken = token; pushSetup.tokenIssued = true; pushSetup.failure = nil
        await uploadPushToken()
    }
    func pushRegistrationFailed() {
        pushSetup.failure = "APNs could not issue a device token. Open Roger again to retry."
        pushSetup.tokenAccepted = false
    }
    private func uploadPushToken() async {
        guard !uploadingPushToken, registered, pushSetup.permissionAllowed, pushSetup.brokerConfigured == true,
              !pushSetup.tokenAccepted, let token = deviceToken, let environment = pushSetup.environment,
              let topic = Bundle.main.bundleIdentifier, let client, let origin = configuredOrigin else { return }
        uploadingPushToken = true; defer { uploadingPushToken = false }
        do {
            try await client.uploadPushToken(token, environment: environment, topic: topic)
            guard configuredOrigin == origin, deviceToken == token else { return }
            guard !Task.isCancelled else { return }
            pushSetup.tokenAccepted = true; pushSetup.failure = nil; lastContact = Date()
        } catch {
            guard configuredOrigin == origin, deviceToken == token else { return }
            pushSetup.tokenAccepted = false
            pushSetup.failure = "The broker did not accept the device token. Roger will retry while open."
        }
    }
    func register() async {
        guard !busy, !hasBrokerRegistration, let keys, let ca else { return }
        busy = true; defer { busy = false }
        do {
            let client = try BrokerClient(origin: brokerURLInput, keys: keys)
            queueStatus = .checking
            pending = []; pendingSecrets = []; approvalFeedback = .init(); enrollments = []; selected = nil
            self.client = client; configuredOrigin = brokerURLInput
            UserDefaults.standard.set(brokerURLInput, forKey: "brokerOrigin")
            _ = try await client.register(ca: ca)
            rememberRegistration(); registered = true; connection = "Connected and registered"; lastContact = Date()
            // Notification failures never undo the acknowledged phone registration.
            do {
                let result = try await client.me()
                pushSetup.brokerConfigured = result.pushConfigured ?? false
            } catch { pushSetup.brokerConfigured = nil }
            await requestNotifications()
            message = pushSetup.summary + ". Compare this CA fingerprint before installing host trust."
        } catch { registered = false; queueStatus = .unreachable; connection = "Registration failed"; message = explain(error) }
    }
    private func rememberRegistration() {
        hasBrokerRegistration = true
        UserDefaults.standard.set(ca?.fingerprint, forKey: "registeredBrokerCA")
    }
    func removeBroker() {
        guard !busy else { return }
        clearBrokerState()
    }
    private func clearBrokerState() {
        approvalRefresh.invalidate()
        pushUploadTask?.cancel(); pushUploadTask = nil
        awsProposals = []; client = nil; configuredOrigin = nil; brokerURLInput = ""
        registered = false; hasBrokerRegistration = false
        pushSetup.brokerConfigured = nil; pushSetup.tokenAccepted = false; pushSetup.failure = nil
        connection = "Not configured"; lastContact = nil; serverTime = nil
        pending = []; pendingSecrets = []; pendingAWS = []; approvalFeedback = .init(); enrollments = []; selected = nil; message = nil
        queueStatus = .checking
        UserDefaults.standard.removeObject(forKey: "brokerOrigin")
        UserDefaults.standard.removeObject(forKey: "registeredBrokerCA")
    }

    func eraseAllLocalData() async -> Bool {
        guard !busy, let localDataResetter else { return false }
        busy = true; localDataResetMessage = nil
        defer { busy = false }
        do {
            try await localDataResetter.authorize()
            try await tokens?.prepareForLocalDataReset()
            try await localDataResetter.erase()
            UIApplication.shared.unregisterForRemoteNotifications()
            UNUserNotificationCenter.current().removeAllPendingNotificationRequests()
            UNUserNotificationCenter.current().removeAllDeliveredNotifications()
            resetRuntimeForReload()
            await refreshApprovalBadge(force: true)
            await load()
            guard fatal == nil else { throw LocalDataResetFailure.unavailable }
            return true
        } catch let failure as LocalDataResetFailure {
            localDataResetMessage = failure == .biometric
                ? "Biometric authorization was cancelled or failed. No persistent data was changed."
                : "Local reset did not complete. Retry before removing Roger; remote cleanup is still separate."
        } catch {
            localDataResetMessage = "Local reset did not complete. Retry before removing Roger; remote cleanup is still separate."
        }
        return false
    }

    private func resetRuntimeForReload() {
        approvalRefresh.invalidate()
        pushUploadTask?.cancel(); pushUploadTask = nil
        loaded = false; loading = false
        ca = nil; keyInvalidated = false
        pending = []; pendingSecrets = []; approvalFeedback = .init(); secretRejectionNotice = nil
        secretHistory = []; secretStore = nil; pendingAWS = []
        awsReleaseHistory = []; awsReleaseStore = nil; selected = nil; enrollments = []
        awsGenerations = nil; awsKeys = nil; awsGenerationArchive = .init(); awsGenerationWritePending = false
        awsGenerationProtectionVerified = false; awsGenerationMessage = nil
        awsTrust = nil; awsArchive = .init(); awsWritePending = false; awsMessage = nil; awsProposals = []
        requesterTrust = []; trustURL = nil; history = []; store = nil
        message = nil; fatal = nil; approvalTime = nil; share = nil
        brokerURLInput = ""; configuredOrigin = nil; connection = "Not configured"
        queueStatus = .checking; registered = false; hasBrokerRegistration = false; lastContact = nil
        pushSetup = PushSetup(); notificationOpenCount = 0; deviceToken = nil; uploadingPushToken = false
        notificationPermission = "Not requested"; notificationsAllowed = false; notificationsDenied = false
        serverTime = nil; tokenStates = [:]; tokenMessage = nil; tokenStorageReady = false
        vaultConnectionStatus = [:]
        tokens = nil; keys = nil; localDataResetter = nil; applicationDirectory = nil
        client = nil; exportDirectory = nil
    }
    func checkConnection() async {
        guard !busy, let client, let origin = configuredOrigin else { return }
        do {
            let result = try await client.me()
            guard configuredOrigin == origin else { return }
            guard result.v == 1, result.caFingerprint == ca?.fingerprint, let timestamp = result.serverTime else { throw ApprovalError.invalidRequest }
            rememberRegistration(); registered = true; serverTime = timestamp; connection = "Connected and registered"; lastContact = Date()
            pushSetup.brokerConfigured = result.pushConfigured ?? false
            await refreshNotificationPermission()
            registerForPushToken()
            schedulePushTokenUpload()
        } catch {
            guard !Task.isCancelled, configuredOrigin == origin else { return }
            registered = false; connection = "Not connected"; message = explain(error)
            queueStatus = .unreachable
            pushSetup.brokerConfigured = nil
        }
    }
    private func saveTrust(_ values: [RequesterTrust]) throws {
        guard let trustURL else { throw ApprovalError.invalidRequest }
        try RequesterRegistry.validate(values)
        try JSONEncoder().encode(values).write(to: trustURL, options: [.atomic, .completeFileProtection])
        requesterTrust = values
    }
    func decideEnrollment(_ enrollment: RequesterEnrollment, approve: Bool) async {
        guard let origin = configuredOrigin,
              enrollment.expiresAt > now,
              !requesterTrust.contains(where: { $0.origin == origin && $0.enrollment.id == enrollment.id }),
              beginApprovalAction() else { return }
        defer { busy = false }
        do {
            let trust = try RequesterTrust(origin: origin, enrollment: enrollment, decision: approve ? "approved" : "denied")
            let values = requesterTrust + [trust]
            // Local approval must be durable before the broker receives the grant.
            try saveTrust(values)
            await deliverEnrollment(trust)
        } catch { message = explain(error) }
    }
    private func deliverEnrollment(_ trust: RequesterTrust) async {
        guard let client, trust.origin == configuredOrigin else { return }
        do {
            if trust.revoked == true {
                try await client.revokeRequester(trust.enrollment)
            } else {
                let result = try await client.enroll(trust)
                guard result.id == trust.enrollment.id, result.publicKey == trust.enrollment.publicKey,
                      result.fingerprint == trust.enrollment.fingerprint, result.label == trust.enrollment.label,
                      result.state == trust.decision, result.expiresAt == trust.enrollment.expiresAt else { throw ApprovalError.invalidRequest }
            }
            var values = requesterTrust
            guard let index = values.firstIndex(where: {
                $0.origin == trust.origin && $0.enrollment == trust.enrollment && $0.revoked == trust.revoked
            }) else { return }
            values[index].acknowledged = true; try saveTrust(values)
            enrollments.removeAll { $0.id == trust.enrollment.id }
            if trust.revoked == true { message = "Requester revoked." }
            else { message = trust.isActive ? "Requester registered. Each access request still needs your approval." : "Requester enrollment denied." }
        } catch let failure as BrokerFailure where failure.code == "enrollment_expired" && trust.revoked != true {
            let values = requesterTrust.filter {
                $0.origin != trust.origin || $0.enrollment != trust.enrollment || $0.revoked != trust.revoked
            }
            do {
                try saveTrust(values)
                message = "Requester proposal expired before the broker accepted the decision. Review a fresh proposal."
            } catch { message = explain(error) }
        } catch { message = "Enrollment decision saved. Delivery will retry without changing your decision." }
    }
    func revokeRequester(_ requester: RequesterEnrollment) async {
        guard let origin = configuredOrigin,
              let index = requesterTrust.firstIndex(where: { $0.origin == origin && $0.enrollment == requester && $0.isActive }),
              beginApprovalAction()
        else { return }
        defer { busy = false }
        do {
            var values = requesterTrust
            values[index].revoke()
            try saveTrust(values)
            await deliverEnrollment(values[index])
        } catch { message = explain(error) }
    }
    func review(_ request: CertificateRequest) throws -> CertificateReview {
        guard let origin = configuredOrigin, let serverTime else { throw ApprovalError.policyRejected }
        return try CertificateReview(request: request, requesters: activeRequesters.map(\.identity), audience: origin, serverTime: serverTime, now: now)
    }
    func review(_ request: SudoRequest) throws -> SudoReview {
        guard let origin = configuredOrigin, let serverTime else { throw ApprovalError.invalidRequest }
        return try SudoReview(request: request, requesters: activeRequesters.map(\.identity),
                              audience: origin, serverTime: serverTime, now: now)
    }
    private func schedulePushTokenUpload() {
        guard !uploadingPushToken else { return }
        pushUploadTask = Task { await uploadPushToken() }
    }
    func beginApprovalAction(for id: String? = nil) -> Bool {
        guard approvalFeedback.begin(id, busy: busy) else { return false }
        approvalRefresh.invalidate()
        busy = true
        return true
    }
    func endApprovalAction() {
        approvalFeedback.end()
        approvalTime = nil
        busy = false
    }

    func reportApprovalError(_ error: Error, for id: String) {
        switch error as? ApprovalError {
        case .expired:
            approvalFeedback.finish(id, failure: explain(error))
        case .alreadyDecided where stored(id) == nil && secretRecord(id)?.decision == nil && awsReleaseRecord(id)?.decision == nil:
            approvalFeedback.messages[id] = "Roger couldn’t start the decision. History may be busy or the request may already be closed. Try again if it’s still pending."
        default:
            approvalFeedback.messages[id] = explain(error)
        }
    }
    func refresh() async {
        // A slow token upload must not delay discovering or deciding approvals.
        schedulePushTokenUpload()
        guard !Task.isCancelled, !busy, fatal == nil, let client, let store, let origin = configuredOrigin,
              let refreshID = approvalRefresh.begin() else { return }
        defer { approvalRefresh.finish(refreshID) }
        func isCurrent() -> Bool {
            !Task.isCancelled && !busy && approvalRefresh.isCurrent(refreshID)
        }
        do {
            for trust in requesterTrust where trust.origin == origin && !trust.acknowledged {
                guard isCurrent() else { return }
                busy = true; await deliverEnrollment(trust); busy = false
            }
            let proposed = try await client.enrollments()
            guard isCurrent() else { return }
            enrollments = proposed.filter { e in !requesterTrust.contains(where: { $0.origin == origin && $0.enrollment.id == e.id }) }
            // A committed broker decision disappears from its pending queue even when
            // the upload response never reached us. Recover from durable local history.
            try await recoverSecretDeliveries(origin: origin, isCurrent: isCurrent)
            guard isCurrent() else { return }
            try await recoverAWSDeliveries(origin: origin, isCurrent: isCurrent)
            guard isCurrent() else { return }
            let recoveries = try await store.pendingDeliveries(audience: origin)
            for record in recoveries {
                guard isCurrent() else { return }
                busy = true; await deliver(record); busy = false
                if stored(record.id)?.needsDelivery == true, record.request.expiresAt > now,
                   !pending.contains(where: { $0.requestId == record.id }) { pending.append(record.request) }
            }
            guard isCurrent() else { return }
            let response = try await client.pending()
            let records = await store.all()
            guard isCurrent() else { return }
            serverTime = response.serverTime; connection = "Connected and registered"; rememberRegistration(); registered = true; lastContact = Date()
            history = records
            let unresolved = history.filter { $0.audience == origin && $0.needsDelivery && $0.request.expiresAt > now }
            let incoming = Set(response.approvals.map(\.requestId)).union(unresolved.map(\.id))
            let secretUnresolved = secretHistory.filter { $0.audience == origin && $0.needsDelivery && $0.request.expiresAt > now }
            let secretIncoming = incoming.union(secretUnresolved.map(\.id))
            pendingSecrets.removeAll { !secretIncoming.contains($0.id) }
            let vanished = pending.filter { !incoming.contains($0.requestId) }
            pending.removeAll { !incoming.contains($0.requestId) }
            if !vanished.isEmpty { message = "Request no longer pending at the broker." }
            for summary in response.approvals {
                guard isCurrent() else { return }
                if await store.isRetired(summary.requestId) { continue }
                if await secretStore?.isRetired(summary.requestId) == true { continue }
                if let record = await secretStore?.record(summary.requestId), record.decision != nil { continue }
                let existing = try await store.record(summary.requestId)
                guard isCurrent() else { return }
                if let record = existing {
                    if record.audience == origin, record.needsDelivery, record.request.expiresAt > now,
                       !pending.contains(where: { $0.requestId == record.id }) { pending.append(record.request) }
                    continue
                }
                if pending.contains(where: { $0.requestId == summary.requestId }) || pendingSecrets.contains(where: { $0.id == summary.requestId }) { continue }
                let envelope = try await client.request(summary.requestId)
                guard isCurrent() else { return }
                serverTime = envelope.serverTime
                guard envelope.state == "pending" else { continue }
                let request: CertificateApprovalRequest
                switch envelope.request {
                case .secret(let request):
                    await receiveSecret(request, origin: origin)
                    continue
                case .certificate(let ssh): request = .ssh(ssh)
                case .sudo(let sudo): request = .sudo(sudo)
                }
                do {
                    switch request {
                    case .ssh(let ssh): _ = try review(ssh)
                    case .sudo(let sudo): _ = try review(sudo)
                    }
                    pending.append(request)
                }
                catch {
                    let code: String
                    switch error as? ApprovalError {
                    case .unknownRequester: code = "unknown_requester"
                    case .clockSkew: code = "clock_skew"
                    default: code = "policy_rejected"
                    }
                    busy = true
                    do {
                        try await store.deny(request, note: "", now: now, audience: origin, code: code)
                        if let record = try await store.record(request.requestId) { await deliver(record) }
                        busy = false
                    } catch { busy = false; throw error }
                    message = "Request rejected by local intent validation."
                }
            }
            guard isCurrent() else { return }
            let awsResponse = try await client.pendingAWS()
            guard isCurrent() else { return }
            serverTime = awsResponse.serverTime
            let awsUnresolved = awsReleaseHistory.filter { $0.audience == origin && $0.needsDelivery && $0.request.expiresAt > now }
            let awsIncoming = Set(awsResponse.approvals.map(\.requestId)).union(awsUnresolved.map(\.id))
            pendingAWS.removeAll { !awsIncoming.contains($0.requestId) }
            for summary in awsResponse.approvals {
                guard isCurrent() else { return }
                if await awsReleaseStore?.isRetired(summary.requestId) == true { continue }
                let existing = await awsReleaseStore?.record(summary.requestId)
                guard isCurrent() else { return }
                if let record = existing {
                    if record.decision == nil, !pendingAWS.contains(where: { $0.requestId == record.id }) { pendingAWS.append(record.request) }
                    continue
                }
                if pendingAWS.contains(where: { $0.requestId == summary.requestId }) { continue }
                let envelope = try await client.awsRequest(summary.requestId)
                guard isCurrent() else { return }
                serverTime = envelope.serverTime
                await receiveAWS(envelope.request, origin: origin, isCurrent: isCurrent)
            }
            let currentHistory = await store.all()
            guard isCurrent() else { return }
            history = currentHistory
            if let selected, !pending.contains(where: { $0.requestId == selected }) &&
                !pendingSecrets.contains(where: { $0.id == selected }) &&
                !pendingAWS.contains(where: { $0.requestId == selected }) { self.selected = nil }
            queueStatus = .current
        } catch {
            let currentHistory = await store.all()
            guard isCurrent() else { return }
            history = currentHistory; connection = "Not connected"; message = explain(error)
            queueStatus = .unreachable
            registered = false; pushSetup.brokerConfigured = nil
        }
    }
    func stored(_ id: String) -> HistoryRecord? { history.first { $0.id == id && !$0.offline } }
    func approve(_ request: CertificateApprovalRequest) async {
        let id = request.requestId
        guard beginApprovalAction(for: id) else { return }
        defer { endApprovalAction() }
        guard let keys, let store else {
            approvalFeedback.messages[id] = "Roger couldn’t open the signing key or approval history. Unlock the phone and try again."
            return
        }
        logger.info("approval_started request_id=\(id, privacy: .public)")
        let approvedAt = now
        approvalTime = approvedAt
        approvalFeedback.messages[id] = "Waiting for biometric approval…"
        do {
            let signer = try await keys.signer()
            let record: HistoryRecord
            switch request {
            case .ssh(let ssh):
                record = try await store.approve(try review(ssh), signer: signer, now: approvedAt)
            case .sudo(let sudo):
                record = try await store.approve(try review(sudo), signer: signer, now: approvedAt)
            }
            logger.info("certificate_stored request_id=\(request.requestId, privacy: .public)")
            history = await store.all()
            approvalFeedback.messages[id] = "Certificate saved. Sending to the broker…"
            await deliver(record)
        } catch {
            history = await store.all(); keyInvalidated = await keys.isInvalidated()
            if let record = stored(id), !record.isDurable {
                approvalFeedback.messages[id] = record.deliveryDescription + " Retry saves the same decision."
            } else { reportApprovalError(error, for: id) }
        }
    }
    func deny(_ request: CertificateApprovalRequest, note: String) async {
        guard let store, let origin = configuredOrigin, beginApprovalAction(for: request.requestId) else { return }
        defer { endApprovalAction() }
        do {
            try await store.deny(request, note: note, now: now, audience: origin)
            history = await store.all()
            if let record = try await store.record(request.requestId) { await deliver(record) }
        } catch {
            history = await store.all()
            if let record = stored(request.requestId), !record.isDurable {
                approvalFeedback.messages[record.id] = record.deliveryDescription + " Retry saves the same decision."
            } else { reportApprovalError(error, for: request.requestId) }
        }
    }
    func retryCertificate(_ id: String) async {
        guard let store, beginApprovalAction(for: id) else { return }
        defer { endApprovalAction() }
        do { if let record = try await store.record(id) { await deliver(record) } }
        catch { approvalFeedback.messages[id] = ApprovalDeliveryStage.saving.failureMessage(for: error) }
    }
    private func deliver(_ record: HistoryRecord) async {
        guard let client, let store, record.audience == configuredOrigin, !record.offline else {
            approvalFeedback.messages[record.id] = "Roger couldn’t connect to the broker for this decision. Check Settings and retry delivery."
            return
        }
        var stage = ApprovalDeliveryStage.saving
        do {
            try await store.flushPending()
            stage = .submitting
            let state = try await client.submit(record)
            guard state.requestId == record.id, state.v == 1,
                  state.state == (record.certificate == nil ? "denied" : "issued") else { throw ApprovalError.invalidRequest }
            guard state.certificate == record.certificate, state.denialCode == record.denialCode,
                  state.denialReason == record.denialReason else { throw ApprovalError.invalidRequest }
            stage = .acknowledged
            try await store.acknowledge(record.id)
            pending.removeAll { $0.requestId == record.id }
            if selected == record.id { selected = nil }
            connection = "Connected and registered"; rememberRegistration(); registered = true; lastContact = Date()
            approvalFeedback.finish(record.id)
        } catch {
            connection = "Decision not acknowledged"
            if stage == .acknowledged {
                connection = "Connected; local history update failed"; rememberRegistration(); registered = true; lastContact = Date()
                pending.removeAll { $0.requestId == record.id }
                if selected == record.id { selected = nil }
                approvalFeedback.finish(record.id, failure: stage.failureMessage(for: error))
            } else if let failure = error as? BrokerFailure, failure.state == "expired" {
                let status = record.certificate == nil ? "Denied, not delivered before expiry" : "Signed, not accepted by broker; certificate remains valid until expiry; revocation is the remedy"
                try? await store.delivery(record.id, status: status, outcome: .rejected)
                pending.removeAll { $0.requestId == record.id }
                if selected == record.id { selected = nil }
                approvalFeedback.finish(record.id, failure: status)
            } else if let failure = error as? BrokerFailure, let state = failure.state, ["issued", "denied"].contains(state) {
                let status = "Broker reports a conflicting \(state) decision. This phone's stored decision is retained in History."
                try? await store.delivery(record.id, status: status, outcome: .rejected)
                pending.removeAll { $0.requestId == record.id }
                if selected == record.id { selected = nil }
                approvalFeedback.finish(record.id, failure: status)
            } else { approvalFeedback.messages[record.id] = stage.failureMessage(for: error) }
        }
        history = await store.all()
    }
    func expire() {
        guard !busy else { return }
        pendingAWS.removeAll { $0.expiresAt <= now }
        Task { try? await awsReleaseStore?.expire(now); awsReleaseHistory = await awsReleaseStore?.all() ?? [] }
        pendingSecrets.removeAll { $0.expiresAt <= now }
        Task { try? await secretStore?.expire(now); secretHistory = await secretStore?.all() ?? [] }
        let expired = pending.filter { $0.expiresAt <= now }
        pending.removeAll { $0.expiresAt <= now }
        if !expired.isEmpty {
            message = expired.contains(where: { stored($0.requestId)?.certificate != nil })
                ? "Request deadline passed. A signed certificate stays valid until its own expiry; delivery status is in History."
                : "Request expired."
        }
        let activeIDs = Set(pending.map(\.requestId) + pendingSecrets.map(\.id) + pendingAWS.map(\.requestId))
        approvalFeedback.messages = approvalFeedback.messages.filter { activeIDs.contains($0.key) }
        if let selected, !pending.contains(where: { $0.requestId == selected }) &&
            !pendingSecrets.contains(where: { $0.id == selected }) &&
            !pendingAWS.contains(where: { $0.requestId == selected }) { self.selected = nil }
    }
    func createCA() async {
        guard !busy, let keys else { return }
        busy = true; defer { busy = false }
        do { ca = try await keys.createCA(); keyInvalidated = await keys.isInvalidated(); registered = false
            hasBrokerRegistration = false
            UserDefaults.standard.removeObject(forKey: "registeredBrokerCA")
        }
        catch { message = explain(error) }
    }
    func deleteHistory(_ record: HistoryRecord) async {
        do { try await store?.deleteHistory(record.id); history = await store?.all() ?? [] }
        catch { message = explain(error) }
    }
    func exportCA() {
        guard let ca, let directory = exportDirectory else { return }
        do {
            let url = directory.appendingPathComponent("roger-ca.pub")
            try Data((ca.text + "\n").utf8).write(to: url, options: [.atomic, .completeFileProtection])
            share = SharedFile(url: url)
        } catch { message = explain(error) }
    }
    func isDuplicate(_ r: CertificateRequest) -> Bool {
        pending.filter {
            guard case .ssh(let request) = $0 else { return false }
            return request.requesterId == r.requesterId && request.hostId == r.hostId && request.account == r.account
        }.count > 1
    }
    func explain(_ error: Error) -> String {
        if let error = error as? ApprovalError {
            switch error {
            case .unknownRequester: return "Unknown requester or invalid intent signature. Approval refused."
            case .policyRejected: return "The configured authority for this request is unavailable or changed."
            case .expired: return "Request expired. Nothing was issued."
            case .clockSkew: return "Clock check failed. Check phone and broker time."
            case .alreadyDecided: return "This request already has a final decision."
            case .invalidRequest: return "Invalid request."
            }
        }
        if let error = error as? BrokerFailure {
            switch error.code {
            case "forbidden": return "Broker refused access. Check the broker origin and whether this installation already has a phone."
            case "unauthenticated": return "Broker does not recognize this phone. Check the configured origin. A lost phone requires a fresh broker installation."
            case "invalid_origin": return "Enter an HTTPS origin with no path, query, or credentials."
            default: return "Broker response failed validation or refused the operation."
            }
        }
        if error is KeyFailure || error is TokenFailure { return error.localizedDescription }
        if error is URLError { return "Broker connection failed. Stored decisions can be retried." }
        return "Operation failed. No further artifact was delivered. Check device storage and connection."
    }
}
struct SharedFile: Identifiable { var id: URL { url }; let url: URL }
#endif
