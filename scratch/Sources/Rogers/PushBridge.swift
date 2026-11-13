#if os(iOS)
import SwiftUI
import UIKit
import UserNotifications
import LocalAuthentication
import RogersCore

struct PushConnection: Decodable {
    let baseURL: URL
    let token: String
    let leafPublicKey: String
    let principal: String
    let sourceAddress: String
    let allowedAccounts: [String]?
    let allowedSourceCIDRs: [String]?
}

@MainActor @Observable final class PushState {
    var status = "Push not configured."
    var connection: PushConnection?
    var lastContact: Date?
    var lastAttempt: Date?
    var isReachable: Bool?
    var registeredAt: Date?
    var notificationPermission = "Checking…"

    func updateNotificationPermission() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        switch settings.authorizationStatus {
        case .notDetermined: notificationPermission = "Not requested"
        case .denied: notificationPermission = "Disabled"
        case .authorized: notificationPermission = "Allowed"
        case .provisional: notificationPermission = "Deliver quietly"
        case .ephemeral: notificationPermission = "Temporary"
        @unknown default: notificationPermission = "Unknown"
        }
    }
    init() {
        if let url = Bundle.main.url(forResource: "PushConnection", withExtension: "json"),
           let data = try? Data(contentsOf: url), let config = try? JSONDecoder().decode(PushConnection.self, from: data),
           config.baseURL.scheme == "https" {
            connection = config
            status = "Enable notifications to receive certificate requests."
        }
    }
    func validate(_ request: DockerTestRequest) throws {
        guard request.kind == nil || request.kind == "ssh" || request.isSecretSimulation else {
            throw SpikeError(message: "Unsupported request type.")
        }
        if request.isSecretSimulation {
            guard request.itemName == "Demo API credential", request.vaultName == "Rogers Demo" else {
                throw SpikeError(message: "Unsupported simulated vault item.")
            }
        }
        guard let config = connection, request.leafPublicKey == config.leafPublicKey,
              let expiry = request.expiresAt, expiry > Date().timeIntervalSince1970,
              expiry <= Date().timeIntervalSince1970 + 390 else {
            throw SpikeError(message: "Request does not match this build’s Docker test policy or has expired.")
        }
        try RequestedAccess.validate(account: request.requestedAccount, principal: request.principal,
            sources: request.sourceAddress, allowedAccounts: config.allowedAccounts,
            allowedSourceCIDRs: config.allowedSourceCIDRs)
    }
    func call(_ path: String, body: Data? = nil) async throws -> Data {
        guard let config = connection else { throw SpikeError(message: "Push helper is not configured.") }
        var request = URLRequest(url: config.baseURL.appendingPathComponent(path))
        request.timeoutInterval = 15
        request.setValue("Bearer " + config.token, forHTTPHeaderField: "Authorization")
        if let body { request.httpMethod = "POST"; request.httpBody = body; request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        lastAttempt = Date()
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), data.count <= 16384 else {
                throw SpikeError(message: "Helper rejected request or returned an invalid response.")
            }
            lastContact = Date()
            isReachable = true
            return data
        } catch {
            isReachable = false
            throw error
        }
    }
}

final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

extension SpikeModel {
    func enablePush() async {
        do {
            let granted = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
            push.status = granted ? "Registering with APNs…" : "Notifications denied. Enable them in Settings."
            await push.updateNotificationPermission()
            if granted { UIApplication.shared.registerForRemoteNotifications() }
        } catch { self.error = error.localizedDescription }
    }
    func registerPush(_ token: String) async {
        UserDefaults.standard.set(token, forKey: "pushToken")
        do {
            _ = try await push.call("device", body: JSONEncoder().encode(["deviceToken": token]))
            push.registeredAt = Date()
            push.status = "Notifications ready. You can lock the phone."
        } catch { self.error = error.localizedDescription }
    }
    func storedPushResult(_ id: UUID) throws -> DockerTestResult? {
        let folder = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let url = folder.appendingPathComponent("push-\(id.uuidString.lowercased()).json")
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try JSONDecoder().decode(DockerTestResult.self, from: Data(contentsOf: url))
    }
    func deliver(_ result: DockerTestResult) async throws {
        _ = try await push.call("result", body: JSONEncoder().encode(result))
        push.status = "Certificate delivered. The Mac is testing SSH login."
        complete(result.id, message: "Approved · certificate delivered")
    }
    func refreshPush() async {
        guard !isPreview, push.connection != nil, !busy, !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        do {
            let requests = try JSONDecoder().decode([DockerTestRequest].self, from: await push.call("request"))
            guard !busy else { return }
            for request in requests { try push.validate(request) }
            pendingRequests = requests
            if let request = reviewRequest {
                select(request)
            } else {
                selectedRequestID = nil; dockerRequest = nil; remoteRequest = false
            }
            push.status = "Connected"
        } catch { self.error = error.localizedDescription }
    }
    func approveSecretSimulation(_ request: DockerTestRequest) async {
        guard !busy else { return }
        busy = true; error = ""
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate(); busy = false }
        do {
            try push.validate(request)
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "Approve this simulated 1Password secret request") else { return }
            try push.validate(request)
            let body = try JSONEncoder().encode(SimulatedSecretDecision(id: request.id, simulated: true, decision: "approved"))
            _ = try await push.call("simulate", body: body)
            complete(request.id, message: "Simulation approved · no secret released")
        } catch { self.error = error.localizedDescription }
    }
    func denyPush(_ request: DockerTestRequest, reason: String) async -> Bool {
        guard !busy else { return false }
        busy = true; error = ""
        defer { busy = false }
        do {
            guard reason.utf8.count <= 4096 else { throw SpikeError(message: "Please shorten the denial reason.") }
            let note = reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : reason
            let body = try JSONEncoder().encode(DenialDecision(id: request.id, reason: note))
            _ = try await push.call("deny", body: body)
            complete(request.id, message: "Request denied")
            push.status = "Request denied. No certificate issued."
            return true
        } catch { self.error = error.localizedDescription; return false }
    }

}

private struct DenialDecision: Encodable {
    let id: UUID
    let reason: String?
}

private struct SimulatedSecretDecision: Encodable {
    let id: UUID
    let simulated: Bool
    let decision: String
}

@MainActor final class PushDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        if !SpikeModel.shared.isPreview { application.registerForRemoteNotifications() }
        return true
    }
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        let value = token.map { String(format: "%02x", $0) }.joined()
        Task { await SpikeModel.shared.registerPush(value) }
    }
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        SpikeModel.shared.error = "APNs registration: " + error.localizedDescription
    }
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        await SpikeModel.shared.refreshPush()
        return [.banner, .sound, .list]
    }
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        await SpikeModel.shared.refreshPush()
    }
}
#endif
