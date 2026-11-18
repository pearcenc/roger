#if os(iOS)
import Foundation
import LocalAuthentication
import Security
import SwiftUI

enum LocalDataResetFailure: String, Error, Equatable {
    case unavailable
    case biometric
}

/// Deletes every item in Roger's signed, app-specific access group, protected
/// support directory and preferences domain. The operation is idempotent so
/// partial cleanup can be retried after another fresh authorization.
actor RogerLocalDataResetter {
    private let group: String
    private let bundle: String
    private let directory: URL

    init(directory: URL) throws {
        guard let bundle = Bundle.main.bundleIdentifier,
              let group = Bundle.main.object(forInfoDictionaryKey: "RogerKeychainAccessGroup") as? String,
              group.hasSuffix("." + bundle) else { throw LocalDataResetFailure.unavailable }
        self.group = group; self.bundle = bundle; self.directory = directory
    }

    func authorize() async throws {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        defer { context.invalidate() }
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "Erase all local Roger data from this iPhone")
        } catch { throw LocalDataResetFailure.biometric }
    }

    func erase() throws {
        // This is Roger's private <team>.<bundle> group. Delete every item in
        // each class Roger can own so an interrupted or future record cannot
        // survive a factory reset. No other app shares this access group.
        try deleteAndConfirm([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
        ])
        try deleteAndConfirm([
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrAccessGroup as String: group,
        ])
        try deleteAndConfirm([
            kSecClass as String: kSecClassCertificate,
            kSecAttrAccessGroup as String: group,
        ])
        try deleteAndConfirm([
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: group,
        ])
        do {
            let contents = try FileManager.default.contentsOfDirectory(at: directory,
                includingPropertiesForKeys: nil)
            for url in contents { try FileManager.default.removeItem(at: url) }
            guard try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty else {
                throw LocalDataResetFailure.unavailable
            }
            UserDefaults.standard.removePersistentDomain(forName: bundle)
            guard UserDefaults.standard.persistentDomain(forName: bundle)?.isEmpty != false else {
                throw LocalDataResetFailure.unavailable
            }
        } catch { throw LocalDataResetFailure.unavailable }
    }

    private func deleteAndConfirm(_ query: [String: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw LocalDataResetFailure.unavailable
        }
        var check = query
        check[kSecReturnAttributes as String] = true
        check[kSecMatchLimit as String] = kSecMatchLimitOne
        let context = LAContext(); context.interactionNotAllowed = true
        defer { context.invalidate() }
        check[kSecUseAuthenticationContext as String] = context
        guard SecItemCopyMatching(check as CFDictionary, nil) == errSecItemNotFound else {
            throw LocalDataResetFailure.unavailable
        }
    }
}

struct LocalDataResetView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirmation = ""
    @State private var completed = false
    private let phrase = "ERASE ROGER DATA"

    var body: some View {
        NavigationStack {
            Form {
                Section("Factory-reset Roger") {
                    Text("This deletes all Roger data owned by this app on this iPhone: device keys, wrapped 1Password tokens, AWS configuration, approval history, requester trust, broker settings, and exported files.")
                    Text("The bundled phone policy and iOS notification permission remain. The operation cannot be undone.")
                }
                Section("Remote access is separate") {
                    Text("This does not remove SSH host trust, revoke this phone at the broker, delete 1Password service accounts, disable AWS trust anchors, or revoke credentials and sessions already issued.")
                    Text("None of that external cleanup is required before erasing this iPhone's Roger data.")
                }
                if completed {
                    Section {
                        Label("All local Roger data erased", systemImage: "checkmark.shield.fill")
                            .foregroundStyle(.green)
                        Text("Complete the separate remote cleanup listed above before retiring the phone.")
                    }
                } else {
                    Section {
                        Text("Type \(phrase) to confirm.")
                        TextField(phrase, text: $confirmation)
                            .textInputAutocapitalization(.characters).autocorrectionDisabled()
                        Button("Erase all local Roger data", role: .destructive) {
                            Task { completed = await model.eraseAllLocalData() }
                        }
                        .disabled(model.busy || confirmation != phrase)
                        if model.busy { ProgressView("Erasing local data…") }
                        if let message = model.localDataResetMessage {
                            Text(message).foregroundStyle(.red)
                        }
                    }
                }
            }
            .navigationTitle("Reset Roger")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button(completed ? "Done" : "Cancel") { dismiss() }.disabled(model.busy) } }
            .interactiveDismissDisabled(model.busy)
        }
    }
}
#endif
