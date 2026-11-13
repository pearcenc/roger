#if os(iOS)
import SwiftUI
import LocalAuthentication
import Security
import OnePasswordCore

/// The 1Password service-account token, encrypted to a Secure Enclave key.
///
/// The enclave key needs current biometrics for every decryption; the
/// ciphertext sits in a this-device-only Keychain item. Neither is in backups
/// or iCloud Keychain. Replacing the token replaces both.
enum TokenVault {
    static var prefix: String { Bundle.main.bundleIdentifier ?? "Rogers" }
    static var keyTag: Data { Data((prefix + ".op-token-key.v1").utf8) }
    static var service: String { prefix + ".op-token.v1" }
    static let account = "service-account"
    static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    static func validate(_ raw: String) throws -> String {
        let token = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard token.hasPrefix("ops_"), (20...8192).contains(token.utf8.count),
              !token.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }) else {
            throw SpikeError(message: "That isn’t a 1Password service account token (they start with ops_).")
        }
        return token
    }

    static var isStored: Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    static func store(_ token: String) throws {
        forget()
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet], &error) else { throw error!.takeRetainedValue() as Error }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: keyTag, kSecAttrAccessControl as String: access]]
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(key) else { throw error!.takeRetainedValue() as Error }
        guard let sealed = SecKeyCreateEncryptedData(publicKey, algorithm, Data(token.utf8) as CFData, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let item: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: sealed as Data]
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { forget(); throw SpikeError(message: "Keychain save failed: \(status)") }
    }

    /// Prompts for Face ID, then decrypts the token in the enclave.
    static func load(reason: String) throws -> String {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account, kSecReturnData as String: true]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let sealed = result as? Data else {
            throw SpikeError(message: "No 1Password token saved. Paste one first.")
        }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = reason
        defer { context.invalidate() }
        let keyQuery: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context]
        var keyRef: CFTypeRef?
        let status = SecItemCopyMatching(keyQuery as CFDictionary, &keyRef)
        guard status == errSecSuccess else {
            throw SpikeError(message: "Token key unavailable (\(status)). If Face ID changed, paste the token again.")
        }
        var error: Unmanaged<CFError>?
        guard let plain = SecKeyCreateDecryptedData(keyRef as! SecKey, algorithm, sealed as CFData, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return String(decoding: plain as Data, as: UTF8.self)
    }

    static func forget() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account] as CFDictionary)
        SecItemDelete([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: keyTag] as CFDictionary)
    }
}

@MainActor @Observable final class OnePasswordSpikeModel {
    var tokenStored = TokenVault.isStored
    var tokenInput = ""
    var reference = UserDefaults.standard.string(forKey: "op.reference") ?? "op://"
    var busy = false
    var status = ""
    var error = ""
    var value: String?
    var revealed = false
    var timings: OnePasswordRunner.Timings?
    var total: Duration?

    func save(fromPaste: Bool) {
        error = ""
        do {
            try TokenVault.store(TokenVault.validate(tokenInput))
            tokenInput = ""
            tokenStored = true
            status = "Token encrypted to this phone’s Secure Enclave."
            // Clear the clipboard without reading it (reading would prompt).
            if fromPaste { UIPasteboard.general.items = [] }
        } catch { self.error = error.localizedDescription }
    }

    func forget() {
        TokenVault.forget()
        tokenStored = false; value = nil; timings = nil; status = "Token removed."
    }

    func resolve() {
        let reference = reference.trimmingCharacters(in: .whitespacesAndNewlines)
        guard reference.hasPrefix("op://"), reference.count > 5 else { error = "Enter an op:// reference."; return }
        UserDefaults.standard.set(reference, forKey: "op.reference")
        guard let wasm = Bundle.main.url(forResource: "OnePasswordCore", withExtension: "wasm") else {
            error = "OnePasswordCore.wasm is missing from the app bundle."; return
        }
        busy = true; error = ""; status = ""; value = nil; revealed = false; timings = nil
        Task {
            defer { busy = false }
            do {
                let token = try await Task.detached { try TokenVault.load(reason: "Read the 1Password token") }.value
                let clock = ContinuousClock(), start = clock.now
                status = "Signing in to 1Password…"
                let documents = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask,
                                                            appropriateFor: nil, create: true)
                let result = try await OnePasswordRunner.shared.resolve(reference: reference, token: token, wasmURL: wasm,
                    traceURL: documents.appendingPathComponent("op-trace.log"))
                total = clock.now - start
                value = result.value; timings = result.timings
                status = "Resolved."
            } catch { self.error = error.localizedDescription; status = "" }
        }
    }
}

struct OnePasswordSpikeView: View {
    @State private var model = OnePasswordSpikeModel()

    var body: some View {
        Form {
            Section {
                Text("Spike only. The service account token is stored on this phone and can read its vault without any approval. Use a throwaway vault.")
                    .font(.footnote).foregroundStyle(.orange)
            }
            Section("Service account token") {
                if model.tokenStored {
                    Label("Saved, encrypted to Secure Enclave", systemImage: "lock.shield")
                    Button("Forget token", role: .destructive, action: model.forget)
                }
                SecureField(model.tokenStored ? "Paste a replacement token" : "ops_…", text: $model.tokenInput)
                    .font(.caption.monospaced())
                HStack {
                    PasteButton(payloadType: String.self) { strings in
                        guard let text = strings.first else { return }
                        Task { @MainActor in model.tokenInput = text; model.save(fromPaste: true) }
                    }.labelStyle(.titleAndIcon)
                    Spacer()
                    Button("Save typed token") { model.save(fromPaste: false) }.disabled(model.tokenInput.isEmpty)
                }
            }
            Section("Resolve a secret") {
                TextField("op://vault/item/field", text: $model.reference).font(.callout.monospaced())
                Button {
                    model.resolve()
                } label: {
                    HStack {
                        if model.busy { ProgressView() } else { Image(systemName: "faceid") }
                        Text(model.busy ? "Resolving…" : "Resolve with Face ID")
                    }
                }.disabled(model.busy || !model.tokenStored)
                if !model.status.isEmpty { Text(model.status).font(.footnote).foregroundStyle(.secondary) }
                if !model.error.isEmpty { Text(model.error).font(.footnote).foregroundStyle(.red).textSelection(.enabled) }
            }
            if let value = model.value {
                Section("Value") {
                    Text(model.revealed ? value : String(repeating: "•", count: min(value.count, 24)))
                        .font(.callout.monospaced()).textSelection(.enabled)
                    LabeledContent("Length", value: "\(value.count) characters")
                    Toggle("Reveal", isOn: $model.revealed)
                }
            }
            if let t = model.timings {
                Section("Timings") {
                    if let read = t.readFile { row("Read core.wasm", read) }
                    if let load = t.load { row("Parse module", load.parse); row("Instantiate", load.instantiate) }
                    row("Sign in (init_client)", t.signIn)
                    row("Resolve (invoke)", t.resolve)
                    if let total = model.total { row("Total after Face ID", total) }
                    if t.load == nil { Text("Module was already loaded this launch.").font(.caption).foregroundStyle(.secondary) }
                }
            }
        }
        .autocorrectionDisabled().textInputAutocapitalization(.never)
        .navigationTitle("1Password spike").navigationBarTitleDisplayMode(.inline)
    }

    private func row(_ title: String, _ duration: Duration) -> some View {
        LabeledContent(title, value: duration.formatted(.units(allowed: [.seconds, .milliseconds], width: .narrow)))
    }
}
#endif
