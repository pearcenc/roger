#if os(iOS)
import Foundation
import LocalAuthentication
import Security
import RogerCore
import OnePasswordCore

struct TokenStatus: Sendable {
    let enrolledAt: Date
    let invalidated: Bool
    let credential: VaultCredentialReference
}

enum TokenFailure: String, Error, LocalizedError {
    case unavailable = "Token storage is unavailable. Unlock the phone and try again."
    case invalid = "Use a service-account token starting with ops_, without whitespace, from 20 to 8192 UTF-8 bytes."
    case biometric = "Biometric approval was cancelled or failed. No token was changed and nothing was read."
    case invalidated = "The vault token key is invalidated or missing. Enroll a token again."
    case expired = "Replacement approval expired. Return to Settings and tap Replace token again."
    case busy = "A vault operation is already in progress."
    case staleReview = "The vault entry or token changed. Review the request again."
    case cleanup = "The token record changed, but key cleanup failed. Reopen Roger to finish cleanup."
    var errorDescription: String? { rawValue }
}

/// Stores a complete encrypted record atomically in one device-only Keychain
/// item. New keys are staged before replacement; old keys survive failed writes.
/// Actor reentrancy is explicitly excluded during reads and enrollment changes.
actor TokenStore {
    private struct Record: Codable, Sendable {
        let entry: VaultEntry
        var entryID: String { entry.id }
        var vaultID: String { entry.vaultID }
        let generation: UUID
        let enrolledAt: Date
        let ciphertext: Data
        let biometricState: Data
    }
    private let group: String
    private let service: String
    private let keyPrefix: String
    private var records: [String: Record] = [:]
    private var invalidated = Set<String>()
    private var busy = false
    private var replacement = TokenReplacementAuthorization()

    init() throws {
        guard let bundle = Bundle.main.bundleIdentifier,
              let group = Bundle.main.object(forInfoDictionaryKey: "RogerKeychainAccessGroup") as? String,
              group.hasSuffix("." + bundle) else { throw TokenFailure.unavailable }
        self.group = group
        service = bundle + ".vault-tokens.v1"
        keyPrefix = bundle + ".vault-token-key.v1."
    }

    func load() throws {
        guard !busy else { throw TokenFailure.busy }
        var query = recordQuery()
        query[kSecReturnAttributes as String] = true
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw TokenFailure.unavailable }
        var loaded: [String: Record] = [:]
        let items: [[String: Any]]
        if status == errSecSuccess {
            guard let found = result as? [[String: Any]] else { throw TokenFailure.unavailable }
            items = found
        } else { items = [] }
        for item in items {
            guard let data = item[kSecValueData as String] as? Data, data.count <= 65536,
                  let record = try? JSONDecoder().decode(Record.self, from: data),
                  item[kSecAttrAccount as String] as? String == record.entryID,
                  !record.ciphertext.isEmpty else { throw TokenFailure.unavailable }
            loaded[record.entryID] = record
        }
        records = loaded
        // Covers interrupted enrollment/replacement, without touching any CA or
        // transport key: only this store's generation-tagged keys are eligible.
        try removeOrphanKeys()
    }

    func states() async -> [String: TokenStatus] {
        let current = Self.currentBiometricState()
        for record in Array(records.values) {
            guard records[record.entryID]?.generation == record.generation else { continue }
            let changed = current.map { $0 != record.biometricState } ?? false
            if changed || !keyExists(record.generation) {
                let newlyInvalidated = invalidated.insert(record.entryID).inserted
                if newlyInvalidated { try? await OnePasswordCore.invalidateSession(entryID: record.entryID) }
            }
        }
        return records.mapValues { TokenStatus(enrolledAt: $0.enrolledAt, invalidated: invalidated.contains($0.entryID),
            credential: .init(entry: $0.entry, generation: $0.generation)) }
    }

    private static func currentBiometricState() -> Data? {
        let context = LAContext()
        defer { context.invalidate() }
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        return context.domainState.biometry.stateHash
    }

    func beginReplacement(entryID: String) async throws -> UUID {
        guard !busy else { throw TokenFailure.busy }
        guard let record = records[entryID] else { throw TokenFailure.invalidated }
        busy = true; defer { busy = false }
        // Clear a prior permit before prompting. Cancellation cannot leave an
        // earlier successful authorization available for a later replacement.
        replacement.clear()
        try await Self.authorizeChange("Replace the 1Password service-account token")
        return replacement.approve(entryID: entryID, generation: record.generation)
    }

    func enroll(_ token: String, entry: VaultEntry, replacementPermit: UUID?) async throws {
        guard !busy else { throw TokenFailure.busy }
        let entryID = entry.id
        guard ServiceAccountTokenFormat.isValid(token) else { throw TokenFailure.invalid }
        busy = true; defer { busy = false }
        let previous = records[entryID]
        if let previous {
            guard previous.entry == entry else { throw TokenFailure.staleReview }
            guard replacement.consume(replacementPermit, entryID: entryID, generation: previous.generation) else {
                throw TokenFailure.expired
            }
        }
        // Eviction precedes committing a replacement. A failed enrollment may
        // make the previous token's next read cold, but never destroys its key.
        try await OnePasswordCore.invalidateSession(entryID: entryID)
        let generation = UUID()
        let record: Record
        do {
            guard let biometricState = Self.currentBiometricState() else { throw TokenFailure.biometric }
            let key = try createKey(generation)
            guard Self.currentBiometricState() == biometricState else { throw TokenFailure.biometric }
            var error: Unmanaged<CFError>?
            defer { if let error { _ = error.takeRetainedValue() } }
            guard let publicKey = SecKeyCopyPublicKey(key),
                  let sealed = SecKeyCreateEncryptedData(publicKey, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM,
                                                         Data(token.utf8) as CFData, &error) else {
                throw TokenFailure.unavailable
            }
            record = Record(entry: entry, generation: generation,
                            enrolledAt: Date(), ciphertext: sealed as Data, biometricState: biometricState)
            try write(record, replacing: previous != nil)
        } catch {
            try? deleteKey(generation)
            throw TokenFailure.unavailable
        }
        records[entryID] = record
        invalidated.remove(entryID)
        if let previous {
            do { try deleteKey(previous.generation) }
            catch { throw TokenFailure.cleanup }
        }
    }

    func forget(entryID: String) async throws {
        guard !busy else { throw TokenFailure.busy }
        guard let record = records[entryID] else { return }
        busy = true; defer { busy = false }
        try await Self.authorizeChange("Forget the 1Password service-account token")
        try await OnePasswordCore.invalidateSession(entryID: entryID)
        try deleteRecord(entryID)
        records[entryID] = nil
        invalidated.remove(entryID)
        do { try deleteKey(record.generation) }
        catch { throw TokenFailure.cleanup }
    }

    /// Ends every live SDK client before the global device-key eraser mutates
    /// Keychain state. No Keychain item is changed if client cleanup fails.
    func prepareForLocalDataReset() async throws {
        guard !busy else { throw TokenFailure.busy }
        busy = true; defer { busy = false }
        for entryID in records.keys.sorted() {
            try await OnePasswordCore.invalidateSession(entryID: entryID)
        }
        replacement.clear()
    }

    func read(credential: VaultCredentialReference, vaultID: String, itemID: String?, reason: String) async throws -> Data {
        guard !busy else { throw TokenFailure.busy }
        let entryID = credential.entry.id
        guard let record = records[entryID], !invalidated.contains(entryID) else { throw TokenFailure.invalidated }
        guard record.entry == credential.entry, record.vaultID == vaultID, record.generation == credential.generation
        else { throw TokenFailure.staleReview }
        guard let module = Bundle.main.url(forResource: "OnePasswordCore", withExtension: "wasm") else { throw CoreError.other }
        busy = true; defer { busy = false }
        let access = TokenReadAccess(group: group, keyTag: tag(record.generation), ciphertext: record.ciphertext,
                                     biometricState: record.biometricState,
                                     reason: String(DisplayText.sanitize(reason).prefix(256)), operation: Data(("roger.vault-read-approval.v1\0" + entryID + "\0" + vaultID
                                                                     + "\0" + (itemID ?? "") + "\0" + UUID().uuidString).utf8))
        defer { access.finish() }
        do {
            return try await OnePasswordCore.read(moduleURL: module, entryID: entryID, vaultID: vaultID,
                                                  generation: record.generation, itemID: itemID,
                                                  authorize: { try access.authorize() }, token: { try access.token() })
        } catch {
            if access.keyInvalidated {
                invalidated.insert(entryID)
                try? await OnePasswordCore.invalidateSession(entryID: entryID)
                throw TokenFailure.invalidated
            }
            guard access.authorized else { throw TokenFailure.biometric }
            // All SDK/provider errors are category-only; never surface CF/LA or
            // provider descriptions to a view, a log or a history record.
            if let category = error as? CoreError { throw category }
            if let diagnostic = error as? SDKFailure { throw diagnostic }
            throw TokenFailure.biometric
        }
    }

    private static func authorizeChange(_ reason: String) async throws {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        defer { context.invalidate() }
        do { try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) }
        catch { throw TokenFailure.biometric }
    }

    private func recordQuery(_ entryID: String? = nil) -> [String: Any] {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccessGroup as String: group, kSecAttrSynchronizable as String: false]
        if let entryID { query[kSecAttrAccount as String] = entryID }
        return query
    }
    private func tag(_ generation: UUID) -> Data { Data((keyPrefix + generation.uuidString).utf8) }
    private func keyQuery(_ generation: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassKey, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
         kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave, kSecAttrAccessGroup as String: group,
         kSecAttrApplicationTag as String: tag(generation)]
    }
    private func createKey(_ generation: UUID) throws -> SecKey {
        var error: Unmanaged<CFError>?
        defer { if let error { _ = error.takeRetainedValue() } }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                          [.privateKeyUsage, .biometryCurrentSet], &error),
              let key = SecKeyCreateRandomKey([
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
                kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
                kSecPrivateKeyAttrs: [kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag(generation),
                                     kSecAttrAccessGroup: group, kSecAttrAccessControl: access],
              ] as CFDictionary, &error) else { throw TokenFailure.unavailable }
        return key
    }
    private func keyExists(_ generation: UUID) -> Bool {
        var query = keyQuery(generation)
        query[kSecReturnAttributes as String] = true
        let context = LAContext(); context.interactionNotAllowed = true
        defer { context.invalidate() }
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }
    private func write(_ record: Record, replacing: Bool) throws {
        let data = try JSONEncoder().encode(record)
        let status: OSStatus
        if replacing {
            status = SecItemUpdate(recordQuery(record.entryID) as CFDictionary,
                                   [kSecValueData: data] as CFDictionary)
        } else {
            var query = recordQuery(record.entryID)
            query[kSecValueData as String] = data
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(query as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw TokenFailure.unavailable }
    }
    private func deleteRecord(_ entryID: String) throws {
        let status = SecItemDelete(recordQuery(entryID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw TokenFailure.unavailable }
    }
    private func deleteKey(_ generation: UUID) throws {
        let status = SecItemDelete(keyQuery(generation) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw TokenFailure.unavailable }
    }
    private func removeOrphanKeys() throws {
        var query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrAccessGroup as String: group,
                                    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                                    kSecReturnAttributes as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
        let context = LAContext(); context.interactionNotAllowed = true
        defer { context.invalidate() }
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw TokenFailure.unavailable }
        let retained = Set(records.values.map { tag($0.generation) })
        let items: [[String: Any]]
        if status == errSecSuccess {
            guard let found = result as? [[String: Any]] else { throw TokenFailure.unavailable }
            items = found
        } else { items = [] }
        for attributes in items {
            guard let bytes = attributes[kSecAttrApplicationTag as String] as? Data,
                  let text = String(data: bytes, encoding: .utf8), text.hasPrefix(keyPrefix), !retained.contains(bytes),
                  let generation = UUID(uuidString: String(text.dropFirst(keyPrefix.count))) else { continue }
            try deleteKey(generation)
        }
    }
}

/// Mutable context/key state is confined to the SDK worker. finish() runs only
/// after the worker has completed, when no callbacks can access the context.
private final class TokenReadAccess: @unchecked Sendable {
    private let group: String
    private let keyTag: Data
    private let ciphertext: Data
    private let reason: String
    private let biometricState: Data
    private let operation: Data
    private var context: LAContext?
    private var key: SecKey?
    private(set) var authorized = false
    private var tokenUsed = false
    private(set) var keyInvalidated = false

    init(group: String, keyTag: Data, ciphertext: Data, biometricState: Data, reason: String, operation: Data) {
        self.group = group; self.keyTag = keyTag; self.ciphertext = ciphertext; self.biometricState = biometricState
        self.reason = reason; self.operation = operation
    }
    func authorize() throws {
        guard !authorized else { throw CoreError.auth }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        context.localizedReason = reason
        self.context = context
        var availability: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availability) else {
            if availability?.code == LAError.biometryNotEnrolled.rawValue { keyInvalidated = true }
            throw CoreError.auth
        }
        guard context.domainState.biometry.stateHash == biometricState else {
            keyInvalidated = true; throw CoreError.auth
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching([
            kSecClass: kSecClassKey, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, kSecAttrApplicationTag: keyTag,
            kSecAttrAccessGroup: group, kSecReturnRef: true, kSecUseAuthenticationContext: context,
        ] as CFDictionary, &result)
        if status == errSecItemNotFound { keyInvalidated = true; throw CoreError.auth }
        guard status == errSecSuccess, let result else { throw CoreError.auth }
        let key = result as! SecKey
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let raw = attributes[kSecAttrAccessControl as String],
              CFGetTypeID(raw as CFTypeRef) == SecAccessControlGetTypeID() else { throw CoreError.auth }
        let reply = BiometricReply()
        context.evaluateAccessControl(raw as! SecAccessControl, operation: .useKeySign, localizedReason: reason) { success, _ in
            reply.complete(success)
        }
        guard reply.done.wait(timeout: .now() + 60) == .success, reply.succeeded else {
            context.invalidate(); throw CoreError.auth
        }
        var error: Unmanaged<CFError>?
        defer { if let error { _ = error.takeRetainedValue() } }
        guard SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, operation as CFData, &error) != nil else {
            if let failure = error?.takeUnretainedValue(), (failure as Error as NSError).code == Int(errSecItemNotFound) {
                keyInvalidated = true
            }
            throw CoreError.auth
        }
        self.key = key; authorized = true
    }
    func token() throws -> String {
        guard authorized, !tokenUsed, let key else { throw CoreError.auth }
        tokenUsed = true
        var error: Unmanaged<CFError>?
        defer { if let error { _ = error.takeRetainedValue() } }
        guard let plaintext = SecKeyCreateDecryptedData(key, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM,
                                                       ciphertext as CFData, &error),
              let token = String(data: plaintext as Data, encoding: .utf8), ServiceAccountTokenFormat.isValid(token) else {
            throw CoreError.auth
        }
        return token
    }
    func finish() { context?.invalidate(); context = nil; key = nil }
}

private final class BiometricReply: @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var success = false
    var succeeded: Bool { lock.lock(); defer { lock.unlock() }; return success }
    func complete(_ success: Bool) { lock.lock(); self.success = success; lock.unlock(); done.signal() }
}

struct OnePasswordVaultReader: VaultReading {
    let store: TokenStore
    let credential: VaultCredentialReference
    func item(vaultID: String, itemID: String, reason: String) async throws -> VaultItem {
        try VaultItem.decodeSDKResponse(await store.read(credential: credential, vaultID: vaultID, itemID: itemID, reason: reason))
    }
    func overviews(vaultID: String, reason: String) async throws -> [VaultItemOverview] {
        try VaultItemOverview.decodeSDKResponse(await store.read(credential: credential, vaultID: vaultID, itemID: nil, reason: reason))
    }
}
#endif
