#if os(iOS)
import Foundation
import LocalAuthentication
import Security
import RogerCore

struct KeyFailure: LocalizedError, Sendable {
    let message: String
    var errorDescription: String? { message }
}

actor KeyStore {
    private let group: String
    private let bundle: String
    private let metadata: URL
    private var point: Data?
    private var invalidated = false
    private let invalidationFile: URL

    init(directory: URL) throws {
        guard let bundle = Bundle.main.bundleIdentifier,
              let group = Bundle.main.object(forInfoDictionaryKey: "RogerKeychainAccessGroup") as? String,
              group.hasSuffix("." + bundle) else { throw KeyFailure(message: "Signed keychain group is missing.") }
        self.group = group; self.bundle = bundle
        metadata = directory.appendingPathComponent("ca-public.json")
        invalidationFile = directory.appendingPathComponent("ca-invalidated")
        invalidated = FileManager.default.fileExists(atPath: invalidationFile.path)
        if FileManager.default.fileExists(atPath: metadata.path) { point = try Data(contentsOf: metadata) }
    }
    func isInvalidated() -> Bool { invalidated }
    private func markInvalidated() {
        invalidated = true
        try? Data().write(to: invalidationFile, options: [.atomic, .completeFileProtection])
    }
    func publicKey() throws -> SSHPublicKey? {
        if let point { return try SSHPublicKey(p256: point) }
        // Recover metadata after an interrupted creation without replacing the key.
        if let key = try lookup(".ssh-ca.v1") {
            let bytes = try publicPoint(key)
            try savePoint(bytes)
            return try SSHPublicKey(p256: bytes)
        }
        return nil
    }
    private func query(_ suffix: String) -> [String: Any] {
        [kSecClass as String: kSecClassKey, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
         kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
         kSecAttrApplicationTag as String: Data((bundle + suffix).utf8), kSecAttrAccessGroup as String: group]
    }
    private func lookup(_ suffix: String, context: LAContext? = nil) throws -> SecKey? {
        var q = query(suffix); q[kSecReturnRef as String] = true
        if let context { q[kSecUseAuthenticationContext as String] = context }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeyFailure(message: "Key unavailable. Unlock the phone and try again.") }
        return (result as! SecKey)
    }
    private func publicPoint(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let pub = SecKeyCopyPublicKey(key), let bytes = SecKeyCopyExternalRepresentation(pub, &error) else {
            throw KeyFailure(message: "Cannot read the CA public key.")
        }
        return bytes as Data
    }
    private func savePoint(_ bytes: Data) throws {
        try bytes.write(to: metadata, options: [.atomic, .completeFileProtection])
        var url = metadata; var values = URLResourceValues(); values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        point = bytes
    }
    private func create(_ suffix: String, biometric: Bool) throws -> SecKey {
        var error: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = biometric ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
        guard let access = SecAccessControlCreateWithFlags(nil,
            biometric ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            flags, &error) else { throw KeyFailure(message: "Cannot configure key protection.") }
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data((bundle + suffix).utf8),
                kSecAttrAccessGroup as String: group, kSecAttrAccessControl as String: access]]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw KeyFailure(message: "Cannot create enclave key. Enroll Face ID or Touch ID first.")
        }
        return key
    }
    func createCA() throws -> SSHPublicKey {
        guard try publicKey() == nil else { throw KeyFailure(message: "A CA already exists. It will not be replaced silently.") }
        let key = try create(".ssh-ca.v1", biometric: true)
        try savePoint(publicPoint(key))
        if try lookup(".transport.v1") == nil { _ = try create(".transport.v1", biometric: false) }
        return try SSHPublicKey(p256: point!)
    }
    func replaceCA() throws -> SSHPublicKey {
        for suffix in [".ssh-ca.v1", ".transport.v1"] {
            let status = SecItemDelete(query(suffix) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw KeyFailure(message: "Cannot remove the invalidated key.") }
        }
        if FileManager.default.fileExists(atPath: metadata.path) { try FileManager.default.removeItem(at: metadata) }
        if FileManager.default.fileExists(atPath: invalidationFile.path) { try FileManager.default.removeItem(at: invalidationFile) }
        point = nil; invalidated = false
        return try createCA()
    }
    func transportPublicKey() throws -> SSHPublicKey {
        guard let key = try lookup(".transport.v1") else { throw KeyFailure(message: "Transport key unavailable. Create a CA during setup first.") }
        return try SSHPublicKey(p256: publicPoint(key))
    }
    func signTransport(_ message: Data) throws -> Data {
        guard let key = try lookup(".transport.v1") else { throw KeyFailure(message: "Transport key unavailable.") }
        var error: Unmanaged<CFError>?
        guard let result = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error) else {
            throw KeyFailure(message: "Transport signature failed.")
        }
        return try P256Signature(der: result as Data).rawRepresentation
    }
    func signer() throws -> EnclaveSigner {
        guard !invalidated else { throw KeyFailure(message: "CA key invalidated. Enroll a new CA and update host trust.") }
        guard let key = try publicKey() else { throw KeyFailure(message: "Create a CA key in Settings first.") }
        return EnclaveSigner(publicKey: key.rawRepresentation, store: self)
    }
    func sign(_ message: Data, reason: String) async throws -> Data {
        guard !invalidated else { throw KeyFailure(message: "CA key invalidated. Enroll a new CA and update host trust.") }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        context.localizedReason = reason
        defer { context.invalidate() }
        var availability: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availability) else {
            if availability?.code == LAError.biometryLockout.rawValue { throw KeyFailure(message: "Biometrics locked out. Unlock the phone with its passcode, then try again.") }
            throw KeyFailure(message: "Biometrics unavailable. No certificate was signed.")
        }
        guard let key = try lookup(".ssh-ca.v1", context: context) else {
            markInvalidated()
            throw KeyFailure(message: "CA key invalidated by a biometric change. Enroll a new key; old host trust remains until removed.")
        }
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let rawControl = attributes[kSecAttrAccessControl as String],
              CFGetTypeID(rawControl as CFTypeRef) == SecAccessControlGetTypeID() else {
            throw KeyFailure(message: "CA key protection cannot be verified. Approval refused.")
        }
        let access = rawControl as! SecAccessControl
        // Evaluate this key's ACL with the same fresh context bound to its signature.
        // This is key access authorization, not an independent UI check before an unrestricted key.
        do { try await context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason) }
        catch {
            if (error as NSError).code == LAError.biometryLockout.rawValue {
                throw KeyFailure(message: "Biometrics locked out. Unlock the phone with its passcode, then try again.")
            }
            throw KeyFailure(message: "Biometric authorization cancelled or failed. Nothing was issued.")
        }
        var error: Unmanaged<CFError>?
        guard let result = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error) else {
            if let failure = error?.takeRetainedValue() {
                let ns = failure as Error as NSError
                if ns.code == Int(errSecItemNotFound) { markInvalidated(); throw KeyFailure(message: "CA key invalidated. Enroll a new CA and update host trust.") }
                if ns.code == LAError.biometryLockout.rawValue { throw KeyFailure(message: "Biometrics locked out. Unlock the phone with its passcode, then try again.") }
            }
            throw KeyFailure(message: "Biometric signing cancelled or failed. Nothing was issued; you can try again.")
        }
        return result as Data
    }
}

struct EnclaveSigner: P256MessageSigner {
    let publicKey: Data
    let store: KeyStore
    func sign(_ message: Data, reason: String) async throws -> Data { try await store.sign(message, reason: reason) }
}
#endif
