#if os(iOS)
import Foundation
import LocalAuthentication
import Security
import AWSAuth
import RogerCore

actor AWSGenerationStore: AWSGenerationStorage {
    private let url: URL
    init(directory: URL) { url = directory.appendingPathComponent("aws-local-generations.json") }
    func load() throws -> AWSGenerationArchive {
        do {
            guard let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= 1_048_576 else {
                throw AWSGenerationError.invalidArchive
            }
            return try AWSGenerationArchive.load(Data(contentsOf: url))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile { return .init() }
    }
    /// Read actual on-device attributes, rather than inferring protection from
    /// successful writes. A missing archive has nothing to inspect yet.
    func verifyProtection() throws -> Bool {
        let attributes: [FileAttributeKey: Any]
        do { attributes = try FileManager.default.attributesOfItem(atPath: url.path) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile { return false }
        guard let rawProtection = attributes[.protectionKey] as? String,
              rawProtection == FileProtectionType.complete.rawValue,
              try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
        else { throw AWSGenerationError.unavailable }
        return true
    }
    func save(_ archive: AWSGenerationArchive) throws {
        try archive.encoded().write(to: url, options: [.atomic, .completeFileProtection])
        var file = url; var values = URLResourceValues(); values.isExcludedFromBackup = true
        try file.setResourceValues(values)
    }
}

/// Separate key namespace. No API accepts imported key material or an arbitrary
/// Keychain tag. Generation UUIDs are durably reserved before this adapter is used.
actor AWSKeyStore: AWSGenerationKeys {
    private let group: String
    private let bundle: String
    init() throws {
        guard let bundle = Bundle.main.bundleIdentifier,
              let group = Bundle.main.object(forInfoDictionaryKey: "RogerKeychainAccessGroup") as? String,
              group.hasSuffix("." + bundle) else { throw AWSGenerationError.unavailable }
        self.bundle = bundle; self.group = group
    }
    private func query(_ id: String, _ purpose: AWSKeyPurpose) throws -> [String: Any] {
        guard id.wholeMatch(of: /[0-9a-f]{32}/) != nil else { throw AWSGenerationError.unavailable }
        return [kSecClass as String: kSecClassKey, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: Data((bundle + ".aws.v1." + id + "." + purpose.rawValue).utf8),
            kSecAttrAccessGroup as String: group]
    }
    private func lookup(_ id: String, _ purpose: AWSKeyPurpose, context: LAContext? = nil) throws -> SecKey? {
        var q = try query(id, purpose); q[kSecReturnRef as String] = true
        if let context { q[kSecUseAuthenticationContext as String] = context }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw AWSGenerationError.unavailable }
        return (result as! SecKey)
    }
    private func point(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key),
              let bytes = SecKeyCopyExternalRepresentation(publicKey, &error) else { throw AWSGenerationError.unavailable }
        return bytes as Data
    }
    func create(generation: String, purpose: AWSKeyPurpose) throws -> Data {
        guard try lookup(generation, purpose) == nil else { throw AWSGenerationError.unavailable }
        let q = try query(generation, purpose)
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &error) else { throw AWSGenerationError.unavailable }
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: q[kSecAttrApplicationTag as String]!,
                kSecAttrAccessGroup as String: group, kSecAttrAccessControl as String: access]]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw AWSGenerationError.unavailable }
        return try point(key)
    }
    func publicPoint(generation: String, purpose: AWSKeyPurpose) throws -> Data {
        guard let key = try lookup(generation, purpose) else { throw AWSGenerationError.unavailable }
        return try point(key)
    }
    func sign(generation: String, purpose: AWSKeyPurpose, message: Data) async throws -> Data {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        defer { context.invalidate() }
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              let key = try lookup(generation, purpose, context: context),
              let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let raw = attributes[kSecAttrAccessControl as String],
              CFGetTypeID(raw as CFTypeRef) == SecAccessControlGetTypeID() else { throw AWSGenerationError.unavailable }
        let access = raw as! SecAccessControl
        do {
            try await context.evaluateAccessControl(access, operation: .useKeySign,
                localizedReason: "Sign local AWS " + purpose.rawValue + " certificate material")
        } catch { throw AWSGenerationError.unavailable }
        try Task.checkCancellation()
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error)
        else { throw AWSGenerationError.unavailable }
        return signature as Data
    }
    func delete(generation: String, purpose: AWSKeyPurpose) throws {
        let status = SecItemDelete(try query(generation, purpose) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw AWSGenerationError.unavailable }
    }
}
#endif
