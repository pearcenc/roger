import CryptoKit
import LocalAuthentication
import Security
import SwiftUI

@main
struct ProbeApp: App {
    var body: some Scene {
        WindowGroup { ProbeView() }
    }
}

private struct ProbeView: View {
    @StateObject private var state = ProbeState()

    var body: some View {
        Form {
            Section("Secure Enclave P-384") {
                Button("Create probe key") { state.run { try Probe.create() } }
                Button("Authorize and sign") { state.run { try await Probe.sign() } }
                Button("Delete probe key", role: .destructive) { state.run { try Probe.delete() } }
            }
            Section("Synthetic SSH certificate") {
                Button("Sign SSH probe certificate") { state.run { try await Probe.signCertificate() } }
                Button("Sign hybrid login certificate") { state.run { try await Probe.signCertificate(hybrid: true) } }
            }
            Section("Result") {
                Text(state.result).textSelection(.enabled)
            }
        }
        .disabled(state.busy)
    }
}

@MainActor
private final class ProbeState: ObservableObject {
    @Published private(set) var result = "Create a disposable key on a physical iPhone."
    @Published private(set) var busy = false

    func run(_ action: @escaping @MainActor () async throws -> String) {
        busy = true
        Task { @MainActor in
            defer { busy = false }
            do { result = try await action() }
            catch let error as ProbeFailure { result = error.message }
            catch { result = Probe.failure("Unexpected error", error: error).message }
        }
    }
}

private struct ProbeFailure: Error {
    let message: String
}

@MainActor
private enum Probe {
    private static let tag = Data("roger.p384-compatibility-probe.v1".utf8)
    private static let certificateTag = Data("roger.ssh-certificate-probe.v1".utf8)
    private static let message = Data("Roger Secure Enclave P-384 probe".utf8)
    private static let signingAlgorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA384

    private static func query(_ keyTag: Data) -> [String: Any] {
        [kSecClass as String: kSecClassKey,
         kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
         kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
         kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
         kSecAttrApplicationTag as String: keyTag]
    }

    private static func requireEnclave() throws {
        guard SecureEnclave.isAvailable else {
            throw ProbeFailure(message: "Secure Enclave unavailable. Use a physical iPhone.")
        }
    }

    static func create() throws -> String {
        try requireEnclave()
        let existing = presence()
        if existing == errSecSuccess {
            throw ProbeFailure(message: "A probe key already exists. Sign with it or delete it first.")
        }
        guard existing == errSecItemNotFound else {
            throw ProbeFailure(message: "Probe key preflight failed (OSStatus \(existing)).")
        }
        _ = try createP384(tag: tag)
        return "Created a persistent P-384 key with the Secure Enclave token."
    }

    private static func biometricAccess() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &error) else {
            throw failure("Access control creation failed", error: error?.takeRetainedValue())
        }
        return access
    }

    private static func createP384(tag: Data) throws -> SecKey {
        let access = try biometricAccess()
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access
            ]
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw failure("P-384 key creation failed", error: error?.takeRetainedValue())
        }
        _ = try checkAttributes(key)
        return key
    }

    static func sign() async throws -> String {
        try requireEnclave()
        _ = try await signP384(message, tag: tag, reason: "Authorize the synthetic P-384 probe message.")
        return "Secure Enclave P-384 signature verified with CryptoKit. Private key export was denied."
    }

    private static func biometricContext(_ reason: String) throws -> LAContext {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        context.localizedReason = reason
        var availability: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availability) else {
            context.invalidate()
            throw failure("Biometrics unavailable", error: availability)
        }
        return context
    }

    private static func signP384(_ message: Data, tag: Data, reason: String) async throws -> Data {
        let context = try biometricContext(reason)
        defer { context.invalidate() }
        var lookup = query(tag)
        lookup[kSecReturnRef as String] = true
        lookup[kSecUseAuthenticationContext as String] = context
        var item: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &item)
        guard status == errSecSuccess, let item, CFGetTypeID(item) == SecKeyGetTypeID() else {
            throw ProbeFailure(message: "Probe key lookup failed (OSStatus \(status)).")
        }
        let key = item as! SecKey
        let access = try checkAttributes(key)
        do { try await context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason) }
        catch { throw failure("Key authorization failed. No signature produced", error: error) }

        var signingError: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, signingAlgorithm, message as CFData, &signingError) else {
            throw failure("P-384 signing failed", error: signingError?.takeRetainedValue())
        }
        guard let publicKey = SecKeyCopyPublicKey(key),
              let publicBytes = SecKeyCopyExternalRepresentation(publicKey, nil) else {
            throw ProbeFailure(message: "Could not read the public key for verification.")
        }
        let verifier = try P384.Signing.PublicKey(x963Representation: publicBytes as Data)
        let parsed = try P384.Signing.ECDSASignature(derRepresentation: signature as Data)
        guard verifier.isValidSignature(parsed, for: message) else {
            throw ProbeFailure(message: "CryptoKit rejected the signature.")
        }
        guard SecKeyCopyExternalRepresentation(key, nil) == nil else {
            throw ProbeFailure(message: "Safety check failed. The disposable private key was exportable. Delete it.")
        }
        return parsed.rawRepresentation
    }

    static func delete() throws -> String {
        let status = SecItemDelete(query(tag) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ProbeFailure(message: "Probe key deletion failed (OSStatus \(status)).")
        }
        let remaining = presence()
        guard remaining == errSecItemNotFound else {
            throw ProbeFailure(message: "Could not confirm that the probe key is absent (OSStatus \(remaining)).")
        }
        return "Probe key is absent."
    }

    private static func presence() -> OSStatus {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        var lookup = query(tag)
        lookup[kSecUseAuthenticationContext as String] = context
        return SecItemCopyMatching(lookup as CFDictionary, nil)
    }

    private static func checkAttributes(_ key: SecKey) throws -> SecAccessControl {
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              attributes[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
              attributes[kSecAttrKeySizeInBits as String] as? Int == 384 else {
            throw ProbeFailure(message: "Returned key did not identify itself as Secure Enclave P-384.")
        }
        guard let access = attributes[kSecAttrAccessControl as String],
              CFGetTypeID(access as CFTypeRef) == SecAccessControlGetTypeID() else {
            throw ProbeFailure(message: "Returned key did not expose an access control for signing.")
        }
        return access as! SecAccessControl
    }

    static func failure(_ stage: String, error: Error?) -> ProbeFailure {
        guard let error = error as NSError? else { return ProbeFailure(message: "\(stage).") }
        return ProbeFailure(message: "\(stage) (\(error.domain) \(error.code)).")
    }

    static func signCertificate(hybrid: Bool = false) async throws -> String {
        guard #available(iOS 26.0, *) else { throw ProbeFailure(message: "This probe requires iOS 26 or later.") }
        try requireEnclave()
        let file = URL.documentsDirectory.appending(path: hybrid ? "hybrid-probe-cert.pub" : "ssh-probe-cert.pub")
        if FileManager.default.fileExists(atPath: file.path) { try FileManager.default.removeItem(at: file) }
        let leaf = try hybrid ? SyntheticCertificate.Leaf.readHybrid() : .disposableEd25519()

        // Reserve a separate tag. A previous interrupted probe may have left its key behind.
        let search = query(certificateTag) as CFDictionary
        let stale = SecItemDelete(search)
        guard stale == errSecSuccess || stale == errSecItemNotFound else {
            throw ProbeFailure(message: "Previous certificate probe key cleanup failed (OSStatus \(stale)).")
        }
        defer { SecItemDelete(search) }
        let ecKey = try createP384(tag: certificateTag)
        guard let ecPublic = SecKeyCopyPublicKey(ecKey),
              let point = SecKeyCopyExternalRepresentation(ecPublic, nil) else {
            throw ProbeFailure(message: "Could not read the certificate probe's P-384 public key.")
        }

        let reason = "Authorize ML-DSA-87 for a disposable SSH certificate."
        let context = try biometricContext(reason)
        defer { context.invalidate() }
        let access = try biometricAccess()
        let pqKey: SecureEnclave.MLDSA87.PrivateKey
        do { pqKey = try .init(accessControl: access, authenticationContext: context) }
        catch { throw failure("ML-DSA-87 Secure Enclave key creation failed", error: error) }

        let certificate = try SyntheticCertificate(leaf: leaf, mldsa: pqKey.publicKey.rawRepresentation, p384: point as Data)
        let mldsa: Data
        do {
            try await context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason)
            mldsa = try pqKey.signature(for: certificate.representative, context: SyntheticCertificate.label)
        } catch { throw failure("ML-DSA-87 authorization or signing failed", error: error) }
        guard pqKey.publicKey.isValidSignature(mldsa, for: certificate.representative,
                                                context: SyntheticCertificate.label) else {
            throw ProbeFailure(message: "CryptoKit rejected the ML-DSA-87 signature.")
        }
        context.invalidate()
        let p384 = try await signP384(certificate.representative, tag: certificateTag,
                                      reason: "Authorize P-384 for the same disposable SSH certificate.")
        try certificate.publicLine(mldsa: mldsa, p384: p384).write(to: file, options: .atomic)
        return "Both Secure Enclave signatures verified with CryptoKit. SSH certificate ready for OpenSSH."
    }
}

private struct SyntheticCertificate {
    static let label = Data("COMPSIG-MLDSA87-ECDSA-P384-SHA512".utf8)
    private static let caType = "ssh-mldsa87-p384"
    private let leafType: String
    private let prefix: Data

    struct Leaf {
        let certificateType: String
        let publicKey: Data

        static func disposableEd25519() -> Self {
            Self(certificateType: "ssh-ed25519-cert-v01@openssh.com",
                 publicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
        }

        static func readHybrid() throws -> Self {
            let url = URL.documentsDirectory.appending(path: "hybrid-leaf.pub")
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            let data = try file.read(upToCount: 4097) ?? Data()
            let name = "ssh-mldsa44-ed25519"
            let tag = ssh(name)
            let fields = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isWhitespace)
            guard data.count <= 4096, fields.count >= 2, fields[0] == name,
                  let blob = Data(base64Encoded: String(fields[1])), blob.starts(with: tag),
                  blob.dropFirst(tag.count).starts(with: integer(UInt32(1344))),
                  blob.count == tag.count + 4 + 1344 else {
                throw ProbeFailure(message: "Invalid hybrid probe public key.")
            }
            return Self(certificateType: "ssh-mldsa44-ed25519-cert",
                        publicKey: Data(blob.suffix(1344)))
        }
    }

    init(leaf: Leaf, mldsa: Data, p384: Data) throws {
        guard mldsa.count == 2592, p384.count == 97 else {
            throw ProbeFailure(message: "Unexpected composite CA public key sizes.")
        }
        var nonce = Data(count: 32)
        let status = nonce.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
        }
        guard status == errSecSuccess else { throw ProbeFailure(message: "Nonce generation failed (OSStatus \(status)).") }
        leafType = leaf.certificateType
        let now = UInt64(Date().timeIntervalSince1970)
        let principal = "roger-probe-" + nonce.prefix(8).map { String(format: "%02x", $0) }.joined()
        let command = Self.ssh("force-command") + Self.ssh(Self.ssh("/usr/bin/false"))
        let source = Self.ssh("source-address") + Self.ssh(Self.ssh("127.0.0.1/32"))
        let ca = Self.ssh(Self.caType) + Self.ssh(mldsa + Self.ssh(p384))
        var wire = Self.ssh(leafType) + Self.ssh(nonce) + Self.ssh(leaf.publicKey)
        wire += Self.integer(UInt64(1)) + Self.integer(UInt32(1)) // Serial and user certificate type.
        wire += Self.ssh("roger-enclave-probe") + Self.ssh(Self.ssh(principal))
        wire += Self.integer(now - 30) + Self.integer(now + 300)
        wire += Self.ssh(command + source) + Self.ssh(Data()) + Self.ssh(Data()) // Options, extensions, reserved.
        wire += Self.ssh(ca)
        prefix = wire
    }

    var representative: Data {
        Data("CompositeAlgorithmSignatures2025".utf8) + Self.label + Data([0]) + Data(SHA512.hash(data: prefix))
    }

    func publicLine(mldsa: Data, p384: Data) throws -> Data {
        guard mldsa.count == 4627, p384.count == 96 else {
            throw ProbeFailure(message: "Unexpected composite signature sizes.")
        }
        let signature = mldsa + Self.mpint(p384.prefix(48)) + Self.mpint(p384.suffix(48))
        let blob = prefix + Self.ssh(Self.ssh(Self.caType) + Self.ssh(signature))
        return Data("\(leafType) \(blob.base64EncodedString())\n".utf8)
    }

    private static func mpint(_ raw: Data) -> Data {
        let bytes = raw.drop(while: { $0 == 0 })
        return ssh((bytes.first.map { $0 >= 128 } == true ? Data([0]) : Data()) + bytes)
    }

    private static func ssh(_ string: String) -> Data { ssh(Data(string.utf8)) }

    private static func ssh(_ bytes: Data) -> Data { integer(UInt32(bytes.count)) + bytes }

    private static func integer<T: FixedWidthInteger>(_ value: T) -> Data {
        withUnsafeBytes(of: value.bigEndian) { Data($0) }
    }
}
