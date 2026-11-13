#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers
import CryptoKit
import LocalAuthentication
import Security
import RogersCore

struct SpikeError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

// Permanent enclave key; a fresh authentication context is used for every signature.
enum PhoneCA {
    static var tag: Data { Data(((Bundle.main.bundleIdentifier ?? "Rogers") + ".ssh-ca.v1").utf8) }
    static func lookup(context: LAContext? = nil) throws -> SecKey? {
        var query: [String: Any] = [kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true]
        if let context { query[kSecUseAuthenticationContext as String] = context }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw SpikeError(message: "Key lookup: \(status). Unlock the phone and try again.") }
        return (result as! SecKey)
    }
    static func create() throws -> SecKey {
        guard try lookup() == nil else { throw SpikeError(message: "CA already exists; it will not be replaced.") }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet], &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag, kSecAttrAccessControl as String: access]]
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }
    static func point(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key),
              let bytes = SecKeyCopyExternalRepresentation(publicKey, &error) else {
            throw SpikeError(message: "Cannot export CA public key.")
        }
        return bytes as Data
    }
    static func publicBlob(_ point: Data) -> Data {
        var wire = SSHWire()
        wire.string("ecdsa-sha2-nistp256"); wire.string("nistp256"); wire.string(point)
        return wire.data
    }
    static func sign(_ prefix: Data) throws -> Data {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = "Approve this five-minute SSH test certificate"
        defer { context.invalidate() }
        guard let key = try lookup(context: context) else { throw SpikeError(message: "Create a CA first.") }
        var error: Unmanaged<CFError>?
        guard let result = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, prefix as CFData, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let signature = try P256.Signing.ECDSASignature(derRepresentation: result as Data)
        let publicKey = try P256.Signing.PublicKey(x963Representation: point(key))
        guard publicKey.isValidSignature(signature, for: prefix) else {
            throw SpikeError(message: "Certificate signature verification failed.")
        }
        return signature.rawRepresentation
    }
}

struct DockerTestRequest: Codable, Identifiable {
    let id: UUID
    let leafPublicKey: String
    let principal: String
    let sourceAddress: String
    var expiresAt: Double?
    var reason: String?
    var account: String?
    var requestedAccount: String { account ?? "spike" }
    var kind: String?
    var itemName: String?
    var vaultName: String?
    var isSecretSimulation: Bool { kind == "simulated-secret" }
}

struct DockerTestResult: Codable {
    let id: UUID
    let caPublicKey: String
    let certificate: String
}

@MainActor @Observable final class SpikeModel {
    static let shared = SpikeModel()
    var push = PushState()
    var isPreview = false
    init() {
        #if targetEnvironment(simulator)
        let arguments = ProcessInfo.processInfo.arguments
        if let index = arguments.firstIndex(of: "--ui-preview"), index + 1 < arguments.count,
           let count = Int(arguments[index + 1]) {
            isPreview = true
            pendingRequests = (0..<max(0, min(count, 5))).map { index in
                DockerTestRequest(id: UUID(), leafPublicKey: "", principal: "spike@test",
                    sourceAddress: "172.18.0.2/32", expiresAt: Date().timeIntervalSince1970 + 300,
                    reason: "Check the deployment on the test host. Request \(index + 1).")
            }
        }
        #endif
    }
    var pendingRequests: [DockerTestRequest] = []
    var selectedRequestID: UUID?
    var feedback = ""
    var refreshing = false
    var remoteRequest = false

    var reviewRequest: DockerTestRequest? {
        if pendingRequests.count == 1 { return pendingRequests.first }
        return pendingRequests.first { $0.id == selectedRequestID }
    }
    func select(_ request: DockerTestRequest) {
        selectedRequestID = request.id
        dockerRequest = request; remoteRequest = true
        leafText = request.leafPublicKey; principal = request.principal; source = request.sourceAddress
        error = ""
    }
    func complete(_ id: UUID, message: String) {
        pendingRequests.removeAll { $0.id == id }
        selectedRequestID = nil; dockerRequest = nil; remoteRequest = false; leafText = ""
        if let next = reviewRequest { select(next) }
        feedback = message
        Task {
            try? await Task.sleep(for: .seconds(4))
            if feedback == message { feedback = "" }
        }
    }
    var caPoint: Data?
    var leafText = ""
    var principal = "spike@test"
    var source = ""
    var error = ""
    var busy = false
    var certificateURL: URL?
    var caURL: URL?
    var expires: Date?
    var dockerRequest: DockerTestRequest?
    var dockerStatus = ""

    var fingerprint: String {
        guard let caPoint else { return "No CA yet" }
        return "SHA256:" + Data(SHA256.hash(data: PhoneCA.publicBlob(caPoint))).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
    func load() { if isPreview { return }; perform { if let key = try PhoneCA.lookup() { try show(key) } } }
    func create() { perform { try show(PhoneCA.create()) } }
    func perform(_ action: () throws -> Void) {
        error = ""
        do { try action() } catch { self.error = error.localizedDescription }
    }
    func show(_ key: SecKey) throws {
        let point = try PhoneCA.point(key)
        caPoint = point
        caURL = try save("ecdsa-sha2-nistp256 " + PhoneCA.publicBlob(point).base64EncodedString() + "\n", name: "rogers-ca.pub")
    }
    func save(_ text: String, name: String) throws -> URL {
        let directory = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        var url = directory.appendingPathComponent(name)
        try Data(text.utf8).write(to: url, options: [.atomic, .completeFileProtection])
        var values = URLResourceValues(); values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        return url
    }
    func importLeaf(_ url: URL) {
        perform {
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: 4097) ?? Data()
            guard data.count <= 4096, let text = String(data: data, encoding: .utf8) else {
                throw SpikeError(message: "Public key must be UTF-8 and at most 4096 bytes.")
            }
            _ = try Ed25519PublicKey.parse(text)
            leafText = text
        }
    }
    func loadDockerTest() {
        perform {
            let directory = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let url = directory.appendingPathComponent("e2e-request.json")
            let data = try Data(contentsOf: url)
            guard data.count <= 8192 else { throw SpikeError(message: "Test request too large.") }
            let request = try JSONDecoder().decode(DockerTestRequest.self, from: data)
            _ = try Ed25519PublicKey.parse(request.leafPublicKey)
            guard Self.validCIDRs(request.sourceAddress), request.principal == "spike@test" else {
                throw SpikeError(message: "Invalid Docker test parameters.")
            }
            remoteRequest = false
            dockerRequest = request
            leafText = request.leafPublicKey
            principal = request.principal
            source = request.sourceAddress
            certificateURL = nil
            dockerStatus = "Docker test loaded. Review the values below, then approve."
        }
    }
    func approve() {
        if let request = dockerRequest, request.isSecretSimulation {
            Task { await approveSecretSimulation(request) }
            return
        }
        // Snapshot the exact operator inputs before starting the biometric operation.
        let leafText = leafText, principal = principal, source = source
        let dockerRequest = dockerRequest
        let isRemote = remoteRequest
        guard !busy, let caPoint else { return }
        busy = true; error = ""; certificateURL = nil; expires = nil
        Task {
            do {
                if isRemote {
                    guard let request = dockerRequest, let deadline = request.expiresAt,
                          Date().timeIntervalSince1970 < deadline else {
                        throw SpikeError(message: "Request expired. Refresh for a new request.")
                    }
                    try push.validate(request)
                    guard leafText == request.leafPublicKey, principal == request.principal, source == request.sourceAddress else {
                        throw SpikeError(message: "Review values changed. Refresh the request.")
                    }
                    if let stored = try storedPushResult(request.id) {
                        try await deliver(stored)
                        busy = false
                        return
                    }
                }
                let leaf = try Ed25519PublicKey.parse(leafText)
                guard !principal.isEmpty, principal.utf8.count <= 256,
                      principal.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || ":@._-".unicodeScalars.contains($0) }),
                      Self.validCIDRs(source) else {
                    throw SpikeError(message: "Enter a principal and explicit IPv4 source CIDRs (for example 192.168.1.20/32).")
                }
                let now = UInt64(Date().timeIntervalSince1970)
                var rng = SystemRandomNumberGenerator()
                let requestID = (dockerRequest?.id ?? UUID()).uuidString.lowercased()
                let prefix = try ShellCertificate.prefix(leaf: leaf, caPoint: caPoint,
                    nonce: Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &rng) }),
                    serial: UInt64.random(in: 1 ... .max, using: &rng), requestID: requestID,
                    principal: principal, sourceAddress: source, approvalTime: now)
                let raw = try await Task.detached { try PhoneCA.sign(prefix) }.value
                let certificate = try ShellCertificate.authorizedKey(prefix: prefix, rawSignature: raw)
                certificateURL = try save(certificate, name: "\(requestID)-cert.pub")
                expires = Date(timeIntervalSince1970: Double(now + 300))
                if let request = dockerRequest, request.leafPublicKey == leafText,
                   request.principal == principal, request.sourceAddress == source {
                    let result = DockerTestResult(id: request.id,
                        caPublicKey: "ecdsa-sha2-nistp256 " + PhoneCA.publicBlob(caPoint).base64EncodedString() + "\n",
                        certificate: certificate)
                    let data = try JSONEncoder().encode(result)
                    _ = try save(String(decoding: data, as: UTF8.self), name: "e2e-result.json")
                    dockerStatus = "Signed. The Mac can now collect and test the result automatically."
                    if isRemote {
                        _ = try save(String(decoding: data, as: UTF8.self), name: "push-\(request.id.uuidString.lowercased()).json")
                        try await deliver(result)
                    }
                }
            } catch { self.error = error.localizedDescription }
            busy = false
        }
    }
    static func validCIDRs(_ value: String) -> Bool { RequestedAccess.validSources(value) }

}

@main struct RogersApp: App {
    @UIApplicationDelegateAdaptor(PushDelegate.self) private var delegate
    var body: some Scene { WindowGroup { RequestsScreen(model: SpikeModel.shared) } }
}

#else
@main enum RogersApp {
    static func main() { print("Rogers is an iPhone app. Use build.sh to build for iOS.") }
}
#endif
