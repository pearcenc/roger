import CryptoKit
import Foundation
import RogerCore

private struct AWSBootstrapCredentials: CustomStringConvertible, CustomDebugStringConvertible {
    var accessKeyId: String
    var secretAccessKey: String
    var sessionToken: String
    let expiration: UInt64
    var description: String { "[AWS bootstrap credentials redacted]" }
    var debugDescription: String { description }
    mutating func clear() { accessKeyId = ""; secretAccessKey = ""; sessionToken = "" }
}

/// Phone-local provider for one explicit enrollment/reconciliation operation.
/// OIDC and bootstrap credentials live only in this actor and are discarded on
/// every terminal path by AWSGenerationLedger.
public actor AWSLiveEnrollmentProvider: AWSEnrollmentProvider {
    private let issuerURL: String
    private let redirectURI: String
    private let browser: @Sendable (URL, Duration) async throws -> URL
    private let progress: @Sendable (AWSAuthorizationStage) async -> Void
    private let keys: any AWSGenerationKeys
    private let oidc: AWSOIDCCheck
    private let http: AWSProviderHTTP
    private let now: @Sendable () -> Date
    private var bootstrap: AWSBootstrapCredentials?

    public init(issuerURL: String, redirectURI: String,
                keys: any AWSGenerationKeys,
                browser: @escaping @Sendable (URL, Duration) async throws -> URL,
                progress: @escaping @Sendable (AWSAuthorizationStage) async -> Void) {
        self.issuerURL = issuerURL; self.redirectURI = redirectURI
        self.keys = keys; self.browser = browser; self.progress = progress
        oidc = AWSOIDCCheck(); http = AWSProviderHTTP(); now = Date.init
    }
    init(issuerURL: String, redirectURI: String, keys: any AWSGenerationKeys,
         browser: @escaping @Sendable (URL, Duration) async throws -> URL,
         progress: @escaping @Sendable (AWSAuthorizationStage) async -> Void,
         oidc: AWSOIDCCheck, http: AWSProviderHTTP,
         now: @escaping @Sendable () -> Date) {
        self.issuerURL = issuerURL; self.redirectURI = redirectURI; self.keys = keys
        self.browser = browser; self.progress = progress; self.oidc = oidc
        self.http = http; self.now = now
    }

    public func authorize(profile: AWSProfileFields) async throws {
        guard bootstrap == nil else { throw AWSProviderFailure.invalidConfiguration }
        let checked = try AWSProfile(profile)
        var access = try await oidc.authorize(region: checked.fields.ssoRegion,
            issuerURL: issuerURL, redirectURI: redirectURI, browser: browser, progress: progress)
        defer { access.clear() }
        guard access.expiration > UInt64(now().timeIntervalSince1970) else { throw AWSProviderFailure.expired }
        var components = URLComponents()
        components.scheme = "https"; components.host = "portal.sso.\(checked.fields.ssoRegion).amazonaws.com"
        components.path = "/federation/credentials"
        components.queryItems = [.init(name: "account_id", value: checked.fields.accountId),
                                 .init(name: "role_name", value: checked.fields.bootstrapRole)]
        guard let url = components.url else { throw AWSProviderFailure.invalidConfiguration }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"; request.httpShouldHandleCookies = false
        request.setValue(access.token, forHTTPHeaderField: "x-amz-sso_bearer_token")
        var data = try await http.send(request, expectedStatus: 200,
            deadline: ContinuousClock.now.advanced(by: .seconds(30)))
        defer { data.resetBytes(in: 0..<data.count) }
        struct Result: Decodable {
            struct Credentials: Decodable {
                let accessKeyId: String
                let secretAccessKey: String
                let sessionToken: String
                let expiration: UInt64
            }
            let roleCredentials: Credentials
        }
        let result: Result
        do { result = try StrictJSON.decode(Result.self, from: data) }
        catch { throw AWSProviderFailure.invalidResponse }
        let value = result.roleCredentials
        let expiration = value.expiration / 1000
        let current = UInt64(now().timeIntervalSince1970)
        guard value.expiration % 1000 == 0, expiration > current,
              (16...128).contains(value.accessKeyId.utf8.count),
              !value.secretAccessKey.isEmpty, value.secretAccessKey.utf8.count <= 4096,
              !value.sessionToken.isEmpty, value.sessionToken.utf8.count <= 16_384
        else { throw AWSProviderFailure.invalidResponse }
        bootstrap = AWSBootstrapCredentials(accessKeyId: value.accessKeyId,
            secretAccessKey: value.secretAccessKey, sessionToken: value.sessionToken,
            expiration: expiration)
    }

    public func discardAuthorization() {
        bootstrap?.clear(); bootstrap = nil
    }

    public func readAnchor(profile: AWSProfileFields) async throws -> AWSAnchorObservation {
        let checked = try AWSProfile(profile)
        let data = try await control(method: "GET", suffix: "", body: Data(), profile: checked)
        struct Response: Decodable {
            struct Anchor: Decodable {
                struct Source: Decodable {
                    struct SourceData: Decodable { let x509CertificateData: String? }
                    let sourceData: SourceData
                    let sourceType: String
                }
                let enabled: Bool
                let source: Source
                let trustAnchorArn: String
                let trustAnchorId: String
            }
            let trustAnchor: Anchor
        }
        let result: Response
        do { result = try StrictJSON.decode(Response.self, from: data) }
        catch { throw AWSProviderFailure.invalidResponse }
        let anchor = result.trustAnchor
        guard anchor.trustAnchorArn == checked.fields.trustAnchorArn,
              anchor.trustAnchorId == anchorID(checked), anchor.source.sourceType == "CERTIFICATE_BUNDLE",
              let pem = anchor.source.sourceData.x509CertificateData,
              let der = Self.certificate(pem)
        else { throw AWSProviderFailure.invalidResponse }
        return AWSAnchorObservation(fingerprint: Data(SHA256.hash(data: der)).base64EncodedString(),
                                    enabled: anchor.enabled)
    }

    public func disableAnchor(profile: AWSProfileFields) async throws {
        _ = try await control(method: "POST", suffix: "/disable", body: Data(), profile: AWSProfile(profile))
    }
    public func updateAnchor(profile: AWSProfileFields, certificateBundlePEM: Data) async throws {
        let checked = try AWSProfile(profile)
        guard certificateBundlePEM.count <= 8000,
              let text = String(data: certificateBundlePEM, encoding: .utf8),
              Self.certificate(text) != nil else { throw AWSProviderFailure.invalidConfiguration }
        struct Body: Encodable {
            struct Source: Encodable {
                struct SourceData: Encodable { let x509CertificateData: String }
                let sourceData: SourceData
                let sourceType = "CERTIFICATE_BUNDLE"
            }
            let source: Source
        }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let body = try encoder.encode(Body(source: .init(sourceData: .init(x509CertificateData: text))))
        _ = try await control(method: "PATCH", suffix: "", body: body, profile: checked)
    }
    public func enableAnchor(profile: AWSProfileFields) async throws {
        _ = try await control(method: "POST", suffix: "/enable", body: Data(), profile: AWSProfile(profile))
    }
    public func verifyAuthentication(generation: AWSLocalGeneration) async throws -> Bool {
        let session = AWSRolesAnywhereSessions(keys: keys, http: http, now: now)
        var credentials = try await session.createSession(generation: generation,
            reason: "Verify this AWS enrollment", deadline: ContinuousClock.now.advanced(by: .seconds(60)))
        defer {
            credentials = AWSSessionCredentials(accessKeyId: "", secretAccessKey: "", sessionToken: "",
                expiration: credentials.expiration, roleArn: credentials.roleArn)
        }
        return credentials.roleArn == generation.profile.roleArn
    }

    private func control(method: String, suffix: String, body: Data,
                         profile: AWSProfile) async throws -> Data {
        guard var credentials = bootstrap else { throw AWSProviderFailure.unavailable }
        defer { credentials.clear() }
        let current = UInt64(now().timeIntervalSince1970)
        guard credentials.expiration > current + 30 else { throw AWSProviderFailure.expired }
        let id = anchorID(profile)
        let path = "/trustanchor/" + id + suffix
        let host = "rolesanywhere.\(profile.fields.region).amazonaws.com"
        guard let url = URL(string: "https://\(host)\(path)") else { throw AWSProviderFailure.invalidConfiguration }
        let stamp = AWSCanonicalRequest.timestamp(now())
        var headers = [("host", host), ("x-amz-date", stamp.full),
                       ("x-amz-security-token", credentials.sessionToken)]
        if !body.isEmpty { headers.append(("content-type", "application/json")) }
        let canonical = try AWSCanonicalRequest.canonical(method: method, path: path, headers: headers, body: body)
        let scope = "\(stamp.day)/\(profile.fields.region)/rolesanywhere/aws4_request"
        let stringToSign = "AWS4-HMAC-SHA256\n\(stamp.full)\n\(scope)\n\(AWSCanonicalRequest.hash(canonical.request))"
        func hmac(_ key: Data, _ value: String) -> Data {
            Data(HMAC<SHA256>.authenticationCode(for: Data(value.utf8), using: SymmetricKey(data: key)))
        }
        let day = hmac(Data(("AWS4" + credentials.secretAccessKey).utf8), stamp.day)
        let region = hmac(day, profile.fields.region)
        let service = hmac(region, "rolesanywhere")
        let signing = hmac(service, "aws4_request")
        let signature = AWSCanonicalRequest.hex(HMAC<SHA256>.authenticationCode(
            for: Data(stringToSign.utf8), using: SymmetricKey(data: signing)))
        let authorization = "AWS4-HMAC-SHA256 Credential=\(credentials.accessKeyId)/\(scope), SignedHeaders=\(canonical.names), Signature=\(signature)"
        var request = URLRequest(url: url)
        request.httpMethod = method; request.httpBody = body.isEmpty ? nil : body
        request.httpShouldHandleCookies = false
        request.setValue(stamp.full, forHTTPHeaderField: "X-Amz-Date")
        request.setValue(credentials.sessionToken, forHTTPHeaderField: "X-Amz-Security-Token")
        request.setValue(authorization, forHTTPHeaderField: "Authorization")
        if !body.isEmpty { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        return try await http.send(request, expectedStatus: 200,
            deadline: ContinuousClock.now.advanced(by: .seconds(30)))
    }

    private func anchorID(_ profile: AWSProfile) -> String {
        String(profile.fields.trustAnchorArn.split(separator: "/").last!)
    }
    private static func certificate(_ pem: String) -> Data? {
        let lines = pem.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard lines.count >= 3, lines.first == "-----BEGIN CERTIFICATE-----",
              lines.last == "" || lines.last == "-----END CERTIFICATE-----" else { return nil }
        var content = lines
        if content.last == "" { content.removeLast() }
        guard content.last == "-----END CERTIFICATE-----" else { return nil }
        content.removeFirst(); content.removeLast()
        guard !content.isEmpty, content.allSatisfy({ !$0.isEmpty && $0.count <= 64 &&
            $0.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=").contains($0) }
        }) else { return nil }
        let joined = content.joined()
        guard let data = Data(base64Encoded: joined), data.base64EncodedString() == joined else { return nil }
        return data
    }
}
