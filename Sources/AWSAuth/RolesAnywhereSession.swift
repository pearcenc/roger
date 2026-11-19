import CryptoKit
import Foundation
import RogerCore

public enum AWSProviderFailure: Error, Sendable, Equatable {
    case invalidConfiguration, invalidResponse, rejected(status: Int), expired, unavailable
}

/// Temporary AWS credentials returned only to the phone approval pipeline. The
/// type deliberately redacts diagnostics and has no Codable conformance.
public struct AWSSessionCredentials: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let accessKeyId: String
    public let secretAccessKey: String
    public let sessionToken: String
    public let expiration: UInt64
    public let roleArn: String
    public var description: String { "[AWS session credentials redacted]" }
    public var debugDescription: String { description }

    init(accessKeyId: String, secretAccessKey: String, sessionToken: String,
         expiration: UInt64, roleArn: String) {
        self.accessKeyId = accessKeyId; self.secretAccessKey = secretAccessKey
        self.sessionToken = sessionToken; self.expiration = expiration; self.roleArn = roleArn
    }
}

struct AWSProviderHTTP: Sendable {
    var protocolClasses: [AnyClass]?

    func send(_ request: URLRequest, expectedStatus: Int, deadline: ContinuousClock.Instant) async throws -> Data {
        try Task.checkCancellation()
        let remaining = ContinuousClock.now.duration(to: deadline)
        guard remaining > .zero else { throw AWSProviderFailure.expired }
        let parts = remaining.components
        let seconds = min(30, Double(parts.seconds) + Double(parts.attoseconds) / 1e18)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil; configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil; configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = seconds
        configuration.timeoutIntervalForResource = seconds
        configuration.protocolClasses = protocolClasses
        let session = URLSession(configuration: configuration, delegate: OIDCNoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            let (stream, response) = try await session.bytes(for: request)
            guard let response = response as? HTTPURLResponse else { throw AWSProviderFailure.invalidResponse }
            guard response.statusCode == expectedStatus else {
                let status = (100...599).contains(response.statusCode) ? response.statusCode : 0
                throw AWSProviderFailure.rejected(status: status)
            }
            guard response.expectedContentLength <= 65_536 else { throw AWSProviderFailure.invalidResponse }
            var data = Data()
            for try await byte in stream {
                guard data.count < 65_536 else { throw AWSProviderFailure.invalidResponse }
                data.append(byte)
            }
            try Task.checkCancellation()
            return data
        } catch is CancellationError { throw AWSProviderFailure.unavailable }
        catch let failure as AWSProviderFailure { throw failure }
        catch { throw AWSProviderFailure.unavailable }
    }
}

enum AWSCanonicalRequest {
    static func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
    static func hash(_ data: Data) -> String { hex(SHA256.hash(data: data)) }
    static func timestamp(_ date: Date) -> (full: String, day: String) {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        let full = formatter.string(from: date)
        return (full, String(full.prefix(8)))
    }
    static func canonical(method: String, path: String, query: String = "",
                          headers: [(String, String)], body: Data) throws -> (request: Data, names: String) {
        guard ["GET", "POST", "PATCH"].contains(method), path.first == "/", !path.contains("//"),
              headers.allSatisfy({ $0.0 == $0.0.lowercased() && !$0.0.contains("\n") && !$0.1.contains("\n") })
        else { throw AWSProviderFailure.invalidConfiguration }
        let ordered = headers.sorted { $0.0 < $1.0 }
        guard Set(ordered.map(\.0)).count == ordered.count else { throw AWSProviderFailure.invalidConfiguration }
        let names = ordered.map(\.0).joined(separator: ";")
        let values = ordered.map { $0.0 + ":" + $0.1.trimmingCharacters(in: .whitespaces) + "\n" }.joined()
        return (Data(([method, path, query, values, names, hash(body)]).joined(separator: "\n").utf8), names)
    }
}

/// Signs CreateSession using the generation's authentication key. The caller
/// supplies only a validated Roger certificate plan, never arbitrary X.509 data.
public struct AWSRolesAnywhereSessions: Sendable {
    private let keys: any AWSGenerationKeys
    private let http: AWSProviderHTTP
    private let now: @Sendable () -> Date

    public init(keys: any AWSGenerationKeys) {
        self.keys = keys; http = AWSProviderHTTP(); now = Date.init
    }
    init(keys: any AWSGenerationKeys, http: AWSProviderHTTP,
         now: @escaping @Sendable () -> Date) {
        self.keys = keys; self.http = http; self.now = now
    }

    public func verifyAuthentication(generation: AWSLocalGeneration) async throws -> Bool {
        var credentials = try await createSession(generation: generation,
            reason: "Verify this AWS enrollment", deadline: ContinuousClock.now.advanced(by: .seconds(60)))
        defer {
            credentials = AWSSessionCredentials(accessKeyId: "", secretAccessKey: "", sessionToken: "",
                expiration: credentials.expiration, roleArn: credentials.roleArn)
        }
        return credentials.roleArn == generation.profile.roleArn
    }

    public func createSession(generation: AWSLocalGeneration, reason: String,
                              deadline: ContinuousClock.Instant) async throws -> AWSSessionCredentials {
        let timestamp = now()
        let seconds = timestamp.timeIntervalSince1970
        guard seconds >= 0, seconds < 253_402_300_800 else { throw AWSProviderFailure.invalidConfiguration }
        let nowSeconds = UInt64(seconds)
        let usable = generation.state == .enrolled && generation.enrollment?.phase == .usable
        let enrollmentVerification = generation.state == .enrolling && generation.enrollment?.phase == .verifyingAuthentication
        guard usable || enrollmentVerification, let plan = generation.plan,
              plan.leafNotBefore <= nowSeconds, nowSeconds < plan.leafNotAfter,
              let certificate = generation.leafCertificate,
              reason.utf8.count <= 256,
              !reason.unicodeScalars.contains(where: {
                  ($0.value < 32 || $0.value == 127) || $0.value == 0x2028 || $0.value == 0x2029
              })
        else { throw AWSProviderFailure.invalidConfiguration }
        let profile = try AWSProfile(generation.profile)
        try plan.validateCertificate(certificate, ca: false)
        let endpoint = "https://rolesanywhere.\(profile.fields.region).amazonaws.com"
        guard let url = URL(string: endpoint + "/sessions"), url.host == "rolesanywhere.\(profile.fields.region).amazonaws.com"
        else { throw AWSProviderFailure.invalidConfiguration }
        struct Body: Encodable {
            let durationSeconds: UInt32
            let profileArn: String
            let roleArn: String
            let trustAnchorArn: String
        }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let body = try encoder.encode(Body(durationSeconds: profile.fields.duration,
            profileArn: profile.fields.profileArn, roleArn: profile.fields.roleArn,
            trustAnchorArn: profile.fields.trustAnchorArn))
        let stamp = AWSCanonicalRequest.timestamp(timestamp)
        let certificateText = certificate.base64EncodedString()
        let headers = [("content-type", "application/json"), ("host", url.host!),
                       ("x-amz-date", stamp.full), ("x-amz-x509", certificateText)]
        let canonical = try AWSCanonicalRequest.canonical(method: "POST", path: "/sessions", headers: headers, body: body)
        let scope = "\(stamp.day)/\(profile.fields.region)/rolesanywhere/aws4_request"
        let algorithm = "AWS4-X509-ECDSA-SHA256"
        let stringToSign = Data("\(algorithm)\n\(stamp.full)\n\(scope)\n\(AWSCanonicalRequest.hash(canonical.request))".utf8)
        let signature = try await keys.sign(generation: generation.id, purpose: .authentication,
                                            message: stringToSign)
        _ = try P256Signature(der: signature)
        let serial = try Self.decimal(plan.leafSerial)
        let authorization = "\(algorithm) Credential=\(serial)/\(scope), SignedHeaders=\(canonical.names), Signature=\(AWSCanonicalRequest.hex(signature))"
        var request = URLRequest(url: url)
        request.httpMethod = "POST"; request.httpBody = body; request.httpShouldHandleCookies = false
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(stamp.full, forHTTPHeaderField: "X-Amz-Date")
        request.setValue(certificateText, forHTTPHeaderField: "X-Amz-X509")
        request.setValue(authorization, forHTTPHeaderField: "Authorization")
        var data = try await http.send(request, expectedStatus: 201, deadline: deadline)
        defer { data.resetBytes(in: 0..<data.count) }
        return try Self.credentials(data, profile: profile, now: UInt64(now().timeIntervalSince1970))
    }

    static func decimal(_ magnitude: Data) throws -> String {
        guard !magnitude.isEmpty, magnitude.first != 0, magnitude.count <= 20 else {
            throw AWSProviderFailure.invalidConfiguration
        }
        var digits = [0]
        for byte in magnitude {
            var carry = Int(byte)
            for index in digits.indices {
                let value = digits[index] * 256 + carry
                digits[index] = value % 10; carry = value / 10
            }
            while carry > 0 { digits.append(carry % 10); carry /= 10 }
        }
        return digits.reversed().map(String.init).joined()
    }

    private static func credentials(_ data: Data, profile: AWSProfile, now: UInt64) throws -> AWSSessionCredentials {
        struct Response: Decodable {
            struct Set: Decodable {
                struct Credentials: Decodable {
                    let accessKeyId: String
                    let expiration: String
                    let secretAccessKey: String
                    let sessionToken: String
                }
                let credentials: Credentials
                let roleArn: String
            }
            let credentialSet: [Set]
            let subjectArn: String
        }
        let result: Response
        do { result = try StrictJSON.decode(Response.self, from: data) }
        catch { throw AWSProviderFailure.invalidResponse }
        guard result.credentialSet.count == 1, !result.subjectArn.isEmpty,
              result.subjectArn.utf8.count <= 2048 else { throw AWSProviderFailure.invalidResponse }
        let set = result.credentialSet[0], credentials = set.credentials
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let expirationDate = formatter.date(from: credentials.expiration)
            ?? ISO8601DateFormatter().date(from: credentials.expiration)
        guard set.roleArn == profile.fields.roleArn,
              (16...128).contains(credentials.accessKeyId.utf8.count),
              !credentials.secretAccessKey.isEmpty, credentials.secretAccessKey.utf8.count <= 4096,
              !credentials.sessionToken.isEmpty, credentials.sessionToken.utf8.count <= 16_384,
              let expirationDate,
              expirationDate.timeIntervalSince1970 > TimeInterval(now),
              expirationDate.timeIntervalSince1970 <= TimeInterval(now + UInt64(profile.fields.duration) + 90)
        else { throw AWSProviderFailure.invalidResponse }
        return AWSSessionCredentials(accessKeyId: credentials.accessKeyId,
            secretAccessKey: credentials.secretAccessKey, sessionToken: credentials.sessionToken,
            expiration: UInt64(expirationDate.timeIntervalSince1970), roleArn: set.roleArn)
    }
}
