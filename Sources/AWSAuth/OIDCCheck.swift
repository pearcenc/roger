import CryptoKit
import Foundation
import RogerCore

/// The browser is supplied by the app. Provider material never enters RogerCore;
/// that dependency supplies only the generic bounded/duplicate-aware JSON parser.
public struct AWSOIDCCheck: Sendable {
    private let http: OIDCHTTP
    public init() { http = OIDCHTTP() }
    init(http: OIDCHTTP) { self.http = http }

    /// Runs exactly one registration/authorization/token exchange. The return value
    /// contains no identity, tokens or enrollment state. No AWS role/anchor API exists here.
    public func run(region: String, issuerURL: String, redirectURI: String,
                    browser: @Sendable (URL, Duration) async throws -> URL,
                    progress: @Sendable (AWSAuthorizationStage) async -> Void) async throws {
        var access = try await authorize(region: region, issuerURL: issuerURL, redirectURI: redirectURI,
                                         browser: browser, progress: progress)
        access.clear()
    }

    /// Enrollment consumes this value immediately to obtain the narrowly scoped
    /// bootstrap role. It is never persisted, logged or exposed by the public check.
    func authorize(region: String, issuerURL: String, redirectURI: String,
                   browser: @Sendable (URL, Duration) async throws -> URL,
                   progress: @Sendable (AWSAuthorizationStage) async -> Void) async throws -> OIDCAccess {
        let endpoints = try OIDCEndpoints(region: region, issuerURL: issuerURL)
        let deadline = ContinuousClock.now.advanced(by: .seconds(300))
        func remaining() throws -> Duration {
            try Task.checkCancellation()
            let duration = ContinuousClock.now.duration(to: deadline)
            guard duration > .zero else { throw AWSAuthorizationFailure.timedOut }
            return duration
        }
        let entropy = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            + SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        var attempt = try AuthorizationAttempt(redirectURI: redirectURI, entropy: entropy)
        let access: OIDCAccess
        do {
            await progress(.registering)
            let registrationBody = RegistrationRequest(issuerUrl: issuerURL, redirectUris: [attempt.redirectURI])
            var data = try await http.post(url: endpoints.registration, body: JSONEncoder().encode(registrationBody),
                                           remaining: remaining(), rejection: .registrationRejected)
            defer { data.resetBytes(in: 0..<data.count) }
            let registration: Registration
            do { registration = try decodeProvider(Registration.self, data: data, allowed: ["clientId", "clientSecret", "clientIdIssuedAt", "clientSecretExpiresAt", "authorizationEndpoint", "tokenEndpoint"]) }
            catch { throw AWSAuthorizationFailure.invalidResponse }
            try registration.validate(endpoints: endpoints)
            await progress(.authorizing)
            let url = try attempt.authorizationURL(endpoint: endpoints.authorization, clientID: registration.clientId)
            let callback = try await browser(url, remaining())
            _ = try remaining()
            let code = try attempt.consume(callback)
            await progress(.exchanging)
            let token = TokenRequest(clientId: registration.clientId, clientSecret: registration.clientSecret,
                                     code: code, codeVerifier: attempt.verifier, redirectUri: attempt.redirectURI)
            var body = try JSONEncoder().encode(token)
            defer { body.resetBytes(in: 0..<body.count) }
            var result = try await http.post(url: endpoints.token, body: body, remaining: remaining(), rejection: .tokenRejected)
            defer { result.resetBytes(in: 0..<result.count) }
            let response: TokenResponse
            do {
                // OAuth requires ignoring response extensions. Decode only the
                // fields we use; StrictJSON still rejects duplicates, malformed
                // nested extensions, invalid roots, trailing input and size excess.
                response = try StrictJSON.decode(TokenResponse.self, from: result)
            } catch let error as AWSAuthorizationFailure { throw error }
            catch { throw AWSAuthorizationFailure.malformedTokenResponse }
            guard let accessToken = response.accessToken, !accessToken.isEmpty, accessToken.utf8.count <= 32768 else {
                throw AWSAuthorizationFailure.invalidAccessToken
            }
            // OAuth token types are case insensitive (RFC 6749 section 5.1).
            guard response.tokenType?.lowercased() == "bearer" else { throw AWSAuthorizationFailure.unsupportedTokenType }
            guard let expires = response.expiresIn, (1...86400).contains(expires) else {
                throw AWSAuthorizationFailure.invalidTokenExpiration
            }
            _ = try remaining()
            access = OIDCAccess(token: accessToken,
                expiration: UInt64(Date().timeIntervalSince1970) + UInt64(expires))
            // Refresh and ID tokens are unused and discarded with the response.
        } catch is CancellationError { throw AWSAuthorizationFailure.cancelled }
        catch let error as AWSAuthorizationFailure { throw error }
        catch { throw AWSAuthorizationFailure.network }
        // The token/registration scope has ended before completion is reported.
        await progress(.complete)
        return access
    }
}

struct OIDCAccess: CustomStringConvertible, CustomDebugStringConvertible {
    var token: String
    let expiration: UInt64
    var description: String { "[OIDC material redacted]" }
    var debugDescription: String { description }
    mutating func clear() { token = "" }
}

struct OIDCEndpoints: Sendable {
    let registration: URL
    let authorization: String
    let token: URL
    init(region: String, issuerURL: String) throws {
        guard region.range(of: #"\A[a-z]{2,8}(-[a-z]{2,16}){1,3}-[1-9][0-9]?\z"#, options: .regularExpression) != nil,
              !region.hasPrefix("cn-"), !region.hasPrefix("us-gov-") else { throw AWSAuthorizationFailure.invalidRegion }
        guard issuerURL.range(of: #"\Ahttps://identitycenter\.amazonaws\.com/ssoins-[0-9a-f]{16}\z"#, options: .regularExpression) != nil else {
            throw AWSAuthorizationFailure.invalidIssuer
        }
        let origin = "https://oidc.\(region).amazonaws.com"
        registration = URL(string: origin + "/client/register")!
        authorization = origin + "/authorize"
        token = URL(string: origin + "/token")!
    }
}
private struct RegistrationRequest: Encodable {
    let clientName = "Roger iPhone SSO compatibility check"
    let clientType = "public"
    let grantTypes = ["authorization_code"]
    let scopes = ["sso:account:access"]
    let issuerUrl: String
    let redirectUris: [String]
}
private protocol OIDCSecret: CustomStringConvertible, CustomDebugStringConvertible {}
private extension OIDCSecret {
    var description: String { "[OIDC material redacted]" }
    var debugDescription: String { description }
}
private struct Registration: Decodable, OIDCSecret {
    let clientId: String
    let clientSecret: String
    let clientIdIssuedAt: UInt64
    let clientSecretExpiresAt: UInt64
    let authorizationEndpoint: String?
    let tokenEndpoint: String?
    func validate(endpoints: OIDCEndpoints) throws {
        guard authorizationEndpoint.map({ $0 == endpoints.authorization }) ?? true,
              tokenEndpoint.map({ $0 == endpoints.token.absoluteString }) ?? true else {
            throw AWSAuthorizationFailure.endpointRejected
        }
        let now = UInt64(Date().timeIntervalSince1970)
        guard !clientId.isEmpty, clientId.utf8.count <= 4096, !clientSecret.isEmpty, clientSecret.utf8.count <= 16384,
              clientIdIssuedAt <= now + 90, clientSecretExpiresAt > now + 300 else { throw AWSAuthorizationFailure.invalidResponse }
    }
}
private struct TokenRequest: Encodable, OIDCSecret {
    let clientId: String
    let clientSecret: String
    let code: String
    let codeVerifier: String
    let redirectUri: String
    let grantType = "authorization_code"
}
private struct TokenResponse: Decodable, OIDCSecret {
    let accessToken: String?
    let tokenType: String?
    let expiresIn: Int?
    enum CodingKeys: String, CodingKey {
        case accessToken, tokenType, expiresIn, error, error_description, error_uri
    }
    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        // A mixed success/error body is contradictory, not an OAuth extension.
        guard !fields.contains(.error), !fields.contains(.error_description), !fields.contains(.error_uri)
        else { throw AWSAuthorizationFailure.malformedTokenResponse }
        accessToken = try fields.decodeIfPresent(String.self, forKey: .accessToken)
        tokenType = try fields.decodeIfPresent(String.self, forKey: .tokenType)
        expiresIn = try fields.decodeIfPresent(Int.self, forKey: .expiresIn)
        // Refresh/ID tokens and other extensions are never materialized as fields.
    }
}

/// Strict object parsing rejects duplicate/mixed provider responses without ever
/// reflecting JSON or decoder errors into the fixed public failure categories.
private func decodeProvider<T: Decodable>(_ type: T.Type, data: Data, allowed: Set<String>) throws -> T {
    let value = try StrictJSON.decode(type, from: data)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          Set(object.keys).isSubset(of: allowed) else { throw AWSAuthorizationFailure.invalidResponse }
    return value
}
