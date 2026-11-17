import Foundation
import Synchronization
import Testing
@testable import AWSAuth

// Each scenario uses a distinct synthetic region, so concurrent tests never
// share mutable protocol handlers. Only synthetic bodies are retained for assertions.
private final class OIDCProtocol: URLProtocol, @unchecked Sendable {
    static let seen = Mutex<[String: [Data]]>([:])
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let host = request.url!.host!, path = request.url!.path
        var data = request.httpBody ?? Data()
        if let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 4096)
            while true {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }; data.append(contentsOf: buffer.prefix(count))
            }
        }
        Self.seen.withLock { $0[host, default: []].append(data) }
        #expect(request.httpMethod == "POST" && request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        let region = host.split(separator: ".")[1]
        if region == "us-timeout-1" || region == "us-network-1" {
            client?.urlProtocol(self, didFailWithError: URLError(region == "us-timeout-1" ? .timedOut : .notConnectedToInternet))
            return
        }
        var status = 200
        var body: Data
        if path == "/client/register" {
            let now = UInt64(Date().timeIntervalSince1970)
            var object: [String: Any] = ["clientId":"synthetic-client", "clientSecret":"synthetic-client-secret",
                "clientIdIssuedAt":now, "clientSecretExpiresAt":now+3600,
                "authorizationEndpoint":"https://\(host)/authorize", "tokenEndpoint":"https://\(host)/token"]
            if region == "us-endpoint-1" { object["tokenEndpoint"] = "https://evil.example/token" }
            if region == "us-rejected-1" { status = 400; object = ["error":"invalid_redirect_uri", "error_description":"NEVER EXPOSE THIS"] }
            if region == "us-no-endpoints-1" { object.removeValue(forKey: "authorizationEndpoint"); object.removeValue(forKey: "tokenEndpoint") }
            if region == "us-extra-1" { object["recipientKey"] = "mixed" }
            body = try! JSONSerialization.data(withJSONObject: object)
            if region == "us-duplicate-1" { body = Data(("{\"clientId\":\"other\"," + String(decoding: body.dropFirst(), as: UTF8.self)).utf8) }
        } else {
            #expect(path == "/token")
            var object: [String: Any] = ["accessToken":"synthetic-access", "tokenType":"Bearer", "expiresIn":3600,
                                       "refreshToken":"synthetic-refresh", "idToken":"synthetic-id"]
            if region == "us-token-1" { status = 400; object = ["error":"invalid_grant", "error_description":"NEVER EXPOSE THIS"] }
            if region == "us-malformed-1" { object["expiresIn"] = -1 }
            if region == "us-token-extra-1" || region == "us-token-extra-missing-1" {
                object["unrecognized"] = ["endpoint":"https://evil.example", "nested":["NEVER EXPOSE THIS"]]
            }
            if region == "us-token-extra-missing-1" { object.removeValue(forKey: "accessToken") }
            if region == "us-token-mixed-1" { object["error"] = "server_error" }
            if region == "us-token-shape-1" { object["expiresIn"] = "NEVER EXPOSE THIS" }
            if region == "us-token-empty-1" { object["accessToken"] = "" }
            if region == "us-token-type-1" { object["tokenType"] = "unsupported" }
            if region == "us-token-lower-1" { object["tokenType"] = "bearer" }
            body = try! JSONSerialization.data(withJSONObject: object)
            if region == "us-token-ext-duplicate-1" {
                body = Data(("{\"extension\":1,\"extension\":2," + String(decoding: body.dropFirst(), as: UTF8.self)).utf8)
            }
            if region == "us-large-1" { body = Data(repeating: 32, count: 65537) }
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
}
private actor Stages {
    var values: [AWSAuthorizationStage] = []
    func append(_ value: AWSAuthorizationStage) { values.append(value) }
}
private let issuer = "https://identitycenter.amazonaws.com/ssoins-0123456789abcdef"
private let redirectURI = "http://127.0.0.1:49173/oauth/callback"
private func browser(_ url: URL, _ duration: Duration) async throws -> URL {
    #expect(duration > .zero && duration <= .seconds(300))
    let items = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
    let state = try #require(items.first { $0.name == "state" }?.value)
    let redirect = try #require(items.first { $0.name == "redirect_uri" }?.value)
    return try #require(URL(string: redirect + "?code=synthetic-code&state=" + state))
}
@Test func awsAuthorizationCheckRegistrationAndTokenBinding() async throws {
    let stages = Stages()
    let check = AWSOIDCCheck(http: .init(protocolClasses: [OIDCProtocol.self]))
    try await check.run(region: "us-success-1", issuerURL: issuer, redirectURI: redirectURI,
                        browser: browser, progress: { await stages.append($0) })
    #expect(await stages.values == [.registering, .authorizing, .exchanging, .complete])
    let bodies = OIDCProtocol.seen.withLock { $0["oidc.us-success-1.amazonaws.com"] ?? [] }
    #expect(bodies.count == 2)
    let registration = try #require(JSONSerialization.jsonObject(with: bodies[0]) as? [String: Any])
    #expect(registration["clientType"] as? String == "public")
    #expect(registration["scopes"] as? [String] == ["sso:account:access"])
    #expect(registration["grantTypes"] as? [String] == ["authorization_code"])
    #expect(registration["issuerUrl"] as? String == issuer)
    let token = try #require(JSONSerialization.jsonObject(with: bodies[1]) as? [String: Any])
    #expect(Set(token.keys) == ["clientId", "clientSecret", "code", "codeVerifier", "redirectUri", "grantType"])
    #expect(token["grantType"] as? String == "authorization_code")
    #expect(token["code"] as? String == "synthetic-code")
    #expect(token["redirectUri"] as? String == redirectURI)
    #expect((token["codeVerifier"] as? String)?.count == 43)
}
@Test func awsAuthorizationStageFailuresDoNotContinueOrExposeProviderText() async throws {
    let cases: [(String, AWSAuthorizationFailure, Int)] = [
        ("us-rejected-1", .registrationRejected, 1), ("us-endpoint-1", .endpointRejected, 1),
        ("us-extra-1", .invalidResponse, 1), ("us-duplicate-1", .invalidResponse, 1),
        ("us-timeout-1", .timedOut, 1), ("us-network-1", .network, 1),
        ("us-token-1", .tokenRejected, 2), ("us-malformed-1", .invalidTokenExpiration, 2),
        ("us-token-shape-1", .malformedTokenResponse, 2),
        ("us-token-ext-duplicate-1", .malformedTokenResponse, 2), ("us-token-mixed-1", .malformedTokenResponse, 2),
        ("us-token-extra-missing-1", .invalidAccessToken, 2), ("us-token-empty-1", .invalidAccessToken, 2), ("us-token-type-1", .unsupportedTokenType, 2), ("us-large-1", .invalidResponse, 2),
    ]
    for (region, failure, count) in cases {
        let stages = Stages()
        let check = AWSOIDCCheck(http: .init(protocolClasses: [OIDCProtocol.self]))
        await #expect(throws: failure) {
            try await check.run(region: region, issuerURL: issuer, redirectURI: redirectURI,
                                browser: browser, progress: { await stages.append($0) })
        }
        #expect(await !stages.values.contains(.complete))
        #expect(OIDCProtocol.seen.withLock { $0["oidc.\(region).amazonaws.com"]?.count } == count)
        #expect(!String(describing: failure).contains("NEVER EXPOSE"))
    }
}
@Test func awsAuthorizationWrongStateAndCancellationNeverExchangeCode() async throws {
    for region in ["us-cancelled-1", "us-state-1"] {
        let check = AWSOIDCCheck(http: .init(protocolClasses: [OIDCProtocol.self]))
        await #expect(throws: region == "us-cancelled-1" ? AWSAuthorizationFailure.cancelled : .invalidCallback) {
            try await check.run(region: region, issuerURL: issuer, redirectURI: redirectURI,
                browser: { _, _ in
                    if region == "us-cancelled-1" { throw CancellationError() }
                    return URL(string: redirectURI + "?code=synthetic&state=wrong")!
                }, progress: { _ in })
        }
        #expect(OIDCProtocol.seen.withLock { $0["oidc.\(region).amazonaws.com"]?.count } == 1)
    }
}

@Test func awsAuthorizationHTTPRejectsExpiredDeadlineAndRedirect() async throws {
    let http = OIDCHTTP(protocolClasses: [OIDCProtocol.self])
    await #expect(throws: AWSAuthorizationFailure.timedOut) {
        try await http.post(url: #require(URL(string: "https://oidc.us-expired-1.amazonaws.com/client/register")),
                            body: Data(), remaining: .zero, rejection: .registrationRejected)
    }
    #expect(OIDCProtocol.seen.withLock { $0["oidc.us-expired-1.amazonaws.com"] } == nil)
    let request = try URLRequest(url: #require(URL(string: "https://oidc.us-east-2.amazonaws.com/token")))
    let response = try #require(HTTPURLResponse(url: request.url!, statusCode: 307, httpVersion: "HTTP/1.1", headerFields: [:]))
    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }
    let delegate = OIDCNoRedirects()
    try delegate.urlSession(session, task: session.dataTask(with: request), willPerformHTTPRedirection: response,
                        newRequest: URLRequest(url: #require(URL(string: "https://evil.example/token")))) { redirected in
        #expect(redirected == nil)
    }
}

@Test func awsAuthorizationUsesFixedEndpointsWhenRegistrationOmitsOptionalFields() async throws {
    let check = AWSOIDCCheck(http: .init(protocolClasses: [OIDCProtocol.self]))
    try await check.run(region: "us-no-endpoints-1", issuerURL: issuer, redirectURI: redirectURI,
                        browser: browser, progress: { _ in })
    #expect(OIDCProtocol.seen.withLock { $0["oidc.us-no-endpoints-1.amazonaws.com"]?.count } == 2)
}

@Test func awsAuthorizationAcceptsCaseInsensitiveBearerType() async throws {
    let check = AWSOIDCCheck(http: .init(protocolClasses: [OIDCProtocol.self]))
    try await check.run(region: "us-token-lower-1", issuerURL: issuer, redirectURI: redirectURI,
                        browser: browser, progress: { _ in })
}

@Test func awsAuthorizationIgnoresTokenExtensionsWithoutChangingRequestsOrPolicy() async throws {
    let stages = Stages()
    let check = AWSOIDCCheck(http: .init(protocolClasses: [OIDCProtocol.self]))
    try await check.run(region: "us-token-extra-1", issuerURL: issuer, redirectURI: redirectURI,
                        browser: browser, progress: { await stages.append($0) })
    #expect(await stages.values == [.registering, .authorizing, .exchanging, .complete])
    let bodies = OIDCProtocol.seen.withLock { $0["oidc.us-token-extra-1.amazonaws.com"] ?? [] }
    #expect(bodies.count == 2)
    let registration = try #require(JSONSerialization.jsonObject(with: bodies[0]) as? [String: Any])
    #expect(registration["scopes"] as? [String] == ["sso:account:access"])
    let token = try #require(JSONSerialization.jsonObject(with: bodies[1]) as? [String: Any])
    #expect(Set(token.keys) == ["clientId", "clientSecret", "code", "codeVerifier", "redirectUri", "grantType"])
}
