import CryptoKit
import Foundation
import Testing
@testable import AWSAuth

private let redirect = "http://127.0.0.1:49173/oauth/callback"
private func attempt() throws -> AuthorizationAttempt {
    try .init(redirectURI: redirect, entropy: Data(0..<64))
}
@Test func awsAuthorizationPKCEAndExactOneUseCallback() throws {
    var attempt = try attempt()
    #expect(attempt.verifier.count == 43 && attempt.state.count == 43)
    // Independently calculated Python hashlib/base64 vector for entropy bytes 0...63.
    #expect(attempt.challenge == "zwkx4Wi0nph1A8rxivb-JTtrPYKoEAjD6OHuZ8fI3FU")
    #expect(attempt.challenge == AuthorizationAttempt.base64url(Data(SHA256.hash(data: Data(attempt.verifier.utf8)))))
    let url = try attempt.authorizationURL(endpoint: "https://oidc.us-east-2.amazonaws.com/authorize", clientID: "synthetic-client")
    let query = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
    #expect(query.first { $0.name == "code_challenge_method" }?.value == "S256")
    #expect(query.first { $0.name == "scopes" }?.value == "sso:account:access")
    #expect(query.first { $0.name == "redirect_uri" }?.value == attempt.redirectURI)
    let callback = try #require(URL(string: attempt.redirectURI + "?code=a%2Bb%2Fc&state=" + attempt.state))
    #expect(try attempt.consume(callback) == "a+b/c")
    #expect(throws: AWSAuthorizationFailure.invalidCallback) { try attempt.consume(callback) }
    #expect(!String(reflecting: attempt).contains(attempt.verifier))
}
@Test func awsAuthorizationRejectsCallbackSubstitutionAndMixedResponses() throws {
    let original = try attempt()
    let query = "?code=synthetic&state=" + original.state
    let variants = [
        "com.other.app:/oauth/callback" + query,
        "http://localhost:49173/oauth/callback" + query,
        "http://127.0.0.1:49173/oauth/other" + query,
        "http://127.0.0.1:49173/oauth/callback/" + query,
        original.redirectURI + query + "#fragment",
        original.redirectURI + "?code=synthetic&state=wrong",
        original.redirectURI + query + "&state=" + original.state,
        original.redirectURI + query + "&%73tate=" + original.state,
        original.redirectURI + query + "&code=other",
        original.redirectURI + query + "&error=access_denied",
        original.redirectURI + query + "&recipientKey=x",
        original.redirectURI + "?state=" + original.state,
        original.redirectURI + "?code=&state=" + original.state,
        original.redirectURI + "?code=%00&state=" + original.state,
        original.redirectURI + query + "&",
    ]
    for text in variants {
        var attempt = original
        let callback = try #require(URL(string: text))
        #expect(throws: AWSAuthorizationFailure.invalidCallback) { try attempt.consume(callback) }
        #expect(attempt.consumed)
    }
    var denial = original
    #expect(throws: AWSAuthorizationFailure.denied) {
        try denial.consume(#require(URL(string: original.redirectURI + "?error=access_denied&state=" + original.state)))
    }
}
@Test func awsAuthorizationRejectsIssuerRegionAndSchemeOverrides() throws {
    let issuer = "https://identitycenter.amazonaws.com/ssoins-0123456789abcdef"
    for value in ["https://example.awsapps.com/start", issuer + "/", issuer + "?x=1", issuer + "#x", "https://evil.example/ssoins-0123456789abcdef"] {
        #expect(throws: AWSAuthorizationFailure.invalidIssuer) { try OIDCEndpoints(region: "us-east-2", issuerURL: value) }
    }
    for region in ["cn-north-1", "us-gov-west-1", "us-east-2.evil.example", "US-EAST-2", ""] {
        #expect(throws: AWSAuthorizationFailure.invalidRegion) { try OIDCEndpoints(region: region, issuerURL: issuer) }
    }
    for value in ["http://localhost:49173/oauth/callback", "http://0.0.0.0:49173/oauth/callback", "http://127.0.0.1:0/oauth/callback", "http://127.0.0.1:49173/oauth/callback?x", ""] {
        #expect(throws: AWSAuthorizationFailure.invalidRedirect) {
            try AuthorizationAttempt(redirectURI: value, entropy: Data(repeating: 1, count: 64))
        }
    }
}
