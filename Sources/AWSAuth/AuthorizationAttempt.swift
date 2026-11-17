import CryptoKit
import Foundation

/// Fixed categories only. Provider descriptions, codes, URLs and bodies never escape.
public enum AWSAuthorizationFailure: String, Error, Sendable {
    case invalidIssuer, invalidRegion, invalidRedirect, invalidCallback
    case registrationRejected, tokenRejected, invalidResponse, endpointRejected
    case malformedTokenResponse, invalidAccessToken, unsupportedTokenType, invalidTokenExpiration
    case denied, cancelled, timedOut, network
}

/// An ephemeral compatibility check, never a persisted enrollment or MFA claim.
public enum AWSAuthorizationStage: String, Sendable {
    case registering, authorizing, exchanging, complete
}

/// Single-attempt PKCE and callback binding. This type cannot be serialized.
struct AuthorizationAttempt: CustomStringConvertible, CustomDebugStringConvertible {
    let redirectURI: String
    let state: String
    let verifier: String
    let challenge: String
    private(set) var consumed = false
    var description: String { "[OIDC attempt redacted]" }
    var debugDescription: String { description }

    init(redirectURI: String, entropy: Data) throws {
        guard let parts = URLComponents(string: redirectURI), let port = parts.port,
              (1...65535).contains(port),
              redirectURI == "http://127.0.0.1:\(port)/oauth/callback", entropy.count == 64 else {
            throw AWSAuthorizationFailure.invalidRedirect
        }
        self.redirectURI = redirectURI
        state = Self.base64url(entropy.prefix(32))
        verifier = Self.base64url(entropy.suffix(32))
        challenge = Self.base64url(Data(SHA256.hash(data: Data(verifier.utf8))))
    }
    static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    func authorizationURL(endpoint: String, clientID: String) throws -> URL {
        guard var url = URLComponents(string: endpoint), !clientID.isEmpty, clientID.utf8.count <= 4096 else {
            throw AWSAuthorizationFailure.invalidResponse
        }
        url.queryItems = [
            .init(name: "response_type", value: "code"), .init(name: "client_id", value: clientID),
            .init(name: "redirect_uri", value: redirectURI), .init(name: "state", value: state),
            .init(name: "code_challenge_method", value: "S256"), .init(name: "code_challenge", value: challenge),
            // AWS uses the plural 'scopes' authorization parameter (its CLI contract).
            .init(name: "scopes", value: "sso:account:access"),
        ]
        guard let result = url.url else { throw AWSAuthorizationFailure.invalidResponse }
        return result
    }
    mutating func consume(_ callback: URL) throws -> String {
        // Even a malformed callback ends this attempt. Never retry a code exchange.
        guard !consumed else { throw AWSAuthorizationFailure.invalidCallback }
        consumed = true
        guard callback.absoluteString.utf8.count <= 16384,
              let components = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              components.fragment == nil, let query = components.percentEncodedQuery,
              let separator = callback.absoluteString.firstIndex(of: "?"),
              String(callback.absoluteString[..<separator]) == redirectURI else {
            throw AWSAuthorizationFailure.invalidCallback
        }
        // OAuth parameters use form encoding. Reject duplicate/unknown names,
        // escaped aliases and malformed percent encoding before interpreting them.
        var parameters: [String: String] = [:]
        for pair in query.split(separator: "&", omittingEmptySubsequences: false) {
            let pieces = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pieces.count == 2 else { throw AWSAuthorizationFailure.invalidCallback }
            func decode(_ text: Substring) throws -> String {
                guard let value = String(text).replacingOccurrences(of: "+", with: " ").removingPercentEncoding,
                      !value.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) else {
                    throw AWSAuthorizationFailure.invalidCallback
                }
                return value
            }
            let name = try decode(pieces[0]), value = try decode(pieces[1])
            guard ["code", "state", "error", "error_description", "error_uri"].contains(name), parameters[name] == nil else {
                throw AWSAuthorizationFailure.invalidCallback
            }
            parameters[name] = value
        }
        guard parameters["state"] == state else { throw AWSAuthorizationFailure.invalidCallback }
        if parameters["error"] != nil {
            guard parameters["code"] == nil else { throw AWSAuthorizationFailure.invalidCallback }
            throw AWSAuthorizationFailure.denied
        }
        guard parameters["error_description"] == nil, parameters["error_uri"] == nil,
              let code = parameters["code"], !code.isEmpty, code.utf8.count <= 8192 else {
            throw AWSAuthorizationFailure.invalidCallback
        }
        return code
    }
}
