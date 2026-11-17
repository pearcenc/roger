import Foundation

/// Each check exchanges JSON only with its locally derived regional endpoints.
/// URLSession owns TLS; redirects, cookies, caches and credential storage are off.
struct OIDCHTTP: Sendable {
    var protocolClasses: [AnyClass]? // Synthetic tests only; not a runtime option.
    func post(url: URL, body: Data, remaining: Duration, rejection: AWSAuthorizationFailure) async throws -> Data {
        try Task.checkCancellation()
        guard remaining > .zero else { throw AWSAuthorizationFailure.timedOut }
        let parts = remaining.components
        let seconds = min(30, Double(parts.seconds) + Double(parts.attoseconds) / 1e18)
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil; config.httpCookieStorage = nil; config.urlCredentialStorage = nil
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = seconds; config.timeoutIntervalForResource = seconds
        config.protocolClasses = protocolClasses
        let session = URLSession(configuration: config, delegate: OIDCNoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"; request.httpBody = body; request.httpShouldHandleCookies = false
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let response = response as? HTTPURLResponse else { throw AWSAuthorizationFailure.invalidResponse }
            guard response.statusCode == 200 else { throw rejection }
            guard response.expectedContentLength <= 65536 else { throw AWSAuthorizationFailure.invalidResponse }
            var data = Data()
            for try await byte in bytes {
                guard data.count < 65536 else { throw AWSAuthorizationFailure.invalidResponse }
                data.append(byte)
            }
            try Task.checkCancellation()
            return data
        } catch is CancellationError { throw AWSAuthorizationFailure.cancelled }
        catch let error as AWSAuthorizationFailure { throw error }
        catch let error as URLError where error.code == .timedOut { throw AWSAuthorizationFailure.timedOut }
        catch let error as URLError where error.code == .cancelled { throw AWSAuthorizationFailure.cancelled }
        catch { throw AWSAuthorizationFailure.network }
    }
}
final class OIDCNoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
