import Foundation

/// Synchronous bridge for the Wasm HTTP import. Each exchange has an isolated,
/// ephemeral session and uses the enclosing read's monotonic deadline.
struct CoreHTTP {
    static let maxResponseBytes = 50 * 1024 * 1024
    var responseLimit = Self.maxResponseBytes
    var protocolClasses: [AnyClass]? // Internal test seam; production uses URLSession's transport.

    static func request(descriptor: Data, body: Data?) throws -> URLRequest {
        guard descriptor.count <= 1024 * 1024,
              let object = try? JSONSerialization.jsonObject(with: descriptor) as? [String: Any] else {
            throw CoreError.malformed
        }
        var fields: [String: Any] = [:]
        for (key, value) in object {
            let key = key.lowercased()
            guard fields[key] == nil else { throw CoreError.malformed }
            fields[key] = value
        }
        guard let text = fields["url"] as? String,
              let components = URLComponents(string: text),
              components.scheme?.lowercased() == "https",
              components.user == nil, components.password == nil, components.fragment == nil,
              components.port == nil || components.port == 443,
              let host = components.host?.lowercased(),
              [".1password.com", ".1password.ca", ".1password.eu"].contains(where: host.hasSuffix),
              let url = components.url else { throw CoreError.network }
        var request = URLRequest(url: url)
        if let method = fields["method"] {
            guard let method = method as? String,
                  ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].contains(method.uppercased()) else {
                throw CoreError.malformed
            }
            request.httpMethod = method.uppercased()
        }
        switch fields["headers"] {
        case nil, is NSNull: break
        case let headers as [String: Any]:
            var names = Set<String>()
            for (name, value) in headers {
                guard !name.isEmpty, name.utf8.allSatisfy({
                    (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
                        || Array("!#$%&'*+-.^_`|~".utf8).contains($0)
                }), let value = value as? String,
                !value.utf8.contains(where: { $0 < 32 && $0 != 9 || $0 == 127 }),
                names.insert(name.lowercased()).inserted,
                !["host", "cookie", "proxy-authorization"].contains(name.lowercased()) else {
                    throw CoreError.malformed
                }
                request.setValue(value, forHTTPHeaderField: name)
            }
        default: throw CoreError.malformed
        }
        request.httpBody = body
        request.httpShouldHandleCookies = false
        return request
    }

    func send(descriptor: Data, body: Data?, deadline: ContinuousClock.Instant) throws -> (Data, Int) {
        let request = try Self.request(descriptor: descriptor, body: body)
        let remaining = ContinuousClock.now.duration(to: deadline)
        guard remaining > .zero else { throw CoreError.timeout }
        let parts = remaining.components
        let seconds = Double(parts.seconds) + Double(parts.attoseconds) / 1e18
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = seconds
        configuration.timeoutIntervalForResource = seconds
        configuration.protocolClasses = protocolClasses
        let exchange = CoreHTTPExchange(limit: responseLimit)
        let session = URLSession(configuration: configuration, delegate: exchange, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let task = session.dataTask(with: request)
        task.resume()
        if exchange.done.wait(timeout: .now() + seconds) == .timedOut {
            task.cancel()
            throw CoreError.timeout
        }
        return try exchange.result()
    }
}

/// Delegate callbacks are serial; the lock also protects the waiting caller.
final class CoreHTTPExchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private let limit: Int
    private var data = Data()
    private var status = 0
    private var failure: CoreError?

    init(limit: Int) { self.limit = limit }

    func result() throws -> (Data, Int) {
        lock.lock(); defer { lock.unlock() }
        if let failure { throw failure }
        guard status != 0 else { throw CoreError.network }
        return (data, status)
    }

    private func fail(_ error: CoreError) {
        lock.lock(); defer { lock.unlock() }
        failure = failure ?? error
        data.removeAll(keepingCapacity: false)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        // Even a redirect to another allowed host is refused.
        fail(.network)
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let response = response as? HTTPURLResponse else {
            fail(.network); completionHandler(.cancel); return
        }
        guard response.expectedContentLength <= Int64(limit) else {
            fail(.outputLimit); completionHandler(.cancel); return
        }
        lock.lock(); status = response.statusCode; lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        lock.lock()
        let exceeded = chunk.count > limit - data.count
        if failure == nil && !exceeded { data.append(chunk) }
        lock.unlock()
        if exceeded { fail(.outputLimit); dataTask.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            fail((error as? URLError)?.code == .timedOut ? .timeout : .network)
        }
        done.signal()
    }
}
