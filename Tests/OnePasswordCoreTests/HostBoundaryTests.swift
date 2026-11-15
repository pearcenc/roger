import Foundation
import Testing
@testable import OnePasswordCore

@Test func kernelRejectsFreedAndCrossBlockAccess() throws {
    let kernel = ExtismKernel(memoryLimit: 33)
    let first = try kernel.alloc(8)
    let second = try kernel.alloc(8)
    try kernel.storeU64(first, 0x0102_0304_0506_0708)
    #expect(try kernel.loadU8(first) == 8)
    #expect(try kernel.loadU64(first) == 0x0102_0304_0506_0708)
    #expect(throws: CoreError.malformed) { try kernel.loadU64(first + 1) }
    #expect(throws: CoreError.malformed) { try kernel.read(first, count: 9) }
    #expect(throws: CoreError.malformed) { try kernel.loadU8(UInt64.max) }
    #expect(throws: CoreError.malformed) { try kernel.loadU64(0) }
    kernel.free(first)
    #expect(kernel.length(first) == 0)
    #expect(throws: CoreError.malformed) { try kernel.loadU8(first) }
    #expect(try kernel.loadU64(second) == 0)
    #expect(throws: CoreError.outputLimit) { try kernel.alloc(UInt64.max) }
    kernel.reset(input: [1, 2, 3, 4, 5, 6, 7, 8])
    #expect(try kernel.inputLoadU64(0) == 0x0807_0605_0403_0201)
    #expect(throws: CoreError.malformed) { try kernel.inputLoadU64(1) }
    #expect(throws: CoreError.malformed) { try kernel.inputLoadU8(8) }
    #expect(throws: CoreError.malformed) { try kernel.loadU8(second) }
    let output = try kernel.write([9, 8, 7])
    kernel.setOutput(output, 3)
    #expect(try kernel.output() == [9, 8, 7])
    kernel.setError(output)
    #expect(kernel.hasError)
    kernel.reset(input: [])
    #expect(!kernel.hasError)
    #expect(try kernel.output().isEmpty)
}

private func descriptor(_ url: String, headers: [String: String] = [:]) throws -> Data {
    try JSONSerialization.data(withJSONObject: ["url": url, "method": "POST", "headers": headers])
}

@Test func coreHTTPRestrictsDestinationsAndHeaders() throws {
    for url in ["https://vault.1password.com/", "https://vault.1password.ca/", "https://vault.1password.eu/"] {
        let request = try CoreHTTP.request(descriptor: descriptor(url), body: Data([1]))
        #expect(request.httpMethod == "POST")
        #expect(request.httpBody == Data([1]))
    }
    for url in ["https://example.com/", "http://vault.1password.com/", "https://1password.com/",
                "https://evil1password.com/", "https://vault.1password.com.evil.net/",
                "https://vault.1password.com:8443/", "https://user:password@vault.1password.com/",
                "https://vault.1password.com/#secret", "file:///tmp/secret"] {
        #expect(throws: CoreError.network) { try CoreHTTP.request(descriptor: descriptor(url), body: nil) }
    }
    for headers in [["Host": "evil.net"], ["Cookie": "secret"], ["X-Test": "secret\r\nInjected: yes"],
                    ["Bad Header": "secret"], ["Authorization": "a", "authorization": "b"]] {
        #expect(throws: CoreError.malformed) {
            try CoreHTTP.request(descriptor: descriptor("https://vault.1password.com/", headers: headers), body: nil)
        }
    }
    #expect(throws: CoreError.malformed) {
        try CoreHTTP.request(descriptor: Data(#"{"url":"https://vault.1password.com","URL":"https://evil.net"}"#.utf8), body: nil)
    }
}

/// Isolated, credential-free responses. A URL path selects the behavior so tests
/// can run concurrently without shared mutable protocol state.
private final class CoreHTTPProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let path = request.url!.path
        if path == "/hang" { return }
        let headers = path == "/declared-large" ? ["Content-Length": "100"] : [:]
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(repeating: 42, count: path == "/chunk-large" ? 17 : 16))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@Test func coreHTTPBoundsStreamingResponsesAndTime() throws {
    let http = CoreHTTP(responseLimit: 16, protocolClasses: [CoreHTTPProtocol.self])
    let (body, status) = try http.send(descriptor: descriptor("https://vault.1password.com/ok"), body: nil,
                                       deadline: .now.advanced(by: .seconds(2)))
    #expect(body.count == 16)
    #expect(status == 200)
    for path in ["declared-large", "chunk-large"] {
        #expect(throws: CoreError.outputLimit) {
            try http.send(descriptor: descriptor("https://vault.1password.com/\(path)"), body: nil,
                          deadline: .now.advanced(by: .seconds(2)))
        }
    }
    #expect(throws: CoreError.timeout) {
        try http.send(descriptor: descriptor("https://vault.1password.com/hang"), body: nil,
                      deadline: .now.advanced(by: .milliseconds(20)))
    }
    #expect(throws: CoreError.timeout) {
        try http.send(descriptor: descriptor("https://vault.1password.com/ok"), body: nil,
                      deadline: .now.advanced(by: .seconds(-1)))
    }
}

@Test func coreHTTPRefusesRedirectsWithoutExposingProviderText() throws {
    let exchange = CoreHTTPExchange(limit: 16)
    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }
    let request = URLRequest(url: URL(string: "https://other.1password.com/secret")!)
    let response = HTTPURLResponse(url: request.url!, statusCode: 302, httpVersion: nil, headerFields: nil)!
    exchange.urlSession(session, task: session.dataTask(with: request), willPerformHTTPRedirection: response,
                        newRequest: request) { redirected in #expect(redirected == nil) }
    #expect(throws: CoreError.network) { try exchange.result() }
    #expect(String(describing: CoreError.network) == "network")
}
