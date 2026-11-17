import Foundation
import Network
import Testing
@testable import AWSAuth

@Test func awsLoopbackRejectsHostTargetBodyAndHeaderSubstitution() throws {
    let port: UInt16 = 49173
    let target = "/oauth/callback?code=synthetic&state=state"
    let valid = "GET \(target) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
    #expect(try LoopbackHTTPRequest.callback(Data(valid.utf8), port: port).absoluteString == "http://127.0.0.1:\(port)" + target)
    for text in [
        valid.replacingOccurrences(of: "GET ", with: "POST "),
        valid.replacingOccurrences(of: "127.0.0.1", with: "localhost"),
        valid.replacingOccurrences(of: "49173", with: "49174"),
        valid.replacingOccurrences(of: target, with: "https://evil.example" + target),
        valid.replacingOccurrences(of: "/oauth/callback?", with: "/other?"),
        valid.replacingOccurrences(of: "Host:", with: "Content-Length: 1\r\nHost:"),
        valid.replacingOccurrences(of: "Host:", with: "Transfer-Encoding: chunked\r\nHost:"),
        valid.replacingOccurrences(of: "Host:", with: "host: 127.0.0.1:49173\r\nHost:"),
        valid + "another request", valid.replacingOccurrences(of: "\r\n", with: "\n"),
    ] {
        #expect(throws: AWSAuthorizationFailure.invalidCallback) { try LoopbackHTTPRequest.callback(Data(text.utf8), port: port) }
    }
}

@Test func awsLoopbackActualListenerReceivesCallbackAndStops() async throws {
    let receiver = AWSLoopbackCallback()
    let redirect = try await receiver.start()
    let address = try #require(URLComponents(string: redirect))
    #expect(address.host == "127.0.0.1" && address.port != 0)
    let callback = try #require(URL(string: redirect + "?code=synthetic&state=synthetic"))
    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }
    async let response = session.data(from: callback)
    let received = try await receiver.receive()
    #expect(received == callback)
    let (body, result) = try await response
    #expect((result as? HTTPURLResponse)?.statusCode == 200)
    #expect(String(decoding: body, as: UTF8.self) == "Return to Roger.")
    #expect(!String(decoding: body, as: UTF8.self).contains("synthetic"))
    await receiver.cancel()
    // Reopening a finished callback receiver must fail rather than reuse its port/state.
    await #expect(throws: AWSAuthorizationFailure.invalidCallback) { try await receiver.start() }
}

@Test func awsLoopbackCancellationEndsPendingReceive() async throws {
    let receiver = AWSLoopbackCallback()
    _ = try await receiver.start()
    let waiting = Task { try await receiver.receive() }
    await receiver.cancel()
    await #expect(throws: AWSAuthorizationFailure.cancelled) { try await waiting.value }
}
