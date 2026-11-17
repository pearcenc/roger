import Foundation
import Network

/// A short-lived, IPv4-loopback-only OAuth callback receiver. No Bonjour service,
/// wildcard bind, arbitrary endpoint or provider body is accepted or reflected.
public actor AWSLoopbackCallback {
    private var listener: NWListener?
    private var starting: CheckedContinuation<String, any Error>?
    private var waiting: CheckedContinuation<URL, any Error>?
    private var result: Result<URL, AWSAuthorizationFailure>?
    private var port: UInt16?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var buffers: [ObjectIdentifier: Data] = [:]
    private var timers: [ObjectIdentifier: Task<Void, Never>] = [:]
    private var lifetime: Task<Void, Never>?
    private let queue = DispatchQueue(label: "roger.aws-loopback")
    public init() {}

    public func start() async throws -> String {
        guard listener == nil, result == nil else { throw AWSAuthorizationFailure.invalidCallback }
        try Task.checkCancellation()
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        parameters.allowLocalEndpointReuse = false
        let listener: NWListener
        do { listener = try NWListener(using: parameters) }
        catch { throw AWSAuthorizationFailure.network }
        self.listener = listener
        listener.stateUpdateHandler = { [weak self] state in Task { await self?.changed(state) } }
        listener.newConnectionHandler = { [weak self] connection in Task { await self?.accept(connection) } }
        lifetime = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(300)) } catch { return }
            await self?.finish(.failure(.timedOut))
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                starting = continuation
                listener.start(queue: queue)
            }
        } onCancel: { Task { await self.cancel() } }
    }
    public func receive() async throws -> URL {
        try Task.checkCancellation()
        return try await withTaskCancellationHandler {
            if let result { return try result.get() }
            guard waiting == nil, listener != nil else { throw AWSAuthorizationFailure.invalidCallback }
            return try await withCheckedThrowingContinuation { waiting = $0 }
        } onCancel: { Task { await self.cancel() } }
    }
    public func cancel() { finish(.failure(.cancelled)) }
    private func changed(_ state: NWListener.State) {
        guard result == nil else { return }
        switch state {
        case .ready:
            guard let port = listener?.port?.rawValue, port != 0 else { finish(.failure(.network)); return }
            self.port = port
            starting?.resume(returning: "http://127.0.0.1:\(port)/oauth/callback"); starting = nil
        case .failed: finish(.failure(.network))
        case .cancelled: finish(.failure(.cancelled))
        default: break
        }
    }
    private func accept(_ connection: NWConnection) {
        guard result == nil, port != nil, connections.count < 4 else { connection.cancel(); return }
        let id = ObjectIdentifier(connection)
        connections[id] = connection; buffers[id] = Data()
        timers[id] = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
            await self?.close(id)
        }
        connection.start(queue: queue)
        read(connection, id: id)
    }
    private func read(_ connection: NWConnection, id: ObjectIdentifier) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16385) { [weak self] data, _, complete, error in
            Task { await self?.received(data, complete: complete, failed: error != nil, id: id) }
        }
    }
    private func received(_ data: Data?, complete: Bool, failed: Bool, id: ObjectIdentifier) {
        guard result == nil, let connection = connections[id], var buffer = buffers[id], let port else { return }
        if let data { buffer.append(data) }
        guard buffer.count <= 16384, !failed else { close(id); return }
        buffers[id] = buffer
        if buffer.range(of: Data("\r\n\r\n".utf8)) != nil {
            guard let callback = try? LoopbackHTTPRequest.callback(buffer, port: port) else { close(id); return }
            // Static response only; codes, state, headers and provider errors are never reflected.
            let body = "Return to Roger."
            let response = Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)".utf8)
            connection.send(content: response, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] _ in
                Task { await self?.finish(.success(callback)) }
            })
        } else if complete { close(id) }
        else { read(connection, id: id) }
    }
    private func close(_ id: ObjectIdentifier) {
        timers.removeValue(forKey: id)?.cancel()
        connections.removeValue(forKey: id)?.cancel()
        if var data = buffers.removeValue(forKey: id) { data.resetBytes(in: 0..<data.count) }
    }
    private func finish(_ value: Result<URL, AWSAuthorizationFailure>) {
        guard result == nil else { return }
        result = value
        lifetime?.cancel(); lifetime = nil
        listener?.cancel(); listener = nil
        for id in Array(connections.keys) { close(id) }
        starting?.resume(throwing: value.failure ?? AWSAuthorizationFailure.invalidCallback); starting = nil
        waiting?.resume(with: value.mapError { $0 as any Error }); waiting = nil
    }
}
private extension Result where Failure == AWSAuthorizationFailure {
    var failure: AWSAuthorizationFailure? { if case .failure(let error) = self { error } else { nil } }
}

/// Parse only one bounded GET with the exact loopback Host/target. Authentication
/// is still the caller's unpredictable state and PKCE, never the HTTP peer.
enum LoopbackHTTPRequest {
    static func callback(_ data: Data, port: UInt16) throws -> URL {
        guard data.count <= 16384, let text = String(data: data, encoding: .utf8),
              text.hasSuffix("\r\n\r\n") else { throw AWSAuthorizationFailure.invalidCallback }
        let lines = String(decoding: data.dropLast(4), as: UTF8.self).components(separatedBy: "\r\n")
        guard let first = lines.first else { throw AWSAuthorizationFailure.invalidCallback }
        let request = first.split(separator: " ", omittingEmptySubsequences: false)
        guard request.count == 3, request[0] == "GET", request[2] == "HTTP/1.1",
              request[1].hasPrefix("/oauth/callback?"), !request[1].contains("#"),
              !request[1].contains("\r"), !request[1].contains("\n") else { throw AWSAuthorizationFailure.invalidCallback }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":"), !line.hasPrefix(" "), !line.hasPrefix("\t") else {
                throw AWSAuthorizationFailure.invalidCallback
            }
            let name = String(line[..<colon]).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty, headers[name] == nil, !value.contains("\r"), !value.contains("\n") else {
                throw AWSAuthorizationFailure.invalidCallback
            }
            headers[name] = value
        }
        guard headers["host"] == "127.0.0.1:\(port)", headers["transfer-encoding"] == nil,
              headers["content-length"] == nil || headers["content-length"] == "0",
              let url = URL(string: "http://127.0.0.1:\(port)" + request[1]) else { throw AWSAuthorizationFailure.invalidCallback }
        return url
    }
}
