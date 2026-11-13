import Foundation
import Security
import WasmKit

public struct OnePasswordError: LocalizedError, Sendable {
    public let message: String
    public var errorDescription: String? { message }
    init(_ message: String) { self.message = message }
}

/// 1Password's SDK core (an Extism plugin built from Rust) running in WasmKit.
///
/// The module is the one embedded in the official Go SDK; this type plays the
/// role of that SDK's Extism host. Calls are synchronous and single-threaded,
/// and `http_request` blocks, so use `OnePasswordRunner` rather than calling
/// this from the main thread.
public final class OnePasswordCore {
    /// The Go SDK release the bundled core comes from (`internal/release/version-build`).
    public static let sdkVersion = "0040102"
    /// Hosts the Go SDK lets the core reach. Requests anywhere else trap.
    static let allowedDomains = ["1password.com", "1password.ca", "1password.eu"]

    public struct LoadTimings: Sendable {
        public let parse: Duration
        public let instantiate: Duration
    }

    private let kernel = ExtismKernel()
    private let http = BlockingHTTP()
    private var instance: Instance!
    public private(set) var loadTimings: LoadTimings!

    public init(wasm: [UInt8]) throws {
        let clock = ContinuousClock()
        let parseStart = clock.now
        let module = try parseWasm(bytes: wasm)
        let parsed = clock.now
        let store = Store(engine: Engine())
        instance = try module.instantiate(store: store, imports: imports(store))
        loadTimings = LoadTimings(parse: parsed - parseStart, instantiate: clock.now - parsed)
    }

    // MARK: SDK calls (JSON in, JSON out), mirroring onepassword-sdk-go/internal/core.go

    public struct ClientConfig: Encodable, Sendable {
        var serviceAccountToken: String
        var programmingLanguage = "Go"
        var sdkVersion = OnePasswordCore.sdkVersion
        var integrationName: String
        var integrationVersion: String
        var requestLibraryName = "URLSession"
        var requestLibraryVersion = "1"
        /// The core accepts only darwin, linux or windows ("ios" fails with "The OS name is invalid").
        var os = "darwin"
        var osVersion: String
        var architecture = "arm64"
        var account_name: String? = nil

        public init(token: String, integrationName: String, integrationVersion: String) {
            serviceAccountToken = token
            self.integrationName = integrationName
            self.integrationVersion = integrationVersion
            let v = ProcessInfo.processInfo.operatingSystemVersion
            osVersion = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: Key.self)
            try c.encode(serviceAccountToken, forKey: .serviceAccountToken)
            try c.encode(programmingLanguage, forKey: .programmingLanguage)
            try c.encode(sdkVersion, forKey: .sdkVersion)
            try c.encode(integrationName, forKey: .integrationName)
            try c.encode(integrationVersion, forKey: .integrationVersion)
            try c.encode(requestLibraryName, forKey: .requestLibraryName)
            try c.encode(requestLibraryVersion, forKey: .requestLibraryVersion)
            try c.encode(os, forKey: .os)
            try c.encode(osVersion, forKey: .osVersion)
            try c.encode(architecture, forKey: .architecture)
            try c.encode(account_name, forKey: .account_name) // explicit null, as Go sends
        }
        enum Key: String, CodingKey {
            case serviceAccountToken, programmingLanguage, sdkVersion, integrationName, integrationVersion
            case requestLibraryName, requestLibraryVersion, os, osVersion, architecture, account_name
        }
    }

    /// Signs in with a service account and returns the core's client ID.
    public func initClient(_ config: ClientConfig) throws -> UInt64 {
        let output = try call("init_client", JSONEncoder().encode(config))
        return try JSONDecoder().decode(UInt64.self, from: Data(output))
    }

    /// Resolves one `op://vault/item[/section]/field` reference.
    public func resolve(_ reference: String, client: UInt64) throws -> String {
        let invocation: [String: Any] = ["invocation": [
            "clientId": client,
            "parameters": ["name": "SecretsResolve", "parameters": ["secret_reference": reference]],
        ]]
        let output = try call("invoke", JSONSerialization.data(withJSONObject: invocation))
        return try JSONDecoder().decode(String.self, from: Data(output))
    }

    var trace: [String] { http.trace }
    func clearTrace() { http.trace = [] }
    var onTrace: ((String) -> Void)? { get { http.onTrace } set { http.onTrace = newValue } }

    public func release(client: UInt64) {
        _ = try? call("release_client", Data(String(client).utf8))
    }

    private func call(_ name: String, _ input: Data) throws -> [UInt8] {
        guard let function = instance.exports[function: name] else {
            throw OnePasswordError("1Password core has no export \(name)")
        }
        kernel.reset(input: Array(input))
        defer { kernel.reset(input: []) } // drop the token and secret bytes from host memory
        if name != "release_client" { http.log("core \(name)") }
        let results = try function([])
        let rc: UInt32 = if case .i32(let value) = results.first { value } else { 0 }
        if let message = try kernel.errorMessage(), !message.isEmpty {
            throw OnePasswordError(message)
        }
        guard rc == 0 else { throw OnePasswordError("1Password core \(name) returned \(rc)") }
        return try kernel.output()
    }

    // MARK: Imports

    private func imports(_ store: Store) -> Imports {
        let k = kernel
        var imports = Imports()
        func define(_ module: String, _ name: String, _ params: [ValueType], _ results: [ValueType],
                    _ body: @escaping ([Value]) throws -> [Value]) {
            imports.define(module: module, name: name,
                           Function(store: store, parameters: params, results: results) { _, args in try body(args) })
        }
        func u64(_ args: [Value], _ i: Int) -> UInt64 { if case .i64(let v) = args[i] { v } else { 0 } }
        func u32(_ args: [Value], _ i: Int) -> UInt32 { if case .i32(let v) = args[i] { v } else { 0 } }
        let env = "extism:host/env"

        define(env, "alloc", [.i64], [.i64]) { [.i64(try k.alloc(u64($0, 0)))] }
        define(env, "free", [.i64], []) { k.free(u64($0, 0)); return [] }
        define(env, "length", [.i64], [.i64]) { [.i64(k.length(u64($0, 0)))] }
        define(env, "length_unsafe", [.i64], [.i64]) { [.i64(k.length(u64($0, 0)))] }
        define(env, "load_u8", [.i64], [.i32]) { [.i32(UInt32(try k.loadU8(u64($0, 0))))] }
        define(env, "load_u64", [.i64], [.i64]) { [.i64(try k.loadU64(u64($0, 0)))] }
        define(env, "store_u8", [.i64, .i32], []) { try k.storeU8(u64($0, 0), UInt8(truncatingIfNeeded: u32($0, 1))); return [] }
        define(env, "store_u64", [.i64, .i64], []) { try k.storeU64(u64($0, 0), u64($0, 1)); return [] }
        define(env, "input_length", [], [.i64]) { _ in [.i64(UInt64(k.input.count))] }
        define(env, "input_load_u8", [.i64], [.i32]) { [.i32(UInt32(try k.inputLoadU8(u64($0, 0))))] }
        define(env, "input_load_u64", [.i64], [.i64]) { [.i64(try k.inputLoadU64(u64($0, 0)))] }
        define(env, "output_set", [.i64, .i64], []) { k.setOutput(u64($0, 0), u64($0, 1)); return [] }
        define(env, "error_set", [.i64], []) { k.setError(u64($0, 0)); return [] }

        let http = self.http
        define(env, "http_request", [.i64, .i64], [.i64]) { args in
            let request = try k.read(block: u64(args, 0)); k.free(u64(args, 0))
            var body: [UInt8]?
            if u64(args, 1) != 0 { body = try k.read(block: u64(args, 1)); k.free(u64(args, 1)) }
            let response = try http.send(request: request, body: body)
            return [.i64(try k.write(response))]
        }
        define(env, "http_status_code", [], [.i32]) { _ in [.i32(UInt32(bitPattern: Int32(http.lastStatus)))] }
        // Response headers are disabled in the Go SDK's Extism config, which returns 0 here.
        define(env, "http_headers", [], [.i64]) { _ in [.i64(0)] }

        define("op-extism-core", "random_fill_imported", [.i32], [.i64]) { args in
            var bytes = [UInt8](repeating: 0, count: Int(u32(args, 0)))
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
                throw OnePasswordError("SecRandomCopyBytes failed")
            }
            return [.i64(try k.write(bytes))]
        }
        let now: ([Value]) throws -> [Value] = { _ in
            [.i64(UInt64(bitPattern: Int64((Date().timeIntervalSince1970 * 1000).rounded(.down))))]
        }
        define("op-now", "unix_time_milliseconds_imported", [], [.i64], now)
        define("zxcvbn", "unix_time_milliseconds_imported", [], [.i64], now)
        define("op-time", "utc_offset_seconds", [], [.i64]) { _ in
            [.i64(UInt64(bitPattern: Int64(TimeZone.current.secondsFromGMT())))]
        }
        return imports
    }
}

/// Synchronous HTTPS for the core's `http_request`, limited to 1Password's hosts.
final class BlockingHTTP: @unchecked Sendable {
    private(set) var lastStatus = 0
    private let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        return URLSession(configuration: configuration)
    }()
    static let maxResponse = 50 * 1024 * 1024

    func send(request json: [UInt8], body: [UInt8]?) throws -> [UInt8] {
        lastStatus = 0
        // Extism's request is {"url", "method", "headers"}; Go decodes it case-insensitively.
        guard let object = try JSONSerialization.jsonObject(with: Data(json)) as? [String: Any] else {
            throw OnePasswordError("Invalid HTTP request from core")
        }
        let fields = Dictionary(object.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        guard let text = fields["url"] as? String, let url = URL(string: text), url.scheme == "https",
              let host = url.host?.lowercased(),
              OnePasswordCore.allowedDomains.contains(where: { host.hasSuffix("." + $0) }) else {
            throw OnePasswordError("HTTP request to a non-1Password host was blocked")
        }
        var request = URLRequest(url: url)
        request.httpMethod = ((fields["method"] as? String) ?? "GET").uppercased()
        var headers: [String: String] = [:]
        switch fields["headers"] {
        case nil, is NSNull: break
        case let map as [String: Any]:
            for (name, value) in map {
                guard let value = value as? String else { throw OnePasswordError("Non-string HTTP header \(name) from core") }
                headers[name] = value
            }
        default: throw OnePasswordError("Unexpected HTTP header format from core")
        }
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        if let body { request.httpBody = Data(body) }
        // Diagnostics only: no header values, query values or bodies of successful responses.
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let queryNames = components?.queryItems?.map(\.name).joined(separator: ",") ?? ""
        log("→ \(request.httpMethod!) \(host)\(url.path)\(queryNames.isEmpty ? "" : "?[\(queryNames)]")"
            + " headers=[\(headers.keys.sorted().joined(separator: ","))] body=\(body?.count ?? 0)B"
            + (url.absoluteString == text ? "" : " URL-REENCODED"))

        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var result: Result<(Data, HTTPURLResponse), Error> = .failure(OnePasswordError("No response"))
        session.dataTask(with: request) { data, response, error in
            if let error { result = .failure(error) }
            else if let response = response as? HTTPURLResponse { result = .success((data ?? Data(), response)) }
            done.signal()
        }.resume()
        done.wait()
        let data: Data, response: HTTPURLResponse
        do { (data, response) = try result.get() } catch {
            log("← transport error: \(error.localizedDescription)")
            throw error
        }
        guard data.count <= Self.maxResponse else { throw OnePasswordError("1Password response too large") }
        lastStatus = response.statusCode
        var line = "← \(response.statusCode) \(data.count)B \(response.value(forHTTPHeaderField: "Content-Type") ?? "")"
        if response.statusCode >= 400 { line += " " + String(decoding: data.prefix(400), as: UTF8.self) }
        log(line)
        return Array(data)
    }

    var trace: [String] = []
    var onTrace: ((String) -> Void)?
    func log(_ line: String) { trace.append(line); onTrace?(line) }
}

/// Runs the core on its own thread (with a large stack), one call at a time,
/// keeping one loaded instance for the life of the app.
public final class OnePasswordRunner: @unchecked Sendable {
    public static let shared = OnePasswordRunner()
    private let lock = NSLock()
    private var core: OnePasswordCore? // guarded by lock

    public struct Timings: Sendable {
        /// Set only on the call that loaded the module.
        public var readFile: Duration?
        public var load: OnePasswordCore.LoadTimings?
        public var signIn: Duration = .zero
        public var resolve: Duration = .zero
    }

    public init() {}

    /// Signs in with the token, resolves one reference, and releases the client.
    /// `traceURL`, if set, receives a request/response log without secrets.
    public func resolve(reference: String, token: String, wasmURL: URL, traceURL: URL? = nil,
                        integrationVersion: String = "0.1.0") async throws -> (value: String, timings: Timings) {
        try await Self.onCoreThread { [self] in
            lock.lock(); defer { lock.unlock() }
            let clock = ContinuousClock(), began = clock.now
            var timings = Timings()
            var file: FileHandle?
            if let traceURL {
                try? Data("Roger 1P trace \(Date())\nreference: \(reference)\n".utf8).write(to: traceURL, options: .atomic)
                file = try? FileHandle(forWritingTo: traceURL)
                _ = try? file?.seekToEnd()
            }
            func write(_ line: String) {
                let ms = (clock.now - began).components
                let elapsed = String(format: "%8.3fs", Double(ms.seconds) + Double(ms.attoseconds) / 1e18)
                try? file?.write(contentsOf: Data("\(elapsed) \(line)\n".utf8))
            }
            defer { core?.onTrace = nil; try? file?.close() }
            do {
                let result = try run()
                write("outcome: ok")
                return result
            } catch { write("outcome: \(error)"); throw error }

          func run() throws -> (value: String, timings: Timings) {
            if core == nil {
                write("loading core.wasm")
                let start = clock.now
                let bytes = try [UInt8](Data(contentsOf: wasmURL))
                timings.readFile = clock.now - start
                let loaded = try OnePasswordCore(wasm: bytes)
                timings.load = loaded.loadTimings
                core = loaded
            }
            let core = core!
            core.clearTrace()
            core.onTrace = { write($0) }
            var start = clock.now
            let client = try core.initClient(.init(token: token, integrationName: "Roger iOS spike",
                                                   integrationVersion: integrationVersion))
            defer { core.release(client: client) }
            timings.signIn = clock.now - start
            write("signed in")
            start = clock.now
            let value = try core.resolve(reference, client: client)
            timings.resolve = clock.now - start
            return (value, timings)
          }
        }
    }

    private static func onCoreThread<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            let thread = Thread { continuation.resume(with: Result { try body() }) }
            thread.stackSize = 16 * 1024 * 1024
            thread.qualityOfService = .userInitiated
            thread.start()
        }
    }
}
