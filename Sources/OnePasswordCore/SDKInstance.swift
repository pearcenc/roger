import CryptoKit
import Foundation
import Security
@_spi(Fuzzing) import WasmKit

/// Only SDK calls touch this object, on the dedicated worker thread.
final class SDKInstance: SDKSession {
    // Cold sign-in performs password/key derivation inside the interpreter.
    // The original shared 5B budget exhausted during real phone sign-in. Keep
    // every call finite, but isolate its larger allowance from ordinary reads.
    private static let signInFuel: UInt64 = 50_000_000_000
    private static let readFuel: UInt64 = 5_000_000_000
    private let kernel = ExtismKernel()
    private let state = SDKHostState()
    private let store: Store
    private var instance: Instance!
    private var clients = Set<UInt64>()
    private var unusable = false

    init(moduleURL: URL) throws {
        store = Store(engine: Engine(configuration: EngineConfiguration(fuelMetering: true, epochInterruption: true)))
        store.resourceLimiter = SDKMemoryLimiter()
        store.fuel = Fuel(remaining: Self.readFuel)
        do {
            guard moduleURL.isFileURL else { throw CoreError.malformed }
            let bytes = try Data(contentsOf: moduleURL)
            let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
            guard digest == OnePasswordCore.moduleSHA256 else { throw CoreError.malformed }
            let module = try parseWasm(bytes: Array(bytes))
            instance = try module.instantiate(store: store, imports: imports(store))
            for name in ["init_client", "invoke", "release_client"] {
                guard let function = instance.exports[function: name],
                      function.type.parameters.isEmpty, function.type.results == [.i32] else {
                    throw CoreError.malformed
                }
            }
        } catch let error as CoreError { throw error }
        catch { throw SDKFailure(stage: .module, reason: .runtime) }
    }

    func beginRead(deadline: ContinuousClock.Instant) throws {
        guard !unusable else { throw SDKFailure(stage: .read, reason: .unusable) }
        state.deadline = deadline
        state.cleaningUp = false
        state.lastStatus = 0
        store.fuel = Fuel(remaining: Self.readFuel)
        try state.checkDeadline()
    }

    func signIn(token: String) throws -> UInt64 {
        guard token.hasPrefix("ops_"), (20...8192).contains(token.utf8.count),
              !token.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }) else {
            throw CoreError.auth
        }
        // Keys and version-build match the pinned Go SDK's internal/core.go.
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let config: [String: Any] = [
            "serviceAccountToken": token, "programmingLanguage": "Go", "sdkVersion": "0040102",
            "integrationName": "Roger", "integrationVersion": Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development",
            "requestLibraryName": "URLSession", "requestLibraryVersion": "1",
            "os": "darwin", "osVersion": "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)",
            "architecture": "arm64", "account_name": NSNull(),
        ]
        store.fuel = Fuel(remaining: Self.signInFuel)
        let data = try call("init_client", JSONSerialization.data(withJSONObject: config))
        guard let client = try? JSONDecoder().decode(UInt64.self, from: data) else {
            unusable = true // A client may exist, but its identity is unknown.
            throw CoreError.malformed
        }
        guard clients.insert(client).inserted else { unusable = true; throw CoreError.malformed }
        return client
    }

    func invoke(_ read: SDKRead, client: UInt64) throws -> Data {
        guard clients.contains(client) else { throw CoreError.other }
        // A costly cold sign-in cannot consume the approved read's allowance;
        // a warm read also starts with exactly the same bounded budget.
        store.fuel = Fuel(remaining: Self.readFuel)
        return try call("invoke", read.invocation(client: client), read: read)
    }

    func release(client: UInt64) throws {
        // Cleanup must still happen after a read deadline. It cannot use HTTP,
        // and gets its own finite instruction budget.
        guard clients.contains(client) else { throw CoreError.other }
        state.cleaningUp = true
        defer { state.cleaningUp = false }
        store.fuel = Fuel(remaining: 1_000_000)
        _ = try call("release_client", JSONEncoder().encode(client))
        clients.remove(client)
    }

    private func call(_ name: String, _ input: Data, read: SDKRead? = nil) throws -> Data {
        let stage: SDKFailure.Stage = name == "init_client" ? .signIn : (name == "invoke" ? .read : .cleanup)
        state.lastStatus = 0 // Never classify using another export call's response.
        kernel.reset(input: Array(input))
        defer { kernel.reset(input: []) }
        var executing = false
        do {
            guard !unusable else { throw SDKFailure(stage: stage, reason: .unusable) }
            try state.checkDeadline()
            // Cleanup has its own short bound even after the approved read's
            // deadline. It cannot make HTTP requests or continue a partial read.
            let watchdog = try WasmDeadline(store: store, deadline: state.cleaningUp
                                            ? .now.advanced(by: .seconds(1)) : state.deadline)
            defer { watchdog.cancel() }
            guard let function = instance.exports[function: name] else { throw CoreError.malformed }
            executing = true
            let results = try function([])
            executing = false
            // Capture a successful sign-in's client ID even if its execution
            // crossed the deadline. The coordinator records the client so it
            // can be reused or invalidated; invoke still checks its deadline.
            if name != "init_client" { try state.checkDeadline() }
            guard results.count == 1, case .i32(let code) = results[0] else { throw CoreError.malformed }
            guard !kernel.hasError, code == 0 else {
                // The fixed init configuration leaves token decoding as the
                // pre-HTTP authentication failure. HTTP refusal/timeouts throw
                // from the import before reaching this branch.
                throw SDKProviderError.classify(stage: stage, httpStatus: state.lastStatus, read: read)
            }
            return Data(try kernel.output())
        } catch let error as CoreError {
            // An interrupted export may have partially mutated SDK state. A
            // normal provider timeout response or an expired call that never
            // started does not poison an otherwise usable interpreter.
            if error == .timeout && executing { unusable = true }
            throw error
        }
        catch let error as SDKFailure { throw error }
        catch {
            unusable = true
            // WasmKit's trap reason is package-private. Match only this fixed
            // runtime marker; never retain or expose the trap/backtrace text.
            let reason: SDKFailure.Reason
            if error is Trap {
                let marker = String(describing: error).split(separator: "\n").first
                if marker == "Trap: epoch deadline reached" { throw CoreError.timeout }
                reason = marker == "Trap: out of fuel" ? .fuel : .trap
            } else { reason = .runtime }
            throw SDKFailure(stage: stage, reason: reason, httpStatus: state.lastStatus)
        }
    }

    private func imports(_ store: Store) -> Imports {
        let k = kernel
        let state = state
        var imports = Imports()
        func define(_ module: String, _ name: String, _ params: [ValueType], _ results: [ValueType],
                    _ body: @escaping ([Value]) throws -> [Value]) {
            imports.define(module: module, name: name,
                           Function(store: store, parameters: params, results: results) { _, args in
                               try state.checkDeadline()
                               return try body(args)
                           })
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

        define(env, "http_request", [.i64, .i64], [.i64]) { args in
            let request = try k.read(block: u64(args, 0)); k.free(u64(args, 0))
            var body: [UInt8]?
            if u64(args, 1) != 0 { body = try k.read(block: u64(args, 1)); k.free(u64(args, 1)) }
            guard !state.cleaningUp else { throw CoreError.other }
            let (response, status) = try state.http.send(descriptor: Data(request), body: body.map { Data($0) },
                                                        deadline: state.deadline)
            state.lastStatus = status
            return [.i64(try k.write(response))]
        }
        define(env, "http_status_code", [], [.i32]) { _ in [.i32(UInt32(bitPattern: Int32(state.lastStatus)))] }
        // Response headers are disabled in the Go SDK's Extism config, which returns 0 here.
        define(env, "http_headers", [], [.i64]) { _ in [.i64(0)] }

        define("op-extism-core", "random_fill_imported", [.i32], [.i64]) { args in
            let count = u32(args, 0)
            guard count <= 1024 * 1024 else { throw CoreError.outputLimit }
            var bytes = [UInt8](repeating: 0, count: Int(count))
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
                throw CoreError.other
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

private final class SDKHostState {
    let http = CoreHTTP()
    var lastStatus = 0
    var deadline = ContinuousClock.now.advanced(by: .seconds(60))
    var cleaningUp = false

    func checkDeadline() throws {
        if !cleaningUp && ContinuousClock.now >= deadline { throw CoreError.timeout }
    }
}

private final class SDKMemoryLimiter: ResourceLimiter {
    func limitMemoryGrowth(to desired: Int) throws -> Bool { desired <= 256 * 1024 * 1024 }
    func limitTableGrowth(to desired: Int) throws -> Bool { desired <= 100_000 }
}
