import Foundation

/// Deliberately closed: callers cannot choose an SDK invocation or supply an
/// account, endpoint, secret reference, file operation, or write operation.
enum SDKRead: Sendable {
    case list(vaultID: String)
    case item(vaultID: String, itemID: String)

    func invocation(client: UInt64) throws -> Data {
        let name: String
        let parameters: [String: Any]
        switch self {
        case .list(let vault):
            guard Self.validID(vault) else { throw CoreError.malformed }
            name = "ItemsList"
            parameters = ["vault_id": vault, "filters": [String]()]
        case .item(let vault, let item):
            guard Self.validID(vault), Self.validID(item) else { throw CoreError.malformed }
            name = "ItemsGet"
            parameters = ["vault_id": vault, "item_id": item]
        }
        return try JSONSerialization.data(withJSONObject: ["invocation": [
            "clientId": client, "parameters": ["name": name, "parameters": parameters],
        ]])
    }

    private static func validID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        func alphanumeric(_ b: UInt8) -> Bool {
            (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b)
        }
        return (1...64).contains(bytes.count) && alphanumeric(bytes[0])
            && bytes.allSatisfy { alphanumeric($0) || $0 == 45 || $0 == 95 }
    }
}

protocol SDKSession: AnyObject {
    func beginRead(deadline: ContinuousClock.Instant) throws
    func signIn(token: String) throws -> UInt64
    func invoke(_ read: SDKRead, client: UInt64) throws -> Data
    func release(client: UInt64) throws
}

/// Confined to the worker thread. The instance persists, each SDK client does not.
final class SDKReadCoordinator {
    private var session: (any SDKSession)?
    private var unusable = false

    func read(_ read: SDKRead, deadline: ContinuousClock.Instant,
              token: () throws -> String, makeSession: () throws -> any SDKSession) throws -> Data {
        do {
            _ = try read.invocation(client: 0) // Validate before loading, unwrapping or signing in.
            guard !unusable else { throw CoreError.other }
            if session == nil { session = try makeSession() }
            let session = session!
            try session.beginRead(deadline: deadline)
            let client = try session.signIn(token: token())
            let result = Result { try session.invoke(read, client: client) }
            do { try session.release(client: client) }
            catch {
                // Keep the instance resident, but refuse further use if cleanup
                // could not confirm removal of a signed-in client.
                unusable = true
                throw CoreError.other
            }
            return try result.get()
        } catch let error as CoreError { throw error }
        catch { throw CoreError.other }
    }
}

/// One lazy app-lifetime worker, with one interpreter, a large native stack and
/// serialized reads. Neither the interpreter nor its store leaves this thread.
final class SDKWorker: @unchecked Sendable {
    private let condition = NSCondition()
    private var jobs: [@Sendable (SDKReadCoordinator) -> Void] = []
    private var started = false

    func read(moduleURL: URL, read: SDKRead, token: @escaping @Sendable () throws -> String) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            condition.lock()
            jobs.append { coordinator in
                continuation.resume(with: Result {
                    try coordinator.read(read, deadline: .now.advanced(by: .seconds(60)), token: token) {
                        try SDKInstance(moduleURL: moduleURL)
                    }
                })
            }
            if !started {
                started = true
                let thread = Thread { self.run() }
                thread.name = "Roger 1Password SDK"
                thread.stackSize = 16 * 1024 * 1024
                thread.qualityOfService = .userInitiated
                thread.start()
            }
            condition.signal()
            condition.unlock()
        }
    }

    private func run() {
        let coordinator = SDKReadCoordinator()
        while true {
            condition.lock()
            while jobs.isEmpty { condition.wait() }
            let job = jobs.removeFirst()
            condition.unlock()
            autoreleasepool { job(coordinator) }
        }
    }
}
