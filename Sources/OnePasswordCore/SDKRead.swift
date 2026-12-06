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

    var vaultID: String {
        switch self {
        case .list(let vault), .item(let vault, _): return vault
        }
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
    var isUsable: Bool { get }
    func beginRead(deadline: ContinuousClock.Instant) throws
    func signIn(token: String) throws -> UInt64
    func invoke(_ read: SDKRead, client: UInt64) throws -> Data
    func release(client: UInt64) throws
}

/// A policy vault entry and the generation of its enrolled token. Replacing or
/// forgetting a token invalidates the old generation, even within one launch.
struct SDKCredential: Hashable, Sendable {
    let entryID: String
    let vaultID: String
    let generation: UUID
}

/// Confined to the worker thread. Both interpreter and authenticated clients
/// persist, but authorization is required before *every* invocation.
final class SDKReadCoordinator {
    private struct CachedClient {
        let credential: SDKCredential
        let id: UInt64
    }
    private var session: (any SDKSession)?
    private var clients: [String: CachedClient] = [:]

    func read(_ read: SDKRead, credential: SDKCredential, deadline: ContinuousClock.Instant,
              authorize: () throws -> Void, token: () throws -> String,
              makeSession: () throws -> any SDKSession) throws -> Data {
        do {
            _ = try read.invocation(client: 0)
            guard !credential.entryID.isEmpty, credential.vaultID == read.vaultID else { throw CoreError.malformed }
            // The app supplies a fresh, per-read biometric key authorization.
            // It also checks enrollment/key validity even on the cached path.
            // Failure reaches neither token loading nor the SDK.
            try authorize()
            if session == nil { session = try makeSession() }
            let session = session!
            defer {
                if !session.isUsable { discardSession() }
            }
            if let cached = clients[credential.entryID], cached.credential != credential {
                try invalidate(entryID: credential.entryID)
            }
            try session.beginRead(deadline: deadline)
            let client: UInt64
            if let cached = clients[credential.entryID] {
                client = cached.id
            } else {
                client = try session.signIn(token: token())
                clients[credential.entryID] = CachedClient(credential: credential, id: client)
            }
            do { return try session.invoke(read, client: client) }
            catch CoreError.auth {
                // An expired/revoked session is not silently reauthenticated or
                // retried. The next attempt needs another biometric approval.
                try invalidate(entryID: credential.entryID)
                throw CoreError.auth
            }
        } catch let error as CoreError { throw error }
        catch let error as SDKFailure { throw error }
        catch { throw CoreError.other }
    }

    /// Called by token replacement/forgetting, policy removal or enrollment
    /// invalidation. If cleanup fails, discard the interpreter and all its
    /// clients, and let the caller report the failed operation.
    func invalidate(entryID: String) throws {
        guard let cached = clients.removeValue(forKey: entryID), let session else { return }
        do { try session.release(client: cached.id) }
        catch { discardSession(); throw CoreError.other }
    }

    private func discardSession() {
        clients.removeAll()
        session = nil
    }
}

/// One lazy app-lifetime worker with a large native stack and serialized reads.
/// Neither the current interpreter nor its store leaves this thread.
final class SDKWorker: @unchecked Sendable {
    private let condition = NSCondition()
    private var jobs: [@Sendable (SDKReadCoordinator) -> Void] = []
    private var started = false

    func read(moduleURL: URL, read: SDKRead, credential: SDKCredential,
              authorize: @escaping @Sendable () throws -> Void,
              token: @escaping @Sendable () throws -> String) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            enqueue { coordinator in
                continuation.resume(with: Result {
                    try coordinator.read(read, credential: credential, deadline: .now.advanced(by: .seconds(60)),
                                         authorize: authorize, token: token) {
                        try SDKInstance(moduleURL: moduleURL)
                    }
                })
            }
        }
    }

    func invalidate(entryID: String) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            enqueue { coordinator in
                continuation.resume(with: Result { try coordinator.invalidate(entryID: entryID) })
            }
        }
    }

    private func enqueue(_ job: @escaping @Sendable (SDKReadCoordinator) -> Void) {
        condition.lock()
        jobs.append(job)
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
