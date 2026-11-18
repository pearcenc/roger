#if os(iOS)
import Foundation
import RogerCore

struct BrokerFailure: Error, Sendable {
    let code: String
    let state: String?
}
struct PhoneRegistration: Codable, Sendable { let v: Int; let deviceLabel: String; let transportKey: String; let caKey: String }
struct PhoneRegistrationResult: Decodable, Sendable { let v: Int; let phoneId: String; let caFingerprint: String; let serverTime: UInt64?; let pushConfigured: Bool? }
struct PendingEnrollments: Decodable, Sendable { let v: Int; let enrollments: [RequesterEnrollment] }
struct VaultCatalogStatus: Decodable, Sendable {
    let v: Int
    let hostId: String
    let enabled: Bool
    let publishedAt: UInt64?
    let digest: String?
}
struct EnrollmentResult: Encodable { let v = 1; let decision: String; let hosts: [String] }
struct PendingApprovals: Decodable, Sendable {
    let v: Int
    let serverTime: UInt64
    let approvals: [Summary]
    struct Summary: Decodable, Sendable { let requestId: String; let createdAt: UInt64; let expiresAt: UInt64 }
}
struct PendingApproval: Decodable, Sendable {
    let v: Int
    let serverTime: UInt64
    let state: String
    let request: ApprovalRequest
}
struct PendingAWSApproval: Decodable, Sendable {
    let v: Int
    let serverTime: UInt64
    let state: String
    let request: AWSRequest
}
struct BrokerDecision: Encodable, Sendable {
    let v = 1
    let decision: String
    let certificate: String?
    var sealedResult: String? = nil
    let denialCode: String?
    let denialReason: String?
}
struct BrokerRequestState: Decodable, Sendable {
    let v: Int
    let requestId: String
    let state: String
    let createdAt: UInt64
    let expiresAt: UInt64
    let decidedAt: UInt64?
    let certificate: String?
    let sealedResult: String?
    let caFingerprint: String?
    let serial: String?
    let denialCode: String?
    let denialReason: String?
}
struct AWSBrokerProposalState: Decodable, Sendable {
    let v: Int
    let proposalId: String
    let state: String
    let expiresAt: UInt64
    let proposal: AWSProfileProposal?
}
private struct BrokerErrorEnvelope: Decodable { struct Detail: Decodable { let code: String; let message: String; let state: String? }; let error: Detail }

private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) { completionHandler(nil) }
}

actor BrokerClient {
    let origin: String
    private let keys: KeyStore
    private let session: URLSession
    init(origin: String, keys: KeyStore) throws {
        guard let url = URLComponents(string: origin), url.scheme == "https", let host = url.host, !host.isEmpty,
              url.path.isEmpty, url.query == nil, url.fragment == nil, url.user == nil, url.password == nil,
              url.string == origin else { throw BrokerFailure(code: "invalid_origin", state: nil) }
        self.origin = origin; self.keys = keys
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil; config.httpCookieStorage = nil; config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 15; config.timeoutIntervalForResource = 20
        session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
    }
    private func call<T: Decodable & Sendable>(_ type: T.Type, method: String, path: String, body: Data = Data(), allowed: Set<String>) async throws -> T {
        guard path.hasPrefix("/v1/"), let url = URL(string: origin + path) else { throw BrokerFailure(code: "invalid_target", state: nil) }
        let key = try await keys.transportPublicKey()
        let timestamp = UInt64(Date().timeIntervalSince1970)
        let message = try HTTPAuthMessage(.init(audience: origin, key: key.fingerprint, method: method, target: path, ts: timestamp, body: body))
        let signature = try await keys.signTransport(message.message)
        var request = URLRequest(url: url); request.httpMethod = method
        if !body.isEmpty { request.httpBody = body; request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        request.setValue("Roger1 key=\"\(key.fingerprint)\", ts=\"\(timestamp)\", sig=\"\(signature.base64EncodedString())\"", forHTTPHeaderField: "Authorization")
        let (bytes, response) = try await session.bytes(for: request)
        guard let response = response as? HTTPURLResponse else { throw BrokerFailure(code: "invalid_response", state: nil) }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 65536 else { throw BrokerFailure(code: "oversized_response", state: nil) }
            data.append(byte)
        }
        guard (200..<300).contains(response.statusCode) else {
            let error = try StrictJSON.decode(BrokerErrorEnvelope.self, from: data)
            throw BrokerFailure(code: error.error.code, state: error.error.state)
        }
        let decoded = try StrictJSON.decode(type, from: data)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], Set(object.keys).isSubset(of: allowed) else {
            throw BrokerFailure(code: "invalid_response", state: nil)
        }
        return decoded
    }
    func register(ca: SSHPublicKey) async throws -> PhoneRegistrationResult {
        let transport = try await keys.transportPublicKey()
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let body = try encoder.encode(PhoneRegistration(v: 1, deviceLabel: "Roger iPhone", transportKey: transport.text, caKey: ca.text))
        let result = try await call(PhoneRegistrationResult.self, method: "POST", path: "/v1/phones", body: body, allowed: ["v", "phoneId", "caFingerprint"])
        guard result.v == 1, result.phoneId == transport.fingerprint, result.caFingerprint == ca.fingerprint else { throw BrokerFailure(code: "registration_mismatch", state: nil) }
        return result
    }
    func me() async throws -> PhoneRegistrationResult {
        try await call(PhoneRegistrationResult.self, method: "GET", path: "/v1/phones/me", allowed: ["v", "phoneId", "caFingerprint", "serverTime", "pushConfigured"])
    }
    func catalogStatus(entryID: String, method: String = "GET", publication: Data = Data()) async throws -> VaultCatalogStatus {
        guard entryID.wholeMatch(of: /[a-z0-9][a-z0-9._-]{0,62}/) != nil,
              ["GET", "PUT"].contains(method) else { throw ApprovalError.invalidRequest }
        let path = "/v1/catalogs/" + entryID + (method == "GET" ? "/status" : "")
        let result = try await call(VaultCatalogStatus.self, method: method, path: path, body: publication,
            allowed: ["v", "hostId", "enabled", "publishedAt", "digest"])
        guard result.v == 1, result.hostId == entryID,
              result.publishedAt.map({ $0 > 0 && $0 <= UInt64(Int64.max) }) ?? true,
              (result.publishedAt == nil) == (result.digest == nil),
              result.digest.map({ $0.wholeMatch(of: /SHA256:[A-Za-z0-9+\/]{43}/) != nil }) ?? true else {
            throw BrokerFailure(code: "invalid_response", state: nil)
        }
        if method == "PUT", !result.enabled || result.publishedAt == nil {
            throw BrokerFailure(code: "invalid_response", state: nil)
        }
        return result
    }
    func uploadPushToken(_ token: String, environment: String, topic: String) async throws {
        struct Token: Encodable { let v = 1; let token: String; let environment: String; let topic: String }
        struct Acknowledgment: Decodable, Sendable { let v: Int }
        let response = try await call(Acknowledgment.self, method: "PUT", path: "/v1/phones/me/push-token",
            body: JSONEncoder().encode(Token(token: token, environment: environment, topic: topic)), allowed: ["v"])
        guard response.v == 1 else { throw BrokerFailure(code: "invalid_response", state: nil) }
    }
    func awsProposals() async throws -> [String] {
        struct Queue: Decodable, Sendable { let v: Int; let proposals: [String] }
        let result = try await call(Queue.self, method: "GET", path: "/v1/aws/profile-proposals", allowed: ["v", "proposals"])
        guard result.v == 1, result.proposals.count <= 50,
              Set(result.proposals).count == result.proposals.count,
              result.proposals.allSatisfy({ $0.wholeMatch(of: /[0-9a-f]{32}/) != nil }) else { throw ApprovalError.invalidRequest }
        return result.proposals
    }
    func awsProposal(_ id: String) async throws -> AWSBrokerProposalState {
        guard id.wholeMatch(of: /[0-9a-f]{32}/) != nil else { throw ApprovalError.invalidRequest }
        let result = try await call(AWSBrokerProposalState.self, method: "GET", path: "/v1/aws/profile-proposals/" + id,
                                    allowed: ["v", "proposalId", "state", "expiresAt", "proposal"])
        guard result.v == 1, result.proposalId == id, let proposal = result.proposal,
              proposal.proposalId == id, proposal.expiresAt == result.expiresAt,
              ["pending", "accepted", "denied", "expired"].contains(result.state) else { throw ApprovalError.invalidRequest }
        return result
    }
    func submitAWSProposal(_ record: AWSHandledProposal) async throws {
        struct Decision: Encodable { let v = 1; let decision: String }
        let id = record.proposal.proposalId
        let result = try await call(AWSBrokerProposalState.self, method: "POST",
            path: "/v1/aws/profile-proposals/" + id + "/decision",
            body: JSONEncoder().encode(Decision(decision: record.decision)),
            allowed: ["v", "proposalId", "state", "expiresAt"])
        guard result.v == 1, result.proposalId == id, result.state == record.decision,
              result.expiresAt == record.proposal.expiresAt else { throw ApprovalError.invalidRequest }
    }
    func enrollments() async throws -> [RequesterEnrollment] {
        let result = try await call(PendingEnrollments.self, method: "GET", path: "/v1/enrollments", allowed: ["v", "enrollments"])
        guard result.v == 1, result.enrollments.count <= 50,
              Set(result.enrollments.map(\.id)).count == result.enrollments.count,
              result.enrollments.allSatisfy({ $0.state == "pending" }) else { throw ApprovalError.invalidRequest }
        return result.enrollments
    }
    func enroll(_ trust: RequesterTrust) async throws -> RequesterEnrollment {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let body = try encoder.encode(EnrollmentResult(decision: trust.decision, hosts: trust.hosts))
        return try await call(RequesterEnrollment.self, method: "POST", path: "/v1/enrollments/" + trust.enrollment.id + "/result",
            body: body, allowed: ["v", "id", "label", "publicKey", "fingerprint", "state", "hosts"])
    }
    func pending() async throws -> PendingApprovals {
        let result = try await call(PendingApprovals.self, method: "GET", path: "/v1/approvals", allowed: ["v", "serverTime", "approvals"])
        guard result.v == 1, result.approvals.count <= 50 else { throw BrokerFailure(code: "invalid_response", state: nil) }
        for summary in result.approvals { guard summary.requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil else { throw BrokerFailure(code: "invalid_response", state: nil) } }
        return result
    }
    func pendingAWS() async throws -> PendingApprovals {
        let result = try await call(PendingApprovals.self, method: "GET", path: "/v1/aws/approvals", allowed: ["v", "serverTime", "approvals"])
        guard result.v == 1, result.approvals.count <= 50,
              result.approvals.allSatisfy({ $0.requestId.wholeMatch(of: /[0-9a-f]{32}/) != nil })
        else { throw BrokerFailure(code: "invalid_response", state: nil) }
        return result
    }
    func awsRequest(_ id: String) async throws -> PendingAWSApproval {
        guard id.wholeMatch(of: /[0-9a-f]{32}/) != nil else { throw ApprovalError.invalidRequest }
        let result = try await call(PendingAWSApproval.self, method: "GET", path: "/v1/aws/approvals/" + id,
                                    allowed: ["v", "serverTime", "state", "request"])
        guard result.v == 1, result.request.requestId == id, result.state == "pending" else { throw BrokerFailure(code: "invalid_response", state: nil) }
        return result
    }
    func request(_ id: String) async throws -> PendingApproval {
        guard id.wholeMatch(of: /[0-9a-f]{32}/) != nil else { throw ApprovalError.invalidRequest }
        let result = try await call(PendingApproval.self, method: "GET", path: "/v1/approvals/" + id, allowed: ["v", "serverTime", "state", "request"])
        guard result.v == 1, result.request.requestId == id else { throw BrokerFailure(code: "invalid_response", state: nil) }
        return result
    }
    func submit(_ record: HistoryRecord) async throws -> BrokerRequestState {
        let decision = BrokerDecision(decision: record.certificate == nil ? "denied" : "approved", certificate: record.certificate,
            denialCode: record.denialCode, denialReason: record.denialReason)
        return try await call(BrokerRequestState.self, method: "POST", path: "/v1/approvals/" + record.id + "/result",
            body: JSONEncoder().encode(decision), allowed: ["v", "requestId", "state", "createdAt", "expiresAt", "decidedAt", "certificate", "caFingerprint", "serial", "denialCode", "denialReason"])
    }
    func submit(_ record: SecretHistoryRecord) async throws -> BrokerRequestState {
        guard let decision = record.decision else { throw ApprovalError.invalidRequest }
        let body = BrokerDecision(decision: decision, certificate: nil, sealedResult: record.sealedResult?.base64EncodedString(),
                                  denialCode: record.denialCode, denialReason: record.denialReason)
        return try await call(BrokerRequestState.self, method: "POST", path: "/v1/approvals/" + record.id + "/result",
            body: JSONEncoder().encode(body), allowed: ["v", "requestId", "state", "createdAt", "expiresAt", "decidedAt", "sealedResult", "denialCode", "denialReason"])
    }
    func submit(_ record: AWSReleaseRecord) async throws -> BrokerRequestState {
        guard let decision = record.decision else { throw ApprovalError.invalidRequest }
        let body = BrokerDecision(decision: decision, certificate: nil, sealedResult: record.sealedResult?.base64EncodedString(),
                                  denialCode: record.denialCode, denialReason: record.denialReason)
        return try await call(BrokerRequestState.self, method: "POST", path: "/v1/aws/approvals/" + record.id + "/result",
            body: JSONEncoder().encode(body), allowed: ["v", "requestId", "state", "createdAt", "expiresAt", "decidedAt", "sealedResult", "denialCode", "denialReason"])
    }
}
#endif
