import Foundation

/// A broker-proposed identity is untrusted until an explicit local decision.
public struct RequesterEnrollment: Codable, Sendable, Identifiable, Equatable {
    public let v: Int
    public let id: String
    public let label: String
    public let publicKey: String
    public let fingerprint: String
    public let state: String
    public let hosts: [String]
    public func validate() throws {
        let key = try SSHPublicKey(text: publicKey)
        guard v == 1, CertificateIntent.identifier(id), !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              label.utf8.count <= 256, key.algorithm == "ssh-ed25519", key.fingerprint == fingerprint,
              ["pending", "approved", "denied"].contains(state), Set(hosts).count == hosts.count,
              hosts.allSatisfy({ CertificateIntent.identifier($0) }) else { throw WireError.invalid }
    }
    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, ["v", "id", "label", "publicKey", "fingerprint", "state", "hosts"])
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v); id = try c.decode(String.self, forKey: .id)
        label = try c.decode(String.self, forKey: .label); publicKey = try c.decode(String.self, forKey: .publicKey)
        fingerprint = try c.decode(String.self, forKey: .fingerprint); state = try c.decode(String.self, forKey: .state)
        hosts = try c.decode([String].self, forKey: .hosts)
        try validate()
    }
    enum CodingKeys: String, CodingKey { case v, id, label, publicKey, fingerprint, state, hosts }
}

public struct RequesterTrust: Codable, Sendable {
    public let origin: String
    public let enrollment: RequesterEnrollment
    public let decision: String
    public let hosts: [String]
    public var acknowledged: Bool
    public init(origin: String, enrollment: RequesterEnrollment, decision: String, hosts: [String]) throws {
        try enrollment.validate()
        guard ["approved", "denied"].contains(decision), enrollment.state == "pending",
              hosts == Array(Set(hosts)).sorted(), (decision == "approved" ? !hosts.isEmpty : hosts.isEmpty) else { throw WireError.invalid }
        self.origin = origin; self.enrollment = enrollment; self.decision = decision; self.hosts = hosts; acknowledged = false
    }
}

extension PhonePolicy {
    /// Add only identities approved on this phone for this exact broker origin.
    /// Existing bundled identities and their guardrails cannot be overwritten.
    /// A decision for the exact bundled ID and key confirms that identity for the
    /// broker: approval can only narrow its bundled hosts, and denial removes it.
    public func enrolling(_ trusts: [RequesterTrust], origin: String) throws -> PhonePolicy {
        guard var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(self)) as? [String: Any],
              var requesters = object["requesters"] as? [[String: Any]],
              var hosts = object["hosts"] as? [[String: Any]] else { throw WireError.invalid }
        var ids = Set(self.requesters.map(\.id))
        var fingerprints = try Set(self.requesters.map { try SSHPublicKey(text: $0.publicKey).fingerprint })
        var confirmed = Set<String>()
        for trust in trusts where trust.origin == origin {
            try trust.enrollment.validate()
            guard ["approved", "denied"].contains(trust.decision), trust.hosts == Array(Set(trust.hosts)).sorted(),
                  (trust.decision == "approved" ? !trust.hosts.isEmpty : trust.hosts.isEmpty) else { throw WireError.invalid }
            if let bundled = self.requesters.first(where: { $0.id == trust.enrollment.id }) {
                guard try SSHPublicKey(text: bundled.publicKey).fingerprint == trust.enrollment.fingerprint,
                      confirmed.insert(bundled.id).inserted else { throw WireError.invalid }
                let granted = Set(self.hosts.filter { $0.requesters.contains { $0.id == bundled.id } }.map(\.id))
                guard granted.isSuperset(of: trust.hosts) else { throw WireError.invalid }
                // Guardrails stay exactly as bundled; unapproved hosts lose the entry.
                for index in hosts.indices where !trust.hosts.contains(hosts[index]["id"] as? String ?? "") {
                    guard let access = hosts[index]["requesters"] as? [[String: Any]] else { throw WireError.invalid }
                    hosts[index]["requesters"] = access.filter { $0["id"] as? String != bundled.id }
                }
                if trust.decision == "denied" { requesters.removeAll { $0["id"] as? String == bundled.id } }
                continue
            }
            guard ids.insert(trust.enrollment.id).inserted, fingerprints.insert(trust.enrollment.fingerprint).inserted else { throw WireError.invalid }
            if trust.decision == "denied" { continue }
            requesters.append(["id": trust.enrollment.id, "label": trust.enrollment.label, "publicKey": trust.enrollment.publicKey])
            for id in trust.hosts {
                guard let index = hosts.firstIndex(where: { $0["id"] as? String == id }) else { throw WireError.invalid }
                guard var access = hosts[index]["requesters"] as? [[String: Any]] else { throw WireError.invalid }
                access.append(["id": trust.enrollment.id]); hosts[index]["requesters"] = access
            }
        }
        object["requesters"] = requesters; object["hosts"] = hosts
        return try PhonePolicy.load(JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]))
    }
}
