import Foundation

/// Local vault identity selected by the operator. Requesters select only its entry ID.
public struct VaultEntry: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let vaultID: String

    public init(id: String, name: String, vaultID: String) throws {
        guard CertificateIntent.identifier(id), !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              CertificateIntent.reason(name), vaultID.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,63}/) != nil
        else { throw WireError.invalid }
        self.id = id
        self.name = name
        self.vaultID = vaultID
    }

    public init(from decoder: Decoder) throws {
        try rejectUnknown(decoder, ["id", "name", "vaultID"])
        let values = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(id: values.decode(String.self, forKey: .id),
                      name: values.decode(String.self, forKey: .name),
                      vaultID: values.decode(String.self, forKey: .vaultID))
    }
}

/// Binds a review to the local provider identity and token used for the read.
public struct VaultCredentialReference: Codable, Equatable, Sendable {
    public let entry: VaultEntry
    public let generation: UUID

    public init(entry: VaultEntry, generation: UUID) {
        self.entry = entry
        self.generation = generation
    }
}
