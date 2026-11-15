import Foundation

/// Item data is secret-bearing. These snapshots are for the in-memory release
/// pipeline only; views, history and logs must never receive them.
public struct VaultItemOverview: Sendable, Decodable {
    public let id: String
    public let name: String
    public let category: String
    public let vaultID: String

    public init(id: String, name: String, category: String, vaultID: String) {
        self.id = id; self.name = name; self.category = category; self.vaultID = vaultID
    }

    enum CodingKeys: String, CodingKey { case id, name = "title", category, vaultID = "vaultId" }

    public static func decodeSDKResponse(_ data: Data) throws -> [VaultItemOverview] {
        try SnapshotJSON.decode([Self].self, from: data, root: 91)
    }
}

public struct VaultField: Sendable {
    public let id: String
    public let label: String
    public let type: String
    public let section: String
    public let value: String

    public init(id: String, label: String, type: String, section: String, value: String) {
        self.id = id; self.label = label; self.type = type; self.section = section; self.value = value
    }
}

public struct VaultItem: Sendable, Decodable {
    public let overview: VaultItemOverview
    public let notes: String
    public let fields: [VaultField]

    public init(overview: VaultItemOverview, notes: String, fields: [VaultField]) {
        self.overview = overview; self.notes = notes; self.fields = fields
    }

    public static func decodeSDKResponse(_ data: Data) throws -> VaultItem {
        try SnapshotJSON.decode(Self.self, from: data, root: 123)
    }

    /// The pinned SDK's types.go schema. Extra SDK members are deliberately
    /// ignored; no raw provider dictionaries, files or document data survive.
    public init(from decoder: Decoder) throws {
        overview = try VaultItemOverview(from: decoder)
        let c = try decoder.container(keyedBy: CodingKeys.self)
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        let sections = try c.decodeIfPresent([ProviderSection].self, forKey: .sections) ?? []
        var titles: [String: String] = [:]
        for section in sections {
            // The SDK permits an unnamed default section (id == ""). It is
            // still a section identity and must remain unique.
            guard titles.updateValue(section.title, forKey: section.id) == nil else {
                throw SecretProjectionError.malformed
            }
        }
        fields = try c.decode([ProviderField].self, forKey: .fields).map { field in
            let section: String
            if let id = field.sectionId {
                if let title = titles[id] { section = title }
                else if id.isEmpty { section = "" }
                else { throw SecretProjectionError.malformed }
            } else { section = "" }
            return VaultField(id: field.id, label: field.title, type: field.fieldType, section: section, value: field.value)
        }
    }

    enum CodingKeys: String, CodingKey { case notes, fields, sections }
    private struct ProviderSection: Decodable { let id: String; let title: String }
    private struct ProviderField: Decodable {
        let id: String
        let title: String
        let fieldType: String
        let sectionId: String?
        let value: String
    }
}

/// The app implements this with biometric key authorization and its cached SDK
/// client. Core policy and projection code never receive a service-account token.
public protocol VaultReading: Sendable {
    func item(vaultID: String, itemID: String, reason: String) async throws -> VaultItem
    func overviews(vaultID: String, reason: String) async throws -> [VaultItemOverview]
}

public enum SecretProjectionError: String, Error, Sendable, CustomStringConvertible {
    case malformed
    case outputLimit = "output-limit"
    case nameMismatch = "name_mismatch"
    public var description: String { rawValue }
}

/// Allowlisted HPKE plaintext (PRO-045/046) and explicit published-list metadata.
/// Every member is built explicitly; arbitrary provider JSON is never forwarded.
public enum SecretProjection {
    public static let maximumBytes = 32 * 1024

    public static func list(_ items: [VaultItemOverview], vaultID: String) throws -> Data {
        guard validID(vaultID) else { throw SecretProjectionError.malformed }
        var ids = Set<String>()
        let projected = try items.map { item in
            try validate(item, vaultID: vaultID)
            guard ids.insert(item.id).inserted else { throw SecretProjectionError.malformed }
            return Overview(item)
        }
        return try encode(ListPlaintext(v: 1, items: projected))
    }

    public static func item(_ item: VaultItem, vaultID: String,
                            expectedID: String, approvedName: String) throws -> Data {
        guard validID(vaultID), validID(expectedID), validName(approvedName) else {
            throw SecretProjectionError.malformed
        }
        try validate(item.overview, vaultID: vaultID)
        guard item.overview.id == expectedID else { throw SecretProjectionError.malformed }
        // Swift String equality normalizes Unicode; the protocol requires bytes.
        guard item.overview.name.utf8.elementsEqual(approvedName.utf8) else {
            throw SecretProjectionError.nameMismatch
        }
        var ids = Set<String>()
        let fields = try item.fields.compactMap { field -> Field? in
            // The pinned SDK spells its one-time-password field type "Totp".
            guard field.type != "Totp" else { return nil }
            guard !field.id.isEmpty, !field.type.isEmpty, ids.insert(field.id).inserted else {
                throw SecretProjectionError.malformed
            }
            return Field(id: field.id, label: field.label, type: field.type, section: field.section, value: field.value)
        }
        return try encode(ItemPlaintext(v: 1, item: Overview(item.overview), notes: item.notes, fields: fields))
    }

    private static func validID(_ value: String) -> Bool {
        value.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9_-]{0,63}/) != nil
    }
    private static func validName(_ value: String) -> Bool { !value.isEmpty && CertificateIntent.reason(value) }
    private static func validate(_ item: VaultItemOverview, vaultID: String) throws {
        guard validID(item.id), item.vaultID == vaultID, !item.category.isEmpty else {
            throw SecretProjectionError.malformed
        }
    }

    private static func encode(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let result: Data
        do { result = try encoder.encode(value) }
        catch { throw SecretProjectionError.malformed }
        guard result.count <= maximumBytes else { throw SecretProjectionError.outputLimit }
        return result
    }

    private struct Overview: Encodable {
        let id: String; let name: String; let category: String
        init(_ item: VaultItemOverview) { id = item.id; name = item.name; category = item.category }
    }
    private struct Field: Encodable {
        let id: String; let label: String; let type: String; let section: String; let value: String
    }
    private struct ListPlaintext: Encodable { let v: Int; let items: [Overview] }
    private struct ItemPlaintext: Encodable { let v: Int; let item: Overview; let notes: String; let fields: [Field] }
}

private enum SnapshotJSON {
    // This bounds input before decoding. Output has a separate 32 KiB bound and
    // must include every item/field; a large response is never silently truncated.
    static func decode<T: Decodable>(_ type: T.Type, from data: Data, root: UInt8) throws -> T {
        guard data.count <= 50 * 1024 * 1024 else { throw SecretProjectionError.outputLimit }
        do { return try StrictJSON.decodeBounded(type, from: data, maximumBytes: 50 * 1024 * 1024, root: root) }
        catch { throw SecretProjectionError.malformed }
    }
}
