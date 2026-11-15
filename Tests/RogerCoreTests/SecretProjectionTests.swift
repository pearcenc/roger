import Foundation
import Testing
@testable import RogerCore

private func fixture() throws -> [String: Any] {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    return try #require(JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("fixtures/onepassword/item.json"))) as? [String: Any])
}
private func encoded(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) }
private func object(_ data: Data) throws -> [String: Any] { try #require(JSONSerialization.jsonObject(with: data) as? [String: Any]) }
private func projected(_ item: VaultItem, name: String = "Synthetic fixture") throws -> Data {
    try SecretProjection.item(item, vaultID: "synthetic-vault", expectedID: "synthetic-item", approvedName: name)
}

@Test func syntheticSDKCatalogProjectsWithoutProviderExtras() throws {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("fixtures/onepassword")
    struct Catalog: Decodable {
        let vaultId: String
        let items: [Entry]
        struct Entry: Decodable { let file: String; let outputLimit: Bool }
    }
    let catalog = try JSONDecoder().decode(Catalog.self, from: Data(contentsOf: root.appendingPathComponent("catalog.json")))
    #expect(catalog.items.count == 5)
    for entry in catalog.items {
        let item = try VaultItem.decodeSDKResponse(Data(contentsOf: root.appendingPathComponent(entry.file)))
        if entry.outputLimit {
            #expect(throws: SecretProjectionError.outputLimit) {
                try SecretProjection.item(item, vaultID: catalog.vaultId, expectedID: item.overview.id, approvedName: item.overview.name)
            }
            continue
        }
        let data = try SecretProjection.item(item, vaultID: catalog.vaultId, expectedID: item.overview.id, approvedName: item.overview.name)
        let result = try object(data)
        #expect(Set(result.keys) == ["v", "item", "notes", "fields"])
        let text = String(decoding: data, as: UTF8.self)
        for suffix in ["otp", "file", "attachment", "document", "tag", "extra"] {
            #expect(!text.contains("ROGER-CANARY-catalog-" + suffix))
        }
        if entry.file == "rich.json" {
            let fields = try #require(result["fields"] as? [[String: String]])
            #expect(fields.count == 2)
            #expect(fields.first?["section"] == "Deployment")
            #expect(fields.first?["value"] == "ROGER-CANARY-catalog-credential")
        }
    }
    let overviews = try VaultItemOverview.decodeSDKResponse(Data(contentsOf: root.appendingPathComponent("overviews.json")))
    let list = try SecretProjection.list(overviews, vaultID: catalog.vaultId)
    let items = try #require(try object(list)["items"] as? [[String: String]])
    #expect(items.count == 4)
    #expect(items[0]["name"] == items[1]["name"])
    #expect(items[0]["id"] != items[1]["id"])
    #expect(!String(decoding: list, as: UTF8.self).contains("ROGER-CANARY"))
}

@Test func secretItemProjectionUsesOnlyAllowlistedMembers() throws {
    var source = try fixture()
    source["sections"] = [["id": "deployment", "title": "Deploy"]]
    source["fields"] = [
        ["id": "credential", "title": "Credential", "fieldType": "Concealed", "sectionId": "deployment",
         "value": "ROGER-CANARY-field-value", "details": ["unexpected": "ROGER-CANARY-details"]],
        ["id": "otp", "title": "OTP", "fieldType": "Totp", "value": "ROGER-CANARY-otp-seed"],
        ["id": "username", "title": "User", "fieldType": "Text", "value": "ROGER-CANARY-user"],
    ]
    source["files"] = [["name": "ROGER-CANARY-file", "content": "ROGER-CANARY-attachment"]]
    source["document"] = ["content": "ROGER-CANARY-document"]
    source["tags"] = ["ROGER-CANARY-tag"]
    source["websites"] = [["url": "https://ROGER-CANARY-url.example"]]
    source["unexpected"] = "ROGER-CANARY-unknown"
    let snapshot = try VaultItem.decodeSDKResponse(encoded(source))
    let data = try projected(snapshot)
    let result = try object(data)
    #expect(Set(result.keys) == ["v", "item", "notes", "fields"])
    #expect(result["v"] as? Int == 1)
    let item = try #require(result["item"] as? [String: String])
    #expect(item == ["id": "synthetic-item", "name": "Synthetic fixture", "category": "Login"])
    #expect(result["notes"] as? String == "ROGER-CANARY-synthetic-notes")
    let fields = try #require(result["fields"] as? [[String: String]])
    #expect(fields == [
        ["id": "credential", "label": "Credential", "type": "Concealed", "section": "Deploy", "value": "ROGER-CANARY-field-value"],
        ["id": "username", "label": "User", "type": "Text", "section": "", "value": "ROGER-CANARY-user"],
    ])
    let text = String(decoding: data, as: UTF8.self)
    for marker in ["details", "otp-seed", "file", "attachment", "document", "tag", "url", "unknown"] {
        #expect(!text.contains("ROGER-CANARY-" + marker))
    }
}

@Test func secretListProjectionKeepsDuplicateNamesAndAllItems() throws {
    let first = try fixture()
    var second = first
    second["id"] = "second-item"
    second["category"] = "FutureCategory"
    let snapshots = try VaultItemOverview.decodeSDKResponse(encoded([first, second]))
    let data = try SecretProjection.list(snapshots, vaultID: "synthetic-vault")
    let result = try object(data)
    #expect(Set(result.keys) == ["v", "items"])
    let items = try #require(result["items"] as? [[String: String]])
    #expect(items == [
        ["id": "synthetic-item", "name": "Synthetic fixture", "category": "Login"],
        ["id": "second-item", "name": "Synthetic fixture", "category": "FutureCategory"],
    ])
    #expect(!String(decoding: data, as: UTF8.self).contains("ROGER-CANARY"))
    #expect(try object(SecretProjection.list([], vaultID: "synthetic-vault"))["items"] as? [String] == [])
}

@Test func secretProjectionComparesApprovedNameAsUTF8Bytes() throws {
    var source = try fixture()
    source["title"] = "caf\u{00e9}"
    let snapshot = try VaultItem.decodeSDKResponse(encoded(source))
    let composed = "caf\u{00e9}", decomposed = "cafe\u{0301}"
    #expect(composed == decomposed) // Swift's normal String equality would accept it.
    #expect(throws: SecretProjectionError.nameMismatch) { try projected(snapshot, name: decomposed) }
    #expect(throws: SecretProjectionError.nameMismatch) { try projected(snapshot, name: "Renamed") }
    _ = try projected(snapshot, name: composed)
}

@Test func secretProjectionRejectsWrongIdentityAndInvalidNames() throws {
    let snapshot = try VaultItem.decodeSDKResponse(encoded(fixture()))
    #expect(throws: SecretProjectionError.malformed) {
        try SecretProjection.item(snapshot, vaultID: "other", expectedID: "synthetic-item", approvedName: "Synthetic fixture")
    }
    #expect(throws: SecretProjectionError.malformed) {
        try SecretProjection.item(snapshot, vaultID: "synthetic-vault", expectedID: "other", approvedName: "Synthetic fixture")
    }
    for name in ["", "line\nfeed", "separator\u{2028}", String(repeating: "é", count: 129)] {
        #expect(throws: SecretProjectionError.malformed) { try projected(snapshot, name: name) }
    }
    #expect(throws: SecretProjectionError.malformed) {
        try SecretProjection.list([snapshot.overview, snapshot.overview], vaultID: "synthetic-vault")
    }
    var source = try fixture()
    source["title"] = "invalid\u{0000}"
    let bad = try VaultItem.decodeSDKResponse(encoded(source))
    #expect(throws: SecretProjectionError.nameMismatch) { try projected(bad) }
}

@Test func secretProjectionHandlesEmptyItemsNotesAndSectionlessFields() throws {
    var source = try fixture()
    source.removeValue(forKey: "notes")
    source.removeValue(forKey: "sections")
    source["fields"] = [["id": "otp", "title": "OTP", "fieldType": "Totp", "value": "never-released"]]
    let result = try object(projected(VaultItem.decodeSDKResponse(encoded(source))))
    #expect(result["notes"] as? String == "")
    #expect(result["fields"] as? [String] == [])
    source["fields"] = []
    _ = try projected(VaultItem.decodeSDKResponse(encoded(source)))
}

@Test func secretSnapshotRejectsMalformedProviderDataWithoutErrorText() throws {
    for data in [Data("provider-secret-error".utf8), Data(#"{"message":"ROGER-CANARY-error"}"#.utf8),
                 Data([0xff]), Data(#"{"id":"one","id":"two"}"#.utf8),
                 Data(#"{"id":"one","\u0069d":"two"}"#.utf8), Data("[]".utf8)] {
        #expect(throws: SecretProjectionError.malformed) { try VaultItem.decodeSDKResponse(data) }
    }
    #expect(throws: SecretProjectionError.malformed) { try VaultItemOverview.decodeSDKResponse(Data("{}".utf8)) }
    var source = try fixture()
    source["fields"] = NSNull()
    #expect(throws: SecretProjectionError.malformed) { try VaultItem.decodeSDKResponse(encoded(source)) }
    source = try fixture()
    source["fields"] = [["id": "bad", "title": "Bad", "fieldType": "Text", "value": 42]]
    #expect(throws: SecretProjectionError.malformed) { try VaultItem.decodeSDKResponse(encoded(source)) }
    #expect(String(describing: SecretProjectionError.malformed) == "malformed")
}

@Test func secretSnapshotRejectsAmbiguousSectionsAndDuplicateFields() throws {
    var source = try fixture()
    source["sections"] = [["id": "s", "title": "First"], ["id": "s", "title": "Second"]]
    #expect(throws: SecretProjectionError.malformed) { try VaultItem.decodeSDKResponse(encoded(source)) }
    source["sections"] = []
    source["fields"] = [["id": "f", "title": "Field", "fieldType": "Text", "value": "v", "sectionId": "missing"]]
    #expect(throws: SecretProjectionError.malformed) { try VaultItem.decodeSDKResponse(encoded(source)) }
    source = try fixture()
    let fields = try #require(source["fields"] as? [[String: Any]])
    source["fields"] = fields + fields
    let snapshot = try VaultItem.decodeSDKResponse(encoded(source))
    #expect(throws: SecretProjectionError.malformed) { try projected(snapshot) }
}

@Test func secretProjectionEnforcesExactEncodedByteLimit() throws {
    let overview = VaultItemOverview(id: "synthetic-item", name: "Synthetic fixture", category: "Login", vaultID: "synthetic-vault")
    func item(value: String) -> VaultItem {
        VaultItem(overview: overview, notes: "", fields: [VaultField(id: "field", label: "Field", type: "Concealed", section: "", value: value)])
    }
    let overhead = try projected(item(value: "")).count
    let value = String(repeating: "x", count: SecretProjection.maximumBytes - overhead)
    #expect(try projected(item(value: value)).count == 32768)
    #expect(throws: SecretProjectionError.outputLimit) { try projected(item(value: value + "x")) }
    #expect(throws: SecretProjectionError.outputLimit) { try projected(item(value: String(repeating: "🔑", count: 8192))) }
    #expect(throws: SecretProjectionError.outputLimit) { try projected(item(value: String(repeating: "\n", count: 16384))) }
    let base = VaultItemOverview(id: "i", name: "Item", category: "", vaultID: "vault")
    // Empty categories are invalid, so use one byte to measure the fixed JSON overhead.
    let minimal = VaultItemOverview(id: base.id, name: base.name, category: "c", vaultID: base.vaultID)
    let listOverhead = try SecretProjection.list([minimal], vaultID: "vault").count - 1
    let large = VaultItemOverview(id: "i", name: "Item", category: String(repeating: "c", count: 32768 - listOverhead), vaultID: "vault")
    #expect(try SecretProjection.list([large], vaultID: "vault").count == 32768)
    let another = VaultItemOverview(id: "another", name: "Item", category: "Login", vaultID: "vault")
    #expect(throws: SecretProjectionError.outputLimit) { try SecretProjection.list([large, another], vaultID: "vault") }
}

@Test func providerDecoderDoesNotWidenProtocolRequestLimits() throws {
    struct Value: Decodable { let text: String }
    let data = try encoded(["text": String(repeating: "x", count: 65536)])
    #expect(throws: WireError.invalid) { try StrictJSON.decode(Value.self, from: data) }
    #expect(throws: WireError.invalid) { try StrictJSON.decode([String].self, from: Data("[]".utf8)) }
}

@Test func secretSnapshotDecodingBoundsProviderDataSeparatelyFromPlaintext() throws {
    var source = try fixture()
    source["unknown"] = String(repeating: "x", count: 70000)
    source["fields"] = [["id": "field", "title": "Future", "fieldType": "FutureFieldType", "value": "synthetic"]]
    let raw = try encoded(source)
    #expect(raw.count > 65536)
    let snapshot = try VaultItem.decodeSDKResponse(raw)
    let output = try object(projected(snapshot))
    let fields = try #require(output["fields"] as? [[String: String]])
    #expect(fields.first?["type"] == "FutureFieldType")
    #expect(try projected(snapshot).count < 1000)
    #expect(throws: SecretProjectionError.malformed) {
        try VaultItemOverview.decodeSDKResponse(encoded([source, ["error": "ROGER-CANARY-error"]]))
    }
}

@Test func secretListDoesNotSilentlyFilterProviderTitles() throws {
    // PRO-045 lists every overview. The request's separate itemName grammar
    // does not permit filtering a vault listing or changing provider titles.
    let title = String(repeating: "é", count: 200) + "\n"
    let item = VaultItemOverview(id: "item", name: title, category: "Login", vaultID: "vault")
    let output = try object(SecretProjection.list([item], vaultID: "vault"))
    let items = try #require(output["items"] as? [[String: String]])
    #expect(items.first?["name"] == title)
}

@Test func secretSnapshotAcceptsSDKDefaultSectionWithoutDroppingFields() throws {
    var source = try fixture()
    source["sections"] = [["id": "", "title": ""], ["id": "custom", "title": "Custom"]]
    source["fields"] = [
        ["id": "credential", "title": "Credential", "fieldType": "Concealed", "sectionId": "", "value": "ROGER-CANARY-default"],
        ["id": "other", "title": "Other", "fieldType": "Text", "sectionId": "custom", "value": "ROGER-CANARY-custom"],
    ]
    let snapshot = try VaultItem.decodeSDKResponse(encoded(source))
    #expect(snapshot.fields.count == 2)
    #expect(snapshot.fields[0].section == "")
    #expect(snapshot.fields[1].section == "Custom")
    let result = try object(projected(snapshot))
    #expect((result["fields"] as? [[String: String]])?.count == 2)
    source["sections"] = [["id": "", "title": ""], ["id": "", "title": "Duplicate"]]
    #expect(throws: SecretProjectionError.malformed) { try VaultItem.decodeSDKResponse(encoded(source)) }
}
