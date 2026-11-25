import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private let fixtureRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("fixtures/vectors")
private struct IntentVector: Codable {
    var name: String
    var fields: CertificateIntentFields
    var message: Data?
    var publicKey: String?
    var signature: Data?
}
private func vectors(_ name: String) throws -> [IntentVector] {
    try JSONDecoder().decode([IntentVector].self, from: Data(contentsOf: fixtureRoot.appendingPathComponent(name)))
}

/// Invoked only by fixtures/generate.py with temporary input/output paths.
@Test func writeCertificateVectors() throws {
    guard let output = ProcessInfo.processInfo.environment["ROGER_VECTOR_OUTPUT"] else { return }
    let input = try #require(ProcessInfo.processInfo.environment["ROGER_VECTOR_INPUT"])
    var entries = try JSONDecoder().decode([IntentVector].self, from: Data(contentsOf: URL(fileURLWithPath: input)))
    let seed = Data(SHA256.hash(data: Data("roger synthetic Swift certificate intent fixture key".utf8)))
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    var publicBlob = SSHWireEncoder()
    try publicBlob.string("ssh-ed25519")
    try publicBlob.string(key.publicKey.rawRepresentation)
    // This CryptoKit runtime produces differing valid signatures for repeated
    // calls. Preserve a previously emitted public signature only after verifying
    // it against the freshly rebuilt message and this generator's public key.
    var references: [IntentVector] = []
    if let reference = ProcessInfo.processInfo.environment["ROGER_VECTOR_REFERENCE"],
       FileManager.default.fileExists(atPath: reference) {
        references = try JSONDecoder().decode([IntentVector].self, from: Data(contentsOf: URL(fileURLWithPath: reference)))
    }
    for index in entries.indices {
        let intent = try CertificateIntent(entries[index].fields)
        entries[index].message = intent.message
        let fresh = try key.signature(for: intent.message)
        #expect(key.publicKey.isValidSignature(fresh, for: intent.message))
        entries[index].signature = fresh
        if let previous = references.first(where: { $0.name == entries[index].name }),
           previous.message == intent.message {
            let signature = try #require(previous.signature)
            try #require(previous.publicKey == "ssh-ed25519 " + publicBlob.data.base64EncodedString())
            try #require(key.publicKey.isValidSignature(signature, for: intent.message))
            entries[index].signature = signature
        }
        entries[index].publicKey = "ssh-ed25519 " + publicBlob.data.base64EncodedString()
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    try encoder.encode(entries).write(to: URL(fileURLWithPath: output))
}

/// SWT-011 and IOP-005: certificate-intent subset, including verification of the
/// other implementation's independently generated Ed25519 signatures.
@Test func certificateIntentVectors() throws {
    for producer in ["go", "swift"] {
        for entry in try vectors("certificate-\(producer).json") {
            let intent = try CertificateIntent(entry.fields)
            #expect(intent.message == entry.message, "\(producer)/\(entry.name)")
            let keyText = try #require(entry.publicKey)
            let keyData = try #require(Data(base64Encoded: String(keyText.dropFirst("ssh-ed25519 ".count))))
            var decoder = try SSHWireDecoder(keyData, maximum: 128)
            #expect(try decoder.string(maximum: 32) == Data("ssh-ed25519".utf8))
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: decoder.string(maximum: 32))
            try decoder.end()
            let signature = try #require(entry.signature)
            #expect(key.isValidSignature(signature, for: intent.message))
            let mutations: [(inout CertificateIntentFields) -> Void] = [
                { $0.account = "deploy" },
                { $0.durationSeconds = 601 },
                { $0.sourceAddresses = ["203.0.113.0/24"] },
                { $0.audience = "https://other.example" },
                { $0.requestId = String(repeating: "f", count: 32) },
                { $0.requesterId = "other" },
                { $0.hostId = "other" },
                { $0.createdAt += 1 },
                { $0.expiresAt -= 1 },
                { $0.reason += "!" },
                { $0.leafKey = Data(repeating: 42, count: 32) },
            ]
            for mutate in mutations {
                var fields = entry.fields
                mutate(&fields)
                #expect(try !key.isValidSignature(signature, for: CertificateIntent(fields).message))
            }
            for tag in ["roger.request-intent.v1", "roger.secret-intent.v1", "roger.http-auth.v1", "unknown"] {
                var wrongTag = SSHWireEncoder(); try wrongTag.string(tag)
                var originalTag = SSHWireEncoder(); try originalTag.string("roger.request-intent.v2")
                let changed = wrongTag.data + intent.message.dropFirst(originalTag.data.count)
                #expect(!key.isValidSignature(signature, for: changed))
            }
        }
    }
}

@Test func sourceAddressFixtures() throws {
    struct Entry: Decodable { var addresses: [String]?; var valid: Bool }
    let entries = try JSONDecoder().decode([Entry].self, from: Data(contentsOf: fixtureRoot.appendingPathComponent("source-addresses.json")))
    for entry in entries {
        if entry.valid {
            let sources = try SourceAddresses(#require(entry.addresses))
            #expect(sources.values == entry.addresses)
        } else {
            #expect(throws: WireError.self) { try SourceAddresses(entry.addresses ?? []) }
        }
    }
    _ = try SourceAddresses(["192.0.2.0/24", "192.0.2.0/32"])
    _ = try SourceAddresses(["0.0.0.0/0", "128.0.0.0/1", "255.255.255.255/32"])
    _ = try SourceAddresses(Array(try #require(entries.last?.addresses).prefix(32)))
    #expect(throws: WireError.self) { try SourceAddresses(["192.0.2.0/32", "192.0.2.0/24"]) }
}

@Test func invalidCertificateFields() throws {
    let base = try #require(vectors("certificate-inputs.json").first).fields
    let mutations: [(inout CertificateIntentFields) -> Void] = [
        { $0.account = "" }, { $0.account = "-root" }, { $0.account = "Root" },
        { $0.account = String(repeating: "a", count: 33) },
        { $0.sourceAddresses = [] },
        { $0.requestId = String(repeating: "A", count: 32) },
        { $0.hostId = "../host" }, { $0.requesterId = "" },
        { $0.leafKey = Data(repeating: 1, count: 31) },
        { $0.expiresAt = $0.createdAt - 1 },
        { $0.expiresAt = $0.createdAt + 29 },
        { $0.expiresAt = $0.createdAt + 301 },
        { $0.expiresAt = UInt64.max },
        { $0.reason = "hello\n" }, { $0.reason = "\u{2028}" },
        { $0.reason = "\u{2029}" }, { $0.reason = "\u{7f}" },
        { $0.reason = String(repeating: "é", count: 129) },
    ]
    for mutate in mutations {
        var fields = base
        mutate(&fields)
        #expect(throws: WireError.self) { try CertificateIntent(fields) }
    }
    for audience in ["", "http://broker.example", "https://user@broker.example", "https://broker.example/", "https://broker.example?", "https://broker.example#", "https://broker.example/path"] {
        var fields = base
        fields.audience = audience
        #expect(throws: WireError.self) { try CertificateIntent(fields) }
    }
    var fields = base
    fields.account = "_" + String(repeating: "a", count: 31)
    fields.reason = String(repeating: "é", count: 128)
    fields.expiresAt = fields.createdAt + 30
    _ = try CertificateIntent(fields)
}
