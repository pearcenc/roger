import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private let vectorRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("fixtures/vectors")
private struct MessageVector: Codable {
    var name: String
    var algorithm: String
    var secret: SecretIntentFields?
    var http: HTTPAuthFields?
    var message: Data?
    var info: Data?
    var publicKey: Data?
    var signature: Data?
    func build() throws -> (Data, Data?) {
        if let secret, http == nil {
            let intent = try SecretIntent(secret)
            return (intent.message, intent.sealingInfo)
        }
        if let http, secret == nil { return (try HTTPAuthMessage(http).message, nil) }
        throw WireError.invalid
    }
}
private func messageVectors(_ file: String) throws -> [MessageVector] {
    try JSONDecoder().decode([MessageVector].self, from: Data(contentsOf: vectorRoot.appendingPathComponent(file)))
}

@Test func writeMessageVectors() throws {
    let env = ProcessInfo.processInfo.environment
    guard let output = env["ROGER_MESSAGE_OUTPUT"] else { return }
    var entries = try JSONDecoder().decode([MessageVector].self, from: Data(contentsOf: URL(fileURLWithPath: #require(env["ROGER_MESSAGE_INPUT"]))))
    var references: [MessageVector] = []
    if let path = env["ROGER_MESSAGE_REFERENCE"], FileManager.default.fileExists(atPath: path) {
        references = try JSONDecoder().decode([MessageVector].self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    }
    let seed = Data(SHA256.hash(data: Data("roger synthetic Swift application fixture key".utf8)))
    let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    let ec = try P256.Signing.PrivateKey(rawRepresentation: seed)
    for i in entries.indices {
        let key: SSHPublicKey
        let signature: Data
        if entries[i].algorithm == "ssh-ed25519" {
            key = try SSHPublicKey(ed25519: ed.publicKey.rawRepresentation)
        } else {
            try #require(entries[i].algorithm == "ecdsa-sha2-nistp256")
            key = try SSHPublicKey(p256: ec.publicKey.x963Representation)
        }
        if entries[i].http != nil { entries[i].http!.key = key.fingerprint }
        let (message, info) = try entries[i].build()
        signature = try entries[i].algorithm == "ssh-ed25519"
            ? ed.signature(for: message) : ec.signature(for: message).rawRepresentation
        try #require(try ApplicationSignature.verify(signature, message: message, publicKey: key))
        entries[i].message = message; entries[i].info = info
        entries[i].publicKey = key.blob; entries[i].signature = signature
        if let ref = references.first(where: { $0.name == entries[i].name }),
           ref.message == message, ref.publicKey == key.blob,
           let previous = ref.signature,
           try ApplicationSignature.verify(previous, message: message, publicKey: key) {
            entries[i].signature = previous
        }
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    try encoder.encode(entries).write(to: URL(fileURLWithPath: output))
}

/// SWT-009/011/033, IOP-005. Independent producers; every byte authenticated,
/// all three domains isolated, and the sealing context identical.
@Test func signedMessageVectors() throws {
    for producer in ["go", "swift"] {
        for entry in try messageVectors("messages-\(producer).json") {
            let (message, info) = try entry.build()
            #expect(message == entry.message, "\(producer)/\(entry.name)")
            #expect(info == entry.info)
            let key = try SSHPublicKey(blob: #require(entry.publicKey))
            let signature = try #require(entry.signature)
            #expect(try ApplicationSignature.verify(signature, message: message, publicKey: key))
            var decoder = try SSHWireDecoder(message, maximum: 70000)
            let tag = try decoder.string(maximum: 64)
            for other in ["roger.http-auth.v1", "roger.request-intent.v2", "roger.secret-intent.v1", "unknown"] {
                if Data(other.utf8) == tag { continue }
                var prefix = SSHWireEncoder(); try prefix.string(other)
                let changed = prefix.data + message.dropFirst(4 + tag.count)
                #expect(try !ApplicationSignature.verify(signature, message: changed, publicKey: key))
            }
            for i in message.indices {
                var changed = message; changed[i] ^= 1
                #expect(try !ApplicationSignature.verify(signature, message: changed, publicKey: key))
            }
            if let base = entry.secret {
                let mutations: [(inout SecretIntentFields) -> Void] = [
                    { $0.requestId = String(repeating: "f", count: 32) }, { $0.audience = "https://other.example" },
                    { $0.requesterId += "-2" }, { $0.createdAt += 1 }, { $0.expiresAt -= 1 },
                    { $0.reason += "!" }, { $0.hostId += "-2" },
                    { $0.recipientKey = Data(repeating: 42, count: 32) },
                    { $0.itemId = "DifferentItem"; $0.itemName = "Different name" },
                ]
                for mutate in mutations {
                    var fields = base; mutate(&fields)
                    #expect(try !ApplicationSignature.verify(signature, message: SecretIntent(fields).message, publicKey: key))
                }
            }
            if let base = entry.http {
                #expect(base.key == key.fingerprint)
                let mutations: [(inout HTTPAuthFields) -> Void] = [
                    { $0.audience = "https://other.example" },
                    { $0.key = "SHA256:" + Data(repeating: 0, count: 32).base64EncodedString().dropLast() },
                    { $0.method = "DELETE" }, { $0.target += "&wait=1" }, { $0.ts += 1 }, { $0.body.append(32) },
                ]
                for mutate in mutations {
                    var fields = base; mutate(&fields)
                    #expect(try !ApplicationSignature.verify(signature, message: HTTPAuthMessage(fields).message, publicKey: key))
                }
            }
        }
    }
}

@Test func invalidSignedMessageFields() throws {
    let entries = try messageVectors("messages-inputs.json")
    let base = try #require(entries.first?.secret)
    let mutations: [(inout SecretIntentFields) -> Void] = [
        { $0.requestId = "bad" }, { $0.hostId = "../bad" }, { $0.requesterId = "" },
        { $0.audience = "offline" }, { $0.recipientKey = Data(repeating: 1, count: 31) },
        { $0.recipientKey = Data(repeating: 1, count: 33) }, { $0.expiresAt = 0 },
        { $0.expiresAt = $0.createdAt + 29 }, { $0.expiresAt = $0.createdAt + 301 },
        { $0.reason = "\n" }, { $0.itemName = nil }, { $0.itemId = nil },
        { $0.itemName = "" }, { $0.itemName = String(repeating: "é", count: 129) },
        { $0.itemName = "\u{2028}" }, { $0.itemId = "../item" },
    ]
    for mutate in mutations {
        var fields = base; mutate(&fields)
        #expect(throws: WireError.self) { try SecretIntent(fields) }
    }
    var boundary = base
    boundary.itemId = "A" + String(repeating: "_", count: 63)
    boundary.itemName = String(repeating: "é", count: 128)
    _ = try SecretIntent(boundary)
    boundary.itemId! += "A"
    #expect(throws: WireError.self) { try SecretIntent(boundary) }
    for entry in entries {
        guard let base = entry.http else { continue }
        let mutations: [(inout HTTPAuthFields) -> Void] = [
            { $0.audience = "offline" }, { $0.key = "SHA256:bad" }, { $0.key += "=" },
            { $0.method = "get" }, { $0.target = "https://host/path" }, { $0.target = "//host/path" },
            { $0.target = "/path#fragment" }, { $0.target = "/a b" }, { $0.body = Data(repeating: 0, count: 65537) },
        ]
        for mutate in mutations {
            var fields = base; mutate(&fields)
            #expect(throws: WireError.self) { try HTTPAuthMessage(fields) }
        }
    }
}
