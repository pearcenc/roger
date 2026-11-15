import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private let hpkeRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("fixtures/vectors")
private struct SealingVector: Codable {
    var name: String
    var request: SecretIntentFields
    var privateKey: Data
    var plaintext: Data
    var info: Data?
    var sealed: Data?
}

@Test func writeSealingVectors() throws {
    let env = ProcessInfo.processInfo.environment
    guard let output = env["ROGER_SEAL_OUTPUT"] else { return }
    var vectors = try JSONDecoder().decode([SealingVector].self, from:
        Data(contentsOf: URL(fileURLWithPath: #require(env["ROGER_SEAL_INPUT"]))))
    var references: [SealingVector] = []
    if let path = env["ROGER_SEAL_REFERENCE"], FileManager.default.fileExists(atPath: path) {
        references = try JSONDecoder().decode([SealingVector].self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    }
    for i in vectors.indices {
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: vectors[i].privateKey)
        vectors[i].request.recipientKey = key.publicKey.rawRepresentation
        vectors[i].info = try SecretIntent(vectors[i].request).sealingInfo
        vectors[i].sealed = try SealedSecret.seal(vectors[i].plaintext, request: vectors[i].request)
        // Preserve a previously generated randomized encapsulation only after
        // independently opening it and checking all inputs.
        if let ref = references.first(where: { $0.name == vectors[i].name }),
           ref.privateKey == vectors[i].privateKey, ref.plaintext == vectors[i].plaintext,
           try SecretIntent(ref.request).message == SecretIntent(vectors[i].request).message,
           ref.info == vectors[i].info, let sealed = ref.sealed,
           try SealedSecret.open(sealed, request: vectors[i].request, privateKey: key) == vectors[i].plaintext {
            vectors[i].sealed = sealed
        }
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    try encoder.encode(vectors).write(to: URL(fileURLWithPath: output))
}

@Test func sealingInteropAndTampering() throws {
    for producer in ["go", "swift"] {
        let vectors = try JSONDecoder().decode([SealingVector].self,
            from: Data(contentsOf: hpkeRoot.appendingPathComponent("sealed-\(producer).json")))
        #expect(vectors.count == 2)
        for vector in vectors {
            let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: vector.privateKey)
            let sealed = try #require(vector.sealed)
            #expect(try SecretIntent(vector.request).sealingInfo == vector.info)
            #expect(try SealedSecret.open(sealed, request: vector.request, privateKey: key) == vector.plaintext)
            for i in sealed.indices {
                var changed = sealed; changed[i] ^= 1
                #expect(throws: (any Error).self) { try SealedSecret.open(changed, request: vector.request, privateKey: key) }
            }
            for field in 0..<5 {
                var request = vector.request
                switch field {
                case 0: request.requestId = String(repeating: "a", count: 32)
                case 1: request.hostId = "other-vault"
                case 2: request.itemId = "other-item"; request.itemName = request.itemName ?? "Other"
                case 3: request.itemName = "Other"; request.itemId = request.itemId ?? "other-item"
                default: request.recipientKey = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
                }
                #expect(throws: (any Error).self) { try SealedSecret.open(sealed, request: request, privateKey: key) }
            }
            let fresh = try SealedSecret.seal(vector.plaintext, request: vector.request)
            #expect(fresh.prefix(32) != sealed.prefix(32))
            #expect(try SealedSecret.open(fresh, request: vector.request, privateKey: key) == vector.plaintext)
            let wrongKey = Curve25519.KeyAgreement.PrivateKey()
            var wrongRequest = vector.request
            wrongRequest.recipientKey = wrongKey.publicKey.rawRepresentation
            #expect(throws: (any Error).self) { try SealedSecret.open(sealed, request: wrongRequest, privateKey: wrongKey) }
            for invalid in [Data(sealed.dropLast()), Data(sealed.prefix(31)), sealed + Data([0])] {
                #expect(throws: (any Error).self) { try SealedSecret.open(invalid, request: vector.request, privateKey: key) }
            }
            for size in [0, 47, sealed.count - 1, SealedSecret.maximumPlaintextBytes + 49] {
                #expect(throws: (any Error).self) {
                    try SealedSecret.open(Data(repeating: 0, count: size), request: vector.request, privateKey: key)
                }
            }
            for size in [0, SealedSecret.maximumPlaintextBytes] {
                let plaintext = Data(repeating: 0x41, count: size)
                let result = try SealedSecret.seal(plaintext, request: vector.request)
                #expect(result.count == size + SealedSecret.overheadBytes)
                #expect(try SealedSecret.open(result, request: vector.request, privateKey: key) == plaintext)
            }
            #expect(throws: (any Error).self) {
                try SealedSecret.seal(Data(repeating: 0, count: SealedSecret.maximumPlaintextBytes + 1), request: vector.request)
            }
            for recipient in [Data(), Data(repeating: 0, count: 31), Data(repeating: 0, count: 32),
                              Data([1]) + Data(repeating: 0, count: 31), Data(repeating: 0, count: 33)] {
                var request = vector.request; request.recipientKey = recipient
                #expect(throws: (any Error).self) { try SealedSecret.seal(vector.plaintext, request: request) }
            }
        }
    }
}
