import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private struct AWSVector: Decodable {
    let name: String
    let fields: AWSIntentFields
    let message: Data
}
private func awsVectors() throws -> [AWSVector] {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    return try JSONDecoder().decode([AWSVector].self, from: Data(contentsOf:
        root.appendingPathComponent("fixtures/vectors/aws-intent.json")))
}
@Test func awsIntentVectors() throws {
    for v in try awsVectors() {
        #expect(try AWSIntent(v.fields).message == v.message, "\(v.name)")
    }
}
@Test func awsIntentRejectsInvalidFields() throws {
    let base = try #require(awsVectors().first).fields
    let mutations: [(inout AWSIntentFields) -> Void] = [
        { $0.audience = "offline" }, { $0.audience = "https://broker.example/" },
        { $0.duration = 3600 }, { $0.nonce = Data() }, { $0.profileRevision = Data() },
        { $0.recipientKey = Data() }, { $0.requestId = "bad" }, { $0.profileId = "Bad" },
        { $0.requesterId = "" }, { $0.expiresAt = 0 },
        { $0.expiresAt = $0.createdAt + 29 }, { $0.expiresAt = $0.createdAt + 301 },
        { $0.reason = String(repeating: "é", count: 129) },
        { $0.reason = "\n" }, { $0.reason = "\u{2028}" }, { $0.reason = "\u{2029}" },
    ]
    for mutate in mutations {
        var fields = base
        mutate(&fields)
        #expect(throws: WireError.self) { try AWSIntent(fields) }
    }
}

@Test func awsIntentSignatureBinding() throws {
    let base = try #require(awsVectors().first).fields
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0, count: 32))
    let signature = try key.signature(for: AWSIntent(base).message)
    let mutations: [(inout AWSIntentFields) -> Void] = [
        { $0.requestId = String(repeating: "a", count: 32) },
        { $0.nonce = Data(repeating: 2, count: 32) },
        { $0.audience = "https://other.example" }, { $0.requesterId = "other" },
        { $0.createdAt += 1 }, { $0.expiresAt += 1 }, { $0.profileId = "other" },
        { $0.profileRevision = Data(repeating: 2, count: 32) },
        { $0.reason = "Renew cafe\u{0301} certificate" },
        { $0.recipientKey = Data(repeating: 2, count: 32) },
    ]
    for mutate in mutations {
        var changed = base
        mutate(&changed)
        #expect(try !key.publicKey.isValidSignature(signature, for: AWSIntent(changed).message))
    }
}
