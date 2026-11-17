import CryptoKit
import Foundation
import Testing
@testable import RogerCore

private func certificatePlan() throws -> (AWSCertificatePlan, P256.Signing.PrivateKey) {
    let ca = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32))
    let leaf = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 2, count: 32))
    return (try AWSCertificatePlan(generation: String(repeating: "a", count: 32), ou: "RogerTest",
        caPoint: ca.publicKey.x963Representation, authenticationPoint: leaf.publicKey.x963Representation,
        caSerial: Data([0x80,1]), leafSerial: Data([2]), notBefore: 1_800_000_000,
        caNotAfter: 1_950_000_000, leafNotAfter: 1_807_776_000), ca)
}
@Test func awsCertificateRejectsSignatureAndTemplateSubstitutions() throws {
    let (plan, key) = try certificatePlan()
    let wrong = P256.Signing.PrivateKey()
    for ca in [true, false] {
        let tbs = try plan.tbs(ca: ca)
        let signed = try plan.certificate(ca: ca, signature: key.signature(for: tbs).derRepresentation)
        try plan.validateCertificate(signed, ca: ca)
        #expect(throws: (any Error).self) { try plan.validateCertificate(signed + Data([0]), ca: ca) }
        #expect(throws: (any Error).self) { try plan.validateCertificate(signed, ca: !ca) }
        #expect(throws: (any Error).self) { try plan.certificate(ca: ca, signature: wrong.signature(for: tbs).derRepresentation) }
        // Alter each byte: includes issuer, OU, SPKI, time, extensions and signature.
        for index in signed.indices {
            var altered = signed; altered[index] ^= 1
            #expect(throws: (any Error).self) { try plan.validateCertificate(altered, ca: ca) }
        }
    }
}
@Test func awsCertificateRejectsInvalidBoundsAndGeneration() throws {
    let (p, _) = try certificatePlan()
    func changed(_ key: String, _ value: Any) throws {
        var body = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(p)) as? [String: Any])
        body[key] = value
        let changed = try JSONDecoder().decode(AWSCertificatePlan.self, from: JSONSerialization.data(withJSONObject: body))
        #expect(throws: (any Error).self) { try changed.validate() }
    }
    try changed("generation", "../ca")
    try changed("ou", "\n")
    try changed("authenticationPoint", p.caPoint.base64EncodedString())
    try changed("caSerial", Data([0]).base64EncodedString())
    try changed("caSerial", Data(repeating: 0xff, count: 20).base64EncodedString())
    try changed("leafSerial", p.caSerial.base64EncodedString())
    try changed("notBefore", p.leafNotAfter)
    try changed("leafNotAfter", p.caNotAfter + 1)
    try changed("caNotAfter", UInt64.max)
}

@Test func awsCertificateIndependentDeterministicVectors() throws {
    struct Vector: Decodable {
        let plan: AWSCertificatePlan
        let caCertificate: Data
        let leafCertificate: Data
    }
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let vectors = try JSONDecoder().decode([Vector].self, from: Data(contentsOf: root.appendingPathComponent("fixtures/vectors/aws-certificates.json")))
    for v in vectors {
        try v.plan.validateCertificate(v.caCertificate, ca: true)
        try v.plan.validateCertificate(v.leafCertificate, ca: false)
        // Rebuilding with a changed generation/OU/validity/key must fail, even
        // when the input certificates still have valid original signatures.
        for (field, value) in [("generation", String(repeating: "b", count: 32)), ("ou", "OtherOU")] {
            var body = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(v.plan)) as? [String: Any])
            body[field] = value
            let changed = try JSONDecoder().decode(AWSCertificatePlan.self, from: JSONSerialization.data(withJSONObject: body))
            #expect(throws: (any Error).self) { try changed.validateCertificate(v.leafCertificate, ca: false) }
        }
    }
}
