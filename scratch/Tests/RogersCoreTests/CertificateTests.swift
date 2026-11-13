import CryptoKit
import Foundation
import Testing
@testable import RogersCore

@Test func mpintEncoding() {
    var wire = SSHWire()
    wire.positiveMPInt(Data([0, 0, 0x80]))
    #expect(wire.data == Data([0, 0, 0, 2, 0, 0x80]))
}

@Test func certificateSignedPrefix() throws {
    let key = P256.Signing.PrivateKey()
    let prefix = try ShellCertificate.prefix(
        leaf: Data(repeating: 1, count: 32), caPoint: key.publicKey.x963Representation,
        nonce: Data(repeating: 2, count: 32), serial: 1, requestID: "spike",
        principal: "spike@test", sourceAddress: "127.0.0.1/32", approvalTime: 1000)
    let signature = try key.signature(for: prefix)
    #expect(key.publicKey.isValidSignature(signature, for: prefix))
    var altered = prefix; altered[30] ^= 1
    #expect(!key.publicKey.isValidSignature(signature, for: altered))
    let text = try ShellCertificate.authorizedKey(prefix: prefix, rawSignature: signature.rawRepresentation)
    #expect(text.hasPrefix(ShellCertificate.algorithm + " "))
    #expect(throws: CertificateError.self) {
        try ShellCertificate.authorizedKey(prefix: prefix, rawSignature: Data(repeating: 0, count: 64))
    }
}

@Test func publicKeyParsingRejectsMalformedBlobs() throws {
    var wire = SSHWire(); wire.string("ssh-ed25519"); wire.string(Data(repeating: 7, count: 32))
    let text = "ssh-ed25519 " + wire.data.base64EncodedString() + " operator-comment"
    #expect(try Ed25519PublicKey.parse(text) == Data(repeating: 7, count: 32))
    for invalid in ["-----BEGIN OPENSSH PRIVATE KEY-----", "ssh-ed25519 AAAA", String(repeating: "x", count: 4097),
                    "ssh-ed25519 " + (wire.data + Data([0])).base64EncodedString()] {
        #expect(throws: CertificateError.self) { try Ed25519PublicKey.parse(invalid) }
    }
}
