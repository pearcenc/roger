import CryptoKit
import Foundation
import RogersCore

// Usage: certificate-spike leaf.pub principal source-cidr output-directory
// The software CA is deliberately ephemeral and is never persisted.
guard CommandLine.arguments.count == 5 else {
    throw NSError(domain: "usage: certificate-spike leaf.pub principal source-cidr output-directory", code: 1)
}
let args = CommandLine.arguments
let leaf = try Ed25519PublicKey.parse(String(contentsOfFile: args[1], encoding: .utf8))
let ca = P256.Signing.PrivateKey()
var rng = SystemRandomNumberGenerator()
let nonce = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
let prefix = try ShellCertificate.prefix(
    leaf: leaf, caPoint: ca.publicKey.x963Representation, nonce: nonce,
    serial: UInt64.random(in: 1 ... .max, using: &rng), requestID: UUID().uuidString.lowercased(),
    principal: args[2], sourceAddress: args[3], approvalTime: UInt64(Date().timeIntervalSince1970))
let signature = try ca.signature(for: prefix)
guard ca.publicKey.isValidSignature(signature, for: prefix) else { throw CertificateError.invalidInput }
let certificate = try ShellCertificate.authorizedKey(prefix: prefix, rawSignature: signature.rawRepresentation)
var caWire = SSHWire()
caWire.string("ecdsa-sha2-nistp256"); caWire.string("nistp256"); caWire.string(ca.publicKey.x963Representation)
let directory = URL(fileURLWithPath: args[4], isDirectory: true)
try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
try certificate.write(to: directory.appendingPathComponent("leaf-cert.pub"), atomically: true, encoding: .utf8)
try ("ecdsa-sha2-nistp256 " + caWire.data.base64EncodedString() + "\n")
    .write(to: directory.appendingPathComponent("ca.pub"), atomically: true, encoding: .utf8)
print("Wrote leaf-cert.pub and ca.pub; CA private key discarded.")
