import Foundation

public enum Ed25519PublicKey {
    public static func parse(_ text: String) throws -> Data {
        guard text.utf8.count <= 4096 else { throw CertificateError.invalidInput }
        let fields = text.split(whereSeparator: { $0.isWhitespace })
        guard fields.count >= 2, fields[0] == "ssh-ed25519",
              let blob = Data(base64Encoded: String(fields[1])), blob.count == 51,
              blob.prefix(19) == Data([0, 0, 0, 11]) + Data("ssh-ed25519".utf8) + Data([0, 0, 0, 32]) else {
            throw CertificateError.invalidInput
        }
        return Data(blob.suffix(32))
    }
}
