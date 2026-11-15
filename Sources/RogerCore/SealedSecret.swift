import CryptoKit
import Foundation

/// PRO-050 single-shot base-mode HPKE. This does not authenticate the sender or
/// authorize a read. Call only after verifying the request and projecting it.
public enum SealedSecret {
    public static let maximumPlaintextBytes = 32 * 1024
    public static let overheadBytes = 32 + 16
    private static let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly

    public static func seal(_ plaintext: Data, request: SecretIntentFields) throws -> Data {
        let intent = try SecretIntent(request)
        guard plaintext.count <= maximumPlaintextBytes else { throw WireError.invalid }
        let key = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: request.recipientKey)
        var sender = try HPKE.Sender(recipientKey: key, ciphersuite: suite, info: intent.sealingInfo)
        return try sender.encapsulatedKey + sender.seal(plaintext, authenticating: Data())
    }

    /// The private key belongs to this request and must remain in memory only.
    /// Callers must still strictly validate the opened JSON before using it.
    public static func open(_ sealed: Data, request: SecretIntentFields,
                            privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> Data {
        let intent = try SecretIntent(request)
        guard (overheadBytes...(maximumPlaintextBytes + overheadBytes)).contains(sealed.count),
              privateKey.publicKey.rawRepresentation == request.recipientKey else { throw WireError.invalid }
        var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: suite,
                                          info: intent.sealingInfo, encapsulatedKey: Data(sealed.prefix(32)))
        return try recipient.open(sealed.dropFirst(32), authenticating: Data())
    }
}
