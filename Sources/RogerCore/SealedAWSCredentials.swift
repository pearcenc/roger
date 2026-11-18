import CryptoKit
import Foundation

/// Request-bound HPKE for an AWS credential result. This grants no authority;
/// callers must verify current local trust before provider use and sealing.
public enum SealedAWSCredentials {
    private static let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly

    public static func seal(_ plaintext: Data, request: AWSIntentFields) throws -> Data {
        let intent = try AWSIntent(request)
        guard plaintext.count <= SealedSecret.maximumPlaintextBytes else { throw WireError.invalid }
        let key = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: request.recipientKey)
        var sender = try HPKE.Sender(recipientKey: key, ciphersuite: suite, info: intent.sealingInfo)
        return try sender.encapsulatedKey + sender.seal(plaintext, authenticating: Data())
    }

    public static func open(_ sealed: Data, request: AWSIntentFields,
                            privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> Data {
        let intent = try AWSIntent(request)
        guard (SealedSecret.overheadBytes...(SealedSecret.maximumPlaintextBytes + SealedSecret.overheadBytes)).contains(sealed.count),
              privateKey.publicKey.rawRepresentation == request.recipientKey else { throw WireError.invalid }
        var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: suite,
                                          info: intent.sealingInfo, encapsulatedKey: Data(sealed.prefix(32)))
        return try recipient.open(sealed.dropFirst(32), authenticating: Data())
    }
}
