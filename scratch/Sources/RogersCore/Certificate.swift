import Foundation

// Spike encoder only: signing and key generation belong to the caller.
public struct SSHWire {
    public private(set) var data = Data()
    public init() {}
    public mutating func uint32(_ value: UInt32) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
    public mutating func uint64(_ value: UInt64) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
    public mutating func string(_ value: Data) {
        uint32(UInt32(value.count)); data.append(value)
    }
    public mutating func string(_ value: String) { string(Data(value.utf8)) }
    public mutating func positiveMPInt(_ value: Data) {
        var bytes = Data(value.drop(while: { $0 == 0 }))
        if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0, at: bytes.startIndex) }
        string(bytes)
    }
}

public enum CertificateError: Error { case invalidInput }

public enum ShellCertificate {
    public static let algorithm = "ssh-ed25519-cert-v01@openssh.com"

    public static func prefix(leaf: Data, caPoint: Data, nonce: Data, serial: UInt64,
                              requestID: String, principal: String, sourceAddress: String,
                              approvalTime: UInt64) throws -> Data {
        guard leaf.count == 32, caPoint.count == 65, caPoint.first == 4,
              nonce.count == 32, serial != 0, !requestID.isEmpty,
              !principal.isEmpty, !sourceAddress.isEmpty,
              approvalTime >= 60, approvalTime <= UInt64.max - 300 else {
            throw CertificateError.invalidInput
        }
        var ca = SSHWire()
        ca.string("ecdsa-sha2-nistp256"); ca.string("nistp256"); ca.string(caPoint)
        var principals = SSHWire(); principals.string(principal)
        var address = SSHWire(); address.string(sourceAddress)
        var options = SSHWire(); options.string("source-address"); options.string(address.data)
        var extensions = SSHWire(); extensions.string("permit-pty"); extensions.string(Data())
        var wire = SSHWire()
        wire.string(algorithm); wire.string(nonce); wire.string(leaf)
        wire.uint64(serial); wire.uint32(1); wire.string("rogers:" + requestID)
        wire.string(principals.data); wire.uint64(approvalTime - 60); wire.uint64(approvalTime + 300)
        wire.string(options.data); wire.string(extensions.data); wire.string(Data()); wire.string(ca.data)
        return wire.data
    }

    // CryptoKit's raw P-256 signature is fixed-width r || s, avoiding DER in this first spike.
    public static func authorizedKey(prefix: Data, rawSignature: Data) throws -> String {
        guard rawSignature.count == 64,
              rawSignature.prefix(32).contains(where: { $0 != 0 }),
              rawSignature.suffix(32).contains(where: { $0 != 0 }) else {
            throw CertificateError.invalidInput
        }
        var scalars = SSHWire()
        scalars.positiveMPInt(Data(rawSignature.prefix(32)))
        scalars.positiveMPInt(Data(rawSignature.suffix(32)))
        var signature = SSHWire()
        signature.string("ecdsa-sha2-nistp256"); signature.string(scalars.data)
        var tail = SSHWire(); tail.string(signature.data)
        return algorithm + " " + (prefix + tail.data).base64EncodedString() + "\n"
    }
}
