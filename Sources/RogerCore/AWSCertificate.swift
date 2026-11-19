import CryptoKit
import Foundation

/// Roger's fixed X.509 shape. This API never signs caller-supplied DER.
public struct AWSCertificatePlan: Codable, Sendable {
    public let generation: String
    public let ou: String
    public let caPoint: Data
    public let authenticationPoint: Data
    public let caSerial: Data
    public let leafSerial: Data
    public let notBefore: UInt64
    public let caNotAfter: UInt64
    public let leafNotAfter: UInt64
    public let renewedLeafNotBefore: UInt64?
    public var leafNotBefore: UInt64 { renewedLeafNotBefore ?? notBefore }

    public func nextLeafExpiry(at now: UInt64) -> UInt64? {
        guard notBefore <= now, now < caNotAfter else { return nil }
        let expiry = min(caNotAfter, now + 90 * 86400 - 300)
        return expiry > leafNotAfter ? expiry : nil
    }

    public func renewingLeaf(serial: Data, at now: UInt64) throws -> Self {
        guard let expiry = nextLeafExpiry(at: now), serial != leafSerial else { throw WireError.invalid }
        return try Self(generation: generation, ou: ou, caPoint: caPoint,
                        authenticationPoint: authenticationPoint, caSerial: caSerial, leafSerial: serial,
                        notBefore: notBefore, caNotAfter: caNotAfter, leafNotAfter: expiry,
                        renewedLeafNotBefore: max(notBefore, now - 300))
    }

    public init(generation: String, ou: String, caPoint: Data, authenticationPoint: Data,
                caSerial: Data, leafSerial: Data, notBefore: UInt64,
                caNotAfter: UInt64, leafNotAfter: UInt64, renewedLeafNotBefore: UInt64? = nil) throws {
        self.generation = generation; self.ou = ou; self.caPoint = caPoint
        self.authenticationPoint = authenticationPoint; self.caSerial = caSerial
        self.leafSerial = leafSerial; self.notBefore = notBefore
        self.caNotAfter = caNotAfter; self.leafNotAfter = leafNotAfter
        self.renewedLeafNotBefore = renewedLeafNotBefore
        try validate()
    }
    public func validate() throws {
        guard generation.wholeMatch(of: /[0-9a-f]{32}/) != nil,
              !ou.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              (1...64).contains(ou.utf8.count), CertificateIntent.reason(ou),
              caPoint != authenticationPoint,
              notBefore >= 1_577_836_800, caNotAfter <= 253_402_300_799,
              notBefore <= leafNotBefore, leafNotBefore < leafNotAfter, leafNotAfter <= caNotAfter,
              caNotAfter - notBefore <= 5 * 366 * 86400,
              leafNotAfter - leafNotBefore <= 90 * 86400,
              caSerial != leafSerial else { throw WireError.invalid }
        for serial in [caSerial, leafSerial] {
            guard (1...20).contains(serial.count), serial.first != 0,
                  serial.count < 20 || serial.first! < 128 else { throw WireError.invalid }
        }
        _ = try P256.Signing.PublicKey(x963Representation: caPoint)
        _ = try P256.Signing.PublicKey(x963Representation: authenticationPoint)
    }
    private var algorithm: Data { DER.sequence(DER.oid([0x2a,0x86,0x48,0xce,0x3d,4,3,2])) }
    private func name(ca: Bool) -> Data {
        let cn = (ca ? "roger-ca-" : "roger-") + generation
        return DER.sequence(DER.set(DER.sequence(DER.oid([0x55,4,3]) + DER.value(12, Data(cn.utf8)))) +
            DER.set(DER.sequence(DER.oid([0x55,4,11]) + DER.value(12, Data(ou.utf8)))))
    }
    private func extensionValue(_ id: UInt8, critical: Bool = false, _ value: Data) -> Data {
        DER.sequence(DER.oid([0x55,0x1d,id]) + (critical ? Data([1,1,0xff]) : Data()) + DER.value(4, value))
    }
    private var caID: Data { Data(SHA256.hash(data: caPoint)) }
    public func tbs(ca: Bool) throws -> Data {
        try validate()
        let point = ca ? caPoint : authenticationPoint
        let spki = DER.sequence(DER.sequence(DER.oid([0x2a,0x86,0x48,0xce,0x3d,2,1]) +
            DER.oid([0x2a,0x86,0x48,0xce,0x3d,3,1,7])) + DER.value(3, Data([0]) + point))
        let constraints = ca ? DER.sequence(Data([1,1,0xff,2,1,0])) : DER.sequence(Data())
        let extensions = extensionValue(19, critical: true, constraints) +
            extensionValue(15, critical: true, DER.value(3, ca ? Data([2,4]) : Data([7,0x80]))) +
            extensionValue(14, DER.value(4, ca ? caID : Data(SHA256.hash(data: point)))) +
            extensionValue(35, DER.sequence(DER.value(0x80, caID)))
        return DER.sequence(DER.value(0xa0, Data([2,1,2])) + DER.integer(ca ? caSerial : leafSerial) +
            algorithm + name(ca: true) + DER.sequence(DER.time(ca ? notBefore : leafNotBefore) + DER.time(ca ? caNotAfter : leafNotAfter)) +
            name(ca: ca) + spki + DER.value(0xa3, DER.sequence(extensions)))
    }
    public func certificate(ca: Bool, signature: Data) throws -> Data {
        let body = try tbs(ca: ca)
        let checked = try P256Signature(der: signature)
        guard try checked.verify(message: body, publicKey: SSHPublicKey(p256: caPoint)) else { throw WireError.invalid }
        return DER.sequence(body + algorithm + DER.value(3, Data([0]) + signature))
    }
    /// Rebuild the entire fixed template and verify the exact signature. Imported
    /// extensions, issuers, names, keys or noncanonical lengths cannot survive.
    public func validateCertificate(_ bytes: Data, ca: Bool) throws {
        var outer = DER.Reader(bytes)
        var content = DER.Reader(try outer.read(0x30)); try outer.end()
        _ = try content.read(0x30); _ = try content.read(0x30)
        let bits = try content.read(3); try content.end()
        guard bits.first == 0, try certificate(ca: ca, signature: Data(bits.dropFirst())) == bytes else { throw WireError.invalid }
    }
    public static func pem(_ certificate: Data) -> String {
        let base64 = Array(certificate.base64EncodedString())
        let lines = stride(from: 0, to: base64.count, by: 64).map { String(base64[$0..<min($0 + 64, base64.count)]) }
        return "-----BEGIN CERTIFICATE-----\n" + lines.joined(separator: "\n") + "\n-----END CERTIFICATE-----\n"
    }
}

private enum DER {
    static func value(_ tag: UInt8, _ body: Data) -> Data {
        var length = body.count
        var bytes = Data()
        if length < 128 { bytes.append(UInt8(length)) }
        else {
            while length > 0 { bytes.insert(UInt8(length & 255), at: 0); length >>= 8 }
            bytes.insert(0x80 | UInt8(bytes.count), at: 0)
        }
        return Data([tag]) + bytes + body
    }
    static func sequence(_ body: Data) -> Data { value(0x30, body) }
    static func set(_ body: Data) -> Data { value(0x31, body) }
    static func oid(_ bytes: [UInt8]) -> Data { value(6, Data(bytes)) }
    static func integer(_ magnitude: Data) -> Data {
        value(2, (magnitude.first! & 128 != 0 ? Data([0]) : Data()) + magnitude)
    }
    static func time(_ seconds: UInt64) -> Data {
        let date = Date(timeIntervalSince1970: TimeInterval(seconds))
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0); f.calendar = Calendar(identifier: .gregorian)
        let generalized = seconds >= 2_524_608_000 // 2050-01-01
        f.dateFormat = generalized ? "yyyyMMddHHmmss'Z'" : "yyMMddHHmmss'Z'"
        return value(generalized ? 24 : 23, Data(f.string(from: date).utf8))
    }
    struct Reader {
        let bytes: [UInt8]
        var offset = 0
        init(_ data: Data) { bytes = Array(data) }
        mutating func read(_ tag: UInt8) throws -> Data {
            guard offset + 2 <= bytes.count, bytes[offset] == tag else { throw WireError.invalid }
            offset += 1
            var length = Int(bytes[offset]); offset += 1
            if length & 128 != 0 {
                let count = length & 127
                guard (1...4).contains(count), offset + count <= bytes.count, bytes[offset] != 0 else { throw WireError.invalid }
                length = 0
                for _ in 0..<count { length = length * 256 + Int(bytes[offset]); offset += 1 }
                guard length >= 128 else { throw WireError.invalid }
            }
            guard length <= bytes.count - offset else { throw WireError.invalid }
            defer { offset += length }
            return Data(bytes[offset..<offset + length])
        }
        func end() throws { guard offset == bytes.count else { throw WireError.invalid } }
    }
}
