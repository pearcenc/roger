import CryptoKit
import Foundation
import Security
import Testing
@testable import RogerCore

private let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()
private func fixture(_ path: String) -> URL { root.appendingPathComponent("fixtures/" + path) }
private func fixtureText(_ path: String) throws -> String { try String(contentsOf: fixture(path), encoding: .utf8) }
private func hex(_ text: String) throws -> Data {
    let characters = Array(text)
    guard characters.count % 2 == 0 else { throw WireError.invalid }
    return try Data(stride(from: 0, to: characters.count, by: 2).map {
        try #require(UInt8(String(characters[$0...$0+1]), radix: 16))
    })
}

/// Software Security.framework CA; private bytes are neither exported nor saved.
private struct SoftwareCA {
    let key: SecKey
    let publicKey: SSHPublicKey
    init() throws {
        var error: Unmanaged<CFError>?
        key = try #require(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
        ] as CFDictionary, &error))
        let publicKeyRef = try #require(SecKeyCopyPublicKey(key))
        let bytes = try #require(SecKeyCopyExternalRepresentation(publicKeyRef, &error)) as Data
        publicKey = try SSHPublicKey(p256: bytes)
    }
    func sign(_ prefix: Data) throws -> Data {
        var error: Unmanaged<CFError>?
        return try #require(SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256,
                                                prefix as CFData, &error)) as Data
    }
}

private func freshPrefix(ca: SSHPublicKey, leaf: SSHPublicKey? = nil,
                         principalPrefix: String = "example:test-host",
                         sources: [String] = ["0.0.0.0/0"], approvalTime: UInt64? = nil) throws -> SSHCertificatePrefix {
    try SSHCertificatePrefix(requestId: "0123456789abcdef0123456789abcdef",
                             leafKey: leaf ?? SSHPublicKey(text: fixtureText("leaf.pub")),
                             principalPrefix: principalPrefix, account: SSHAccount("agent"),
                             sources: SourceAddresses(sources),
                             approvalTime: approvalTime ?? UInt64(Date().timeIntervalSince1970), caKey: ca)
}

@Test func publicKeyBlobs() throws {
    for name in ["ca.pub", "leaf.pub"] {
        let key = try SSHPublicKey(text: fixtureText(name))
        #expect(try SSHPublicKey(blob: key.blob) == key)
        #expect(try SSHPublicKey(text: key.text) == key)
        #expect(throws: (any Error).self) { try SSHPublicKey(blob: key.blob + Data([0])) }
        #expect(throws: (any Error).self) { try SSHPublicKey(blob: Data(key.blob.dropLast())) }
        let other = key.algorithm == "ssh-ed25519" ? "ecdsa-sha2-nistp256" : "ssh-ed25519"
        #expect(throws: (any Error).self) { try SSHPublicKey(text: other + " " + key.blob.base64EncodedString()) }
    }
    for count in [0,31,33,64] {
        #expect(throws: (any Error).self) { try SSHPublicKey(ed25519: Data(repeating: 1, count: count)) }
    }
    for point in [Data(repeating: 0, count: 65), Data([4]) + Data(repeating: 0, count: 64), Data([2]) + Data(repeating: 1, count: 32)] {
        #expect(throws: (any Error).self) { try SSHPublicKey(p256: point) }
    }
    for text in ["-----BEGIN OPENSSH PRIVATE KEY-----\n", "ssh-rsa AAAA", "ssh-ed25519 AAAA\nssh-ed25519 AAAA", String(repeating: "a", count: 8193)] {
        #expect(throws: (any Error).self) { try SSHPublicKey(text: text) }
    }
}

@Test(.enabled(if: FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen")))
func fingerprintsMatchOpenSSH() throws {
    for name in ["ca.pub", "leaf.pub"] {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        process.arguments = ["-lf", fixture(name).path]
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        let bytes = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
        #expect(try String(decoding: bytes, as: UTF8.self).contains(SSHPublicKey(text: fixtureText(name)).fingerprint))
    }
}

@Test func derAndRawSignatures() throws {
    struct Entry: Decodable {
        var name: String; var derHex: String; var rMPIntHex: String?; var sMPIntHex: String?; var reject: Bool?
    }
    let entries = try JSONDecoder().decode([Entry].self, from: Data(contentsOf: fixture("der/signatures.json")))
    for entry in entries {
        let der = try hex(entry.derHex)
        if entry.reject == true {
            #expect(throws: (any Error).self, "\(entry.name)") { try P256Signature(der: der) }
        } else {
            let signature = try P256Signature(der: der)
            let expected = try hex(#require(entry.rMPIntHex)) + hex(#require(entry.sMPIntHex))
            #expect(try signature.sshBlob == expected)
            #expect(try P256Signature(sshBlob: expected).rawRepresentation == signature.rawRepresentation)
        }
    }
    for count in [0, 63, 65] {
        #expect(throws: (any Error).self) { try P256Signature(rawRepresentation: Data(repeating: 1, count: count)) }
    }
    let order = try hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
    let one = Data(repeating: 0, count: 31) + Data([1])
    for invalid in [Data(repeating: 0, count: 32), order, Data(repeating: 255, count: 32)] {
        #expect(throws: (any Error).self) { try P256Signature(rawRepresentation: invalid + one) }
        #expect(throws: (any Error).self) { try P256Signature(rawRepresentation: one + invalid) }
    }
    var less = order
    less[less.count - 1] -= 1
    _ = try P256Signature(rawRepresentation: less + one)
    let valid = try P256Signature(rawRepresentation: one + one)
    #expect(throws: (any Error).self) { try P256Signature(sshBlob: valid.sshBlob + Data([0])) }
}

@Test func strictCertificateFixtures() throws {
    for name in ["one-source", "several-sources"] {
        let cert = try SSHCertificate(text: fixtureText("certs/valid/\(name).pub"))
        #expect(try SSHCertificate(blob: cert.blob).contents == cert.contents)
        #expect(try SSHCertificate(text: cert.text).blob == cert.blob)
        #expect(cert.contents.principal == "example:test-host:agent")
        #expect(cert.contents.requestId == "0123456789abcdef0123456789abcdef")
    }
    let cases = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: fixture("certs/malformed/expected.json")))
    for (name, _) in cases {
        #expect(throws: (any Error).self, "\(name)") { try SSHCertificate(text: fixtureText("certs/malformed/" + name)) }
    }
    #expect(throws: (any Error).self) { try SSHCertificate(blob: Data(repeating: 0, count: 4097)) }
    #expect(throws: (any Error).self) { try SSHCertificate(text: "ssh-ed25519 " + Data(repeating: 0, count: 4097).base64EncodedString()) }
}

@Test func fixedCertificatePrefix() throws {
    for name in ["one-source", "several-sources"] {
        let reference = try SSHCertificate(text: fixtureText("certs/valid/\(name).pub")).contents
        var calls = 0
        let prefix = try SSHCertificatePrefix(
            requestId: reference.requestId, leafKey: reference.leafKey,
            principalPrefix: "example:test-host", account: SSHAccount("agent"),
            sources: reference.sources, approvalTime: reference.validAfter + 60, caKey: reference.caKey,
            randomBytes: { count in
                calls += 1
                if count == 32 { return reference.nonce }
                var wire = SSHWireEncoder()
                wire.uint64(calls == 2 ? 0 : reference.serial)
                return wire.data
            })
        #expect(calls == 3) // A zero serial is drawn again.
        #expect(prefix.data == (try Data(contentsOf: fixture("certs/prefix/\(name).bin"))))
        #expect(prefix.contents.validAfter == reference.validAfter)
        #expect(prefix.contents.validBefore == reference.validAfter + 360)
        #expect(prefix.contents.sources.values == reference.sources.values)
        for count in 0..<prefix.data.count {
            #expect(throws: (any Error).self) { try SSHCertificate.decodePrefix(Data(prefix.data.prefix(count))) }
        }
        #expect(throws: (any Error).self) { try SSHCertificate.decodePrefix(prefix.data + Data([0])) }
    }
}

@Test func softwareCASigning() throws {
    let ca = try SoftwareCA()
    let prefix = try freshPrefix(ca: ca.publicKey)
    let certificate = try prefix.sign(usingDER: ca.sign)
    #expect(certificate.contents == prefix.contents)
    let wrong = try SoftwareCA()
    #expect(throws: (any Error).self) { try prefix.sign(usingDER: wrong.sign) }
    #expect(throws: (any Error).self) { try prefix.sign { try ca.sign($0 + Data([0])) } }
    #expect(throws: (any Error).self) { try prefix.sign { _ in Data([0]) } }
}

/// IOP-003 conversion stress. When the manual interop script supplies a leaf
/// public key and output directory, export the public CA and 1000 certificates
/// for independent Go and sshd verification. No CA private key is ever saved.
@Test func securityFrameworkSignatureStress() throws {
    let ca = try SoftwareCA()
    var leaf: SSHPublicKey?
    let environment = ProcessInfo.processInfo.environment
    if let path = environment["ROGER_INTEROP_LEAF"] {
        leaf = try SSHPublicKey(text: String(contentsOfFile: path, encoding: .utf8))
    }
    let prefix = try freshPrefix(ca: ca.publicKey, leaf: leaf)
    let output = environment["ROGER_INTEROP_OUTPUT"].map { URL(fileURLWithPath: $0) }
    if let output {
        try (ca.publicKey.text + "\n").write(to: output.appendingPathComponent("ca.pub"), atomically: true, encoding: .utf8)
    }
    if let output {
        let wrongCA = try SoftwareCA()
        let untrusted = try freshPrefix(ca: wrongCA.publicKey, leaf: leaf).sign(usingDER: wrongCA.sign)
        try (untrusted.text + "\n").write(to: output.appendingPathComponent("wrong-ca.pub"), atomically: true, encoding: .utf8)
        for (name, host, sources, time) in [
            ("wrong-host", "example:other-host", ["0.0.0.0/0"], UInt64(Date().timeIntervalSince1970)),
            ("wrong-source", "example:test-host", ["192.0.2.0/24"], UInt64(Date().timeIntervalSince1970)),
            ("expired", "example:test-host", ["0.0.0.0/0"], UInt64(Date().timeIntervalSince1970) - 1000),
        ] {
            let certificate = try freshPrefix(ca: ca.publicKey, leaf: leaf, principalPrefix: host,
                                              sources: sources, approvalTime: time).sign(usingDER: ca.sign)
            try (certificate.text + "\n").write(to: output.appendingPathComponent(name + ".pub"), atomically: true, encoding: .utf8)
        }
    }
    if let output {
        let sources = try JSONDecoder().decode([String].self, from: Data((environment["ROGER_INTEROP_SOURCES"] ?? "[\"198.18.0.10/32\",\"198.18.0.11/32\"]").utf8))
        let scope = try freshPrefix(ca: ca.publicKey, leaf: leaf, sources: sources).sign(usingDER: ca.sign)
        try (scope.text + "\n").write(to: output.appendingPathComponent("scope.pub"), atomically: true, encoding: .utf8)
        // Test-only signing of deliberately non-Roger prefixes. No production
        // encoder exposes unknown options or caller-chosen validity windows.
        var decoder = try SSHWireDecoder(prefix.data, maximum: 4096)
        var fields: [Data] = []
        for width in [0,0,0,8,4,0,0,8,8,0,0,0,0] {
            let start = decoder.position
            switch width {
            case 8: _ = try decoder.uint64()
            case 4: _ = try decoder.uint32()
            default: _ = try decoder.string(maximum: 4096)
            }
            fields.append(prefix.data.subdata(in: start..<decoder.position))
        }
        func export(_ name: String, _ changed: [Data]) throws {
            let bytes = changed.reduce(Data(), +)
            let signature = try P256Signature(der: ca.sign(bytes))
            var envelope = SSHWireEncoder()
            try envelope.string("ecdsa-sha2-nistp256"); try envelope.string(signature.sshBlob)
            var tail = SSHWireEncoder(); try tail.string(envelope.data)
            let text = SSHCertificate.algorithm + " " + (bytes + tail.data).base64EncodedString() + "\n"
            try text.write(to: output.appendingPathComponent(name + ".pub"), atomically: true, encoding: .utf8)
        }
        var unknown = fields
        var option = SSHWireEncoder(); try option.string("roger-unknown"); try option.string(Data())
        var critical = SSHWireEncoder(); try critical.string(option.data + fields[9].dropFirst(4))
        unknown[9] = critical.data
        try export("unknown-critical", unknown)
    }
    var highBit = 0
    var short = 0
    for index in 0..<1000 {
        var certificate = try prefix.sign(usingDER: ca.sign)
        func shape(_ certificate: SSHCertificate) throws -> (Bool, Bool) {
            var tail = try SSHWireDecoder(Data(certificate.blob.dropFirst(prefix.data.count)), maximum: 256)
            var envelope = try SSHWireDecoder(tail.string(maximum: 128), maximum: 128)
            _ = try envelope.string(maximum: 32)
            let raw = try P256Signature(sshBlob: envelope.string(maximum: 74)).rawRepresentation
            return (raw[0] >= 128 || raw[32] >= 128, raw[0] == 0 || raw[32] == 0)
        }
        var flags = try shape(certificate)
        // Bound retries while ensuring the live set actually exercises both
        // conversion edges. Most runs already have both well before index 999.
        if index == 999 {
            for _ in 0..<4096 {
                if (highBit > 0 || flags.0) && (short > 0 || flags.1) { break }
                certificate = try prefix.sign(usingDER: ca.sign)
                flags = try shape(certificate)
            }
        }
        if flags.0 { highBit += 1 }
        if flags.1 { short += 1 }
        #expect(certificate.contents == prefix.contents)
        if let output {
            try (certificate.text + "\n").write(to: output.appendingPathComponent("cert-\(index).pub"), atomically: true, encoding: .utf8)
        }
    }
    #expect(highBit > 0 && short > 0)
    if let output {
        try JSONEncoder().encode(["highBit": highBit, "short": short, "total": 1000])
            .write(to: output.appendingPathComponent("signature-shapes.json"))
    }
}

@Test func invalidIssuanceFields() throws {
    let ca = try SoftwareCA()
    let leaf = try SSHPublicKey(text: fixtureText("leaf.pub"))
    for (id, host, time) in [
        ("INVALID", "example:test-host", UInt64(1000)),
        (String(repeating: "a", count: 32), "", UInt64(1000)),
        (String(repeating: "a", count: 32), "host,name", UInt64(1000)),
        (String(repeating: "a", count: 32), String(repeating: "h", count: 223), UInt64(1000)),
        (String(repeating: "a", count: 32), "example:test-host", UInt64(59)),
        (String(repeating: "a", count: 32), "example:test-host", UInt64.max),
    ] {
        #expect(throws: (any Error).self) {
            try SSHCertificatePrefix(requestId: id, leafKey: leaf, principalPrefix: host,
                                     account: SSHAccount("agent"), sources: SourceAddresses(["0.0.0.0/0"]),
                                     approvalTime: time, caKey: ca.publicKey)
        }
    }
    #expect(throws: (any Error).self) {
        try SSHCertificatePrefix(requestId: String(repeating: "a", count: 32), leafKey: leaf,
                                 principalPrefix: "example:test-host", account: SSHAccount("agent"),
                                 sources: SourceAddresses(["0.0.0.0/0"]), approvalTime: 1000,
                                 caKey: ca.publicKey, randomBytes: { _ in Data() })
    }
}

/// Sign malformed test prefixes with a genuine software CA, so that a shape
/// rejection cannot accidentally be satisfied only by signature verification.
@Test func signedMalformedCertificates() throws {
    let ca = try SoftwareCA()
    let prefix = try freshPrefix(ca: ca.publicKey)
    var decoder = try SSHWireDecoder(prefix.data, maximum: 4096)
    var fields: [Data] = []
    for width in [0,0,0,8,4,0,0,8,8,0,0,0,0] {
        let start = decoder.position
        switch width {
        case 8: _ = try decoder.uint64()
        case 4: _ = try decoder.uint32()
        default: _ = try decoder.string(maximum: 4096)
        }
        fields.append(prefix.data.subdata(in: start..<decoder.position))
    }
    func string(_ value: Data) throws -> Data {
        var e = SSHWireEncoder(); try e.string(value); return e.data
    }
    func option(_ name: String, _ value: Data) throws -> Data {
        var e = SSHWireEncoder(); try e.string(name); try e.string(value)
        return try string(e.data)
    }
    let empty = try string(Data())
    var two = SSHWireEncoder()
    try two.string("host:agent"); try two.string("other:agent")
    let mutations: [(Int, Data)] = try [
        (0, string(Data("ssh-rsa-cert-v01@openssh.com".utf8))),
        (1, string(Data(repeating: 0, count: 31))),
        (2, string(Data(repeating: 0, count: 31))),
        (3, Data(repeating: 0, count: 8)),
        (4, Data([0,0,0,2])),
        (5, string(Data("roger:invalid".utf8))),
        (6, empty), (6, string(two.data)),
        (8, Data(repeating: 0, count: 8)),
        (9, empty), (10, empty), (11, string(Data([1]))),
        (12, string(prefix.contents.leafKey.blob)),
        (9, option("source-address", Data("0.0.0.0/0".utf8))),
        (9, option("source-address", string(Data("192.0.2.1/24".utf8)))),
        (10, option("permit-pty", string(Data()))),
        (10, option("permit-user-rc", Data())),
        (10, option("permit-agent-forwarding", Data())),
        (10, option("permit-X11-forwarding", Data())),
        (9, option("force-command", string(Data("true".utf8)))),
        (9, option("max-uses", string(Data("1".utf8)))),
    ]
    for (index, replacement) in mutations {
        var edited = fields
        edited[index] = replacement
        let badPrefix = edited.reduce(Data(), +)
        let signature = try P256Signature(der: ca.sign(badPrefix))
        #expect(try signature.verify(message: badPrefix, publicKey: ca.publicKey))
        var envelope = SSHWireEncoder()
        try envelope.string("ecdsa-sha2-nistp256")
        try envelope.string(signature.sshBlob)
        var tail = SSHWireEncoder()
        try tail.string(envelope.data)
        #expect(throws: (any Error).self) { try SSHCertificate(blob: badPrefix + tail.data) }
    }
}

/// Test-only short lifetime for IOP-009. Production issuance always uses the
/// fixed 300-second forward window. Run immediately before the live expiry test.
@Test func writeExpiryCertificate() throws {
    let env = ProcessInfo.processInfo.environment
    guard let directory = env["ROGER_INTEROP_OUTPUT"], let path = env["ROGER_INTEROP_LEAF"] else { return }
    let output = URL(fileURLWithPath: directory)
    let ca = try SoftwareCA()
    let leaf = try SSHPublicKey(text: String(contentsOfFile: path, encoding: .utf8))
    let prefix = try freshPrefix(ca: ca.publicKey, leaf: leaf)
    var decoder = try SSHWireDecoder(prefix.data, maximum: 4096)
    for width in [0,0,0,8,4,0,0,8] {
        switch width {
        case 8: _ = try decoder.uint64()
        case 4: _ = try decoder.uint32()
        default: _ = try decoder.string(maximum: 4096)
        }
    }
    let start = decoder.position
    _ = try decoder.uint64()
    var time = SSHWireEncoder(); time.uint64(UInt64(Date().timeIntervalSince1970) + 10)
    let bytes = prefix.data.prefix(start) + time.data + prefix.data.dropFirst(decoder.position)
    let signature = try P256Signature(der: ca.sign(bytes))
    var envelope = SSHWireEncoder(); try envelope.string("ecdsa-sha2-nistp256"); try envelope.string(signature.sshBlob)
    var tail = SSHWireEncoder(); try tail.string(envelope.data)
    let cert = try SSHCertificate(blob: bytes + tail.data)
    try (cert.text + "\n").write(to: output.appendingPathComponent("short-lived.pub"), atomically: true, encoding: .utf8)
    try (ca.publicKey.text + "\n").write(to: output.appendingPathComponent("short-ca.pub"), atomically: true, encoding: .utf8)
}
