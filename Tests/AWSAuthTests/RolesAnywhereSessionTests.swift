import CryptoKit
import Foundation
import Testing
@testable import AWSAuth

@Test func awsRolesAnywhereSerialDecimalIsExact() throws {
    #expect(try AWSRolesAnywhereSessions.decimal(Data([1])) == "1")
    #expect(try AWSRolesAnywhereSessions.decimal(Data([0xff])) == "255")
    #expect(try AWSRolesAnywhereSessions.decimal(Data(repeating: 0xff, count: 16)) ==
            "340282366920938463463374607431768211455")
    #expect(try AWSRolesAnywhereSessions.decimal(Data(repeating: 0xff, count: 20)) ==
            "1461501637330902918203684832716283019655932542975")
    #expect(throws: AWSProviderFailure.invalidConfiguration) {
        try AWSRolesAnywhereSessions.decimal(Data())
    }
    #expect(throws: AWSProviderFailure.invalidConfiguration) {
        try AWSRolesAnywhereSessions.decimal(Data([0, 1]))
    }
}

@Test func awsCanonicalRequestSortsAndBindsEveryField() throws {
    let body = Data(#"{"durationSeconds":900}"#.utf8)
    let result = try AWSCanonicalRequest.canonical(method: "POST", path: "/sessions",
        headers: [("x-amz-x509", "Y2VydA=="), ("host", "rolesanywhere.us-east-2.amazonaws.com"),
                  ("content-type", "application/json"), ("x-amz-date", "20261118T123456Z")], body: body)
    #expect(result.names == "content-type;host;x-amz-date;x-amz-x509")
    let text = String(decoding: result.request, as: UTF8.self)
    #expect(text == "POST\n/sessions\n\ncontent-type:application/json\nhost:rolesanywhere.us-east-2.amazonaws.com\nx-amz-date:20261118T123456Z\nx-amz-x509:Y2VydA==\n\ncontent-type;host;x-amz-date;x-amz-x509\n" + AWSCanonicalRequest.hash(body))
    #expect(throws: AWSProviderFailure.invalidConfiguration) {
        try AWSCanonicalRequest.canonical(method: "POST", path: "/sessions",
            headers: [("host", "a"), ("host", "b")], body: body)
    }
}

@Test func awsSessionCredentialDiagnosticsAreRedacted() {
    let value = AWSSessionCredentials(accessKeyId: "CANARY-ACCESS", secretAccessKey: "CANARY-SECRET",
        sessionToken: "CANARY-TOKEN", expiration: 1_800_000_000, roleArn: "arn:aws:iam::123456789012:role/Test")
    #expect(!String(describing: value).contains("CANARY"))
    #expect(!String(reflecting: value).contains("CANARY"))
}
