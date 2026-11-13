import Testing
@testable import RogersCore

@Test func optionalRestrictionsAllowExplicitRequests() throws {
    try RequestedAccess.validate(account: "deploy", principal: "deploy@test", sources: "10.0.0.0/24,192.168.1.2/32")
    try RequestedAccess.validate(account: "root", principal: "root@test", sources: "0.0.0.0/0")
}
@Test func multipleUsersAndContainedCIDRs() throws {
    for account in ["deploy", "admin"] {
        try RequestedAccess.validate(account: account, principal: "test", sources: "10.1.0.0/16,192.168.1.2/32",
            allowedAccounts: ["deploy", "admin"], allowedSourceCIDRs: ["10.0.0.0/8", "192.168.1.0/24"])
    }
    #expect(throws: CertificateError.self) {
        try RequestedAccess.validate(account: "root", principal: "test", sources: "10.0.0.1/32", allowedAccounts: ["deploy"])
    }
    for source in ["0.0.0.0/0", "10.0.0.1/32,172.16.0.1/32"] {
        #expect(throws: CertificateError.self) {
            try RequestedAccess.validate(account: "deploy", principal: "test", sources: source, allowedSourceCIDRs: ["10.0.0.0/8"])
        }
    }
}
@Test func emptyAllowlistAndInvalidInputsFailClosed() {
    #expect(throws: CertificateError.self) { try RequestedAccess.validate(account: "deploy", principal: "test", sources: "10.0.0.1/32", allowedAccounts: []) }
    #expect(throws: CertificateError.self) { try RequestedAccess.validate(account: "deploy", principal: "test", sources: "10.0.0.1/32", allowedSourceCIDRs: []) }
    for source in ["", "10.0.0.1/24", "10.0.0.1/33", "10.0.0.1/32,", "010.0.0.1/32", "::1/128"] {
        #expect(!RequestedAccess.validSources(source))
    }
    #expect(throws: CertificateError.self) { try RequestedAccess.validate(account: "-bad", principal: "test", sources: "10.0.0.1/32") }
}
