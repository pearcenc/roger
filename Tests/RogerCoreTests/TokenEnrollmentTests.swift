import Foundation
import Testing
@testable import RogerCore

@Test func serviceAccountTokenEnrollmentSyntaxIsExact() {
    #expect(ServiceAccountTokenFormat.isValid("ops_" + String(repeating: "a", count: 16)))
    #expect(ServiceAccountTokenFormat.isValid("ops_" + String(repeating: "a", count: 8188)))
    for token in ["ops_" + String(repeating: "a", count: 15), "ops_" + String(repeating: "a", count: 8189),
                  "OPS_" + String(repeating: "a", count: 20), "personal-account-password", "",
                  " ops_" + String(repeating: "a", count: 20), "ops_" + String(repeating: "a", count: 20) + "\n"] {
        #expect(!ServiceAccountTokenFormat.isValid(token))
    }
    for whitespace in [" ", "\t", "\r", "\n", "\u{0085}", "\u{00a0}", "\u{2028}", "\u{2029}", "\u{3000}"] {
        #expect(!ServiceAccountTokenFormat.isValid("ops_" + String(repeating: "a", count: 20) + whitespace))
    }
    // The bound is UTF-8 bytes, not Swift graphemes; input is never trimmed.
    #expect(ServiceAccountTokenFormat.isValid("ops_" + String(repeating: "é", count: 4094)))
    #expect(!ServiceAccountTokenFormat.isValid("ops_" + String(repeating: "é", count: 4095)))
}

@Test func tokenReplacementAuthorizationIsBoundedAndOneUse() {
    let now = ContinuousClock.now
    let generation = UUID()
    var gate = TokenReplacementAuthorization()
    let permit = gate.approve(entryID: "vault", generation: generation, now: now)
    let allowed = gate.consume(permit, entryID: "vault", generation: generation, now: now.advanced(by: .seconds(59)))
    let replay = gate.consume(permit, entryID: "vault", generation: generation, now: now.advanced(by: .seconds(59)))
    #expect(allowed)
    #expect(!replay)
    let expired = gate.approve(entryID: "vault", generation: generation, now: now)
    let late = gate.consume(expired, entryID: "vault", generation: generation, now: now.advanced(by: .seconds(60)))
    #expect(!late)
}

@Test func tokenReplacementApprovalCannotMoveAcrossEntriesOrGenerations() {
    let generation = UUID()
    for mismatch in 0..<3 {
        var gate = TokenReplacementAuthorization()
        let permit = gate.approve(entryID: "vault", generation: generation)
        let wrong = gate.consume(mismatch == 0 ? UUID() : permit,
                                 entryID: mismatch == 1 ? "other" : "vault",
                                 generation: mismatch == 2 ? UUID() : generation)
        let replay = gate.consume(permit, entryID: "vault", generation: generation)
        #expect(!wrong)
        #expect(!replay)
    }
    var gate = TokenReplacementAuthorization()
    let cancelled = gate.approve(entryID: "vault", generation: generation)
    gate.clear()
    let rejected = gate.consume(cancelled, entryID: "vault", generation: generation)
    #expect(!rejected)
    let old = gate.approve(entryID: "vault", generation: generation)
    let new = gate.approve(entryID: "vault", generation: generation)
    #expect(old != new)
    let current = gate.consume(new, entryID: "vault", generation: generation)
    let superseded = gate.consume(old, entryID: "vault", generation: generation)
    #expect(current)
    #expect(!superseded)
}
