import Testing
@testable import Roger

@Test func firstReviewAndManualSelectionNeedNoDelay() {
    var transition = ApprovalReviewTransition()
    let first = ApprovalReviewTransition.Review(id: .certificate("first"), expiresAt: 10)
    let second = ApprovalReviewTransition.Review(id: .secret("second"), expiresAt: 20)

    transition.show(first, previousEnd: nil)
    #expect(transition.permitsDecision(for: first))
    #expect(!transition.permitsDecision(for: second))

    transition.show(nil, previousEnd: nil)
    #expect(!transition.permitsDecision(for: first))
    transition.show(second, previousEnd: nil)
    #expect(transition.permitsDecision(for: second))
    #expect(transition.notice == nil)
}

@Test(arguments: [
    ApprovalReviewTransition.End.expired, .decided, .unavailable,
])
func replacementBlocksDecisionsUntilItsOwnDelayEnds(reason: ApprovalReviewTransition.End) throws {
    var transition = ApprovalReviewTransition()
    let first = ApprovalReviewTransition.Review(id: .certificate("first"), expiresAt: 10)
    let second = ApprovalReviewTransition.Review(id: .secret("second"), expiresAt: 20)

    transition.show(first, previousEnd: nil)
    transition.show(second, previousEnd: reason)
    let delay = try #require(transition.delay)
    #expect(transition.notice == reason.message + " Showing a different request.")
    #expect(!transition.permitsDecision(for: first))
    #expect(!transition.permitsDecision(for: second))

    transition.finishDelay(delay)
    #expect(transition.permitsDecision(for: second))
    #expect(!transition.permitsDecision(for: first))
    #expect(transition.notice != nil)
    transition.clearNotice()
    #expect(transition.notice == nil)
}

@Test func anotherReplacementUpdatesTheNoticeAndInvalidatesTheOldTimer() throws {
    var transition = ApprovalReviewTransition()
    let first = ApprovalReviewTransition.Review(id: .certificate("first"), expiresAt: 10)
    let second = ApprovalReviewTransition.Review(id: .secret("second"), expiresAt: 20)
    let third = ApprovalReviewTransition.Review(id: .aws("third"), expiresAt: 30)

    transition.show(first, previousEnd: nil)
    transition.show(second, previousEnd: .expired)
    let secondDelay = try #require(transition.delay)
    transition.show(second, previousEnd: nil)
    #expect(transition.delay == secondDelay)

    transition.show(third, previousEnd: .unavailable)
    let thirdDelay = try #require(transition.delay)
    #expect(transition.notice == "Previous request is no longer pending. Showing a different request.")
    transition.finishDelay(secondDelay)
    #expect(!transition.permitsDecision(for: third))
    transition.finishDelay(thirdDelay)
    #expect(transition.permitsDecision(for: third))

    transition.show(nil, previousEnd: nil)
    #expect(transition.notice == nil)
}

@Test func terminalFailureUsesTheSameReplacementNotice() {
    var transition = ApprovalReviewTransition()
    let first = ApprovalReviewTransition.Review(id: .certificate("first"), expiresAt: 10)
    let second = ApprovalReviewTransition.Review(id: .certificate("second"), expiresAt: 20)

    transition.show(first, previousEnd: nil)
    transition.show(second, previousEnd: .expired, previousFailure: "The certificate still expires as signed.")
    #expect(transition.notice == "The certificate still expires as signed. Showing a different request.")
}
