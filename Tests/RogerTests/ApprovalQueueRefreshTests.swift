import Testing
@testable import Roger

@Test func foregroundRefreshIsInvalidatedByApproval() throws {
    var refresh = ApprovalQueueRefresh()
    let originalRefresh = refresh.begin()
    let beforeApproval = try #require(originalRefresh)
    #expect(refresh.begin() == nil)

    refresh.invalidate()

    // The old broker response can arrive after the decision has finished.
    #expect(!refresh.isCurrent(beforeApproval))
    let nextRefresh = refresh.begin()
    let afterApproval = try #require(nextRefresh)
    #expect(!refresh.isCurrent(beforeApproval))
    refresh.finish(beforeApproval)
    #expect(refresh.isCurrent(afterApproval))
    refresh.finish(afterApproval)
    #expect(!refresh.isCurrent(afterApproval))
    #expect(refresh.begin() != nil)
}
