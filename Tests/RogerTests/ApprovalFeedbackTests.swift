import Foundation
import Testing
@testable import Roger

@Test func blockedApprovalShowsWhyWithoutReplacingAnotherRequestsProgress() {
    var feedback = ApprovalFeedback()
    let firstStarted = feedback.begin("first", busy: false)
    #expect(firstStarted)
    feedback.messages["first"] = "Waiting for biometric approval…"

    #expect(feedback.status(for: "second", busy: true)?.contains("finishing another operation") == true)
    let secondStartedWhileBusy = feedback.begin("second", busy: true)
    let firstRestartedWhileBusy = feedback.begin("first", busy: true)
    #expect(!secondStartedWhileBusy)
    #expect(!firstRestartedWhileBusy)
    #expect(feedback.status(for: "first", busy: true) == "Waiting for biometric approval…")
    feedback.end()
    #expect(feedback.status(for: "second", busy: false)?.contains("finishing another operation") == true)

    let secondStarted = feedback.begin("second", busy: false)
    #expect(secondStarted)
    #expect(feedback.status(for: "second", busy: true) == nil)
}

@Test func terminalApprovalFailureRemainsVisibleWithTheQueue() {
    var feedback = ApprovalFeedback()
    let started = feedback.begin("current", busy: false)
    #expect(started)
    feedback.messages["current"] = "Sending to the broker…"
    feedback.finish("current", failure: "The request expired.")
    feedback.end()
    #expect(feedback.messages["current"] == nil)
    #expect(feedback.notice == "The request expired.")

    feedback.finish("background", failure: "The broker refused another decision.")
    #expect(feedback.notice == "The request expired.")
    let nextStarted = feedback.begin("next", busy: false)
    #expect(nextStarted)
    #expect(feedback.notice == nil)
}

@Test func successfulApprovalClearsProgressWithoutShowingAResult() {
    var feedback = ApprovalFeedback()
    let started = feedback.begin("current", busy: false)
    #expect(started)
    feedback.messages["current"] = "Sending to the broker…"

    feedback.finish("current")
    feedback.end()

    #expect(feedback.status(for: "current", busy: false) == nil)
    #expect(feedback.notice == nil)
}

@Test func deliveryFeedbackDistinguishesSaveFailureFromAnUnconfirmedUpload() {
    let error = URLError(.timedOut)
    #expect(ApprovalDeliveryStage.saving.failureMessage(for: error).contains("couldn’t save"))
    #expect(ApprovalDeliveryStage.submitting.failureMessage(for: error).contains("sends the saved decision"))
    #expect(ApprovalDeliveryStage.acknowledged.failureMessage(for: error).contains("broker accepted"))
    let refusal = BrokerFailure(code: "unauthenticated", state: nil)
    #expect(ApprovalDeliveryStage.submitting.failureMessage(for: refusal).contains("broker refused access"))
}
