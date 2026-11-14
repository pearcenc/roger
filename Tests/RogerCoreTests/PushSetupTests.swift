import Testing
@testable import RogerCore

@Test func notificationReadinessRequiresEveryObservedFact() {
    var state = PushSetup()
    #expect(!state.ready)
    #expect(state.detail.contains("not been confirmed"))
    state.brokerConfigured = false
    #expect(!state.ready && state.detail.contains("disabled"))
    state.brokerConfigured = true
    #expect(!state.ready && state.detail.contains("entitlement"))
    state.environment = "sandbox"
    #expect(!state.ready && state.detail.contains("Allow notifications"))
    state.permissionAllowed = true
    #expect(!state.ready && state.detail.contains("Waiting for APNs"))
    state.tokenIssued = true
    #expect(!state.ready && state.detail.contains("not accepted"))
    state.failure = "Upload failed"
    #expect(!state.ready && state.detail == "Upload failed")
    state.failure = nil; state.tokenAccepted = true
    #expect(state.ready && state.summary == "Connected — notifications ready")
    state.permissionAllowed = false
    #expect(!state.ready)
    state.permissionAllowed = true; state.tokenAccepted = false
    #expect(!state.ready) // A changed token must be accepted separately.
    state.tokenAccepted = true; state.brokerConfigured = nil
    #expect(!state.ready) // An unconfirmed broker is never notification-ready.
}
