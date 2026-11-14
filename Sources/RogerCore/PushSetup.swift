/// Observed notification setup facts. This type never contains a device token.
public struct PushSetup: Sendable, Equatable {
    public var brokerConfigured: Bool?
    public var permissionAllowed = false
    public var tokenIssued = false
    public var tokenAccepted = false
    public var environment: String?
    public var failure: String?
    public init() {}
    public var ready: Bool {
        brokerConfigured == true && permissionAllowed && tokenIssued && tokenAccepted && environment != nil
    }
    public var summary: String {
        ready ? "Connected — notifications ready" : "Notifications unavailable — open Roger to check requests"
    }
    public var detail: String {
        if ready { return "Notification setup is ready. Delivery depends on APNs and iOS settings." }
        if brokerConfigured == nil { return "Broker push configuration has not been confirmed." }
        if brokerConfigured == false { return "The broker has APNs sending disabled." }
        if environment == nil { return "This build has no APNs entitlement." }
        if !permissionAllowed { return "Allow notifications in iOS Settings to receive approval alerts." }
        if let failure { return failure }
        if !tokenIssued { return "Waiting for APNs to issue a device token." }
        return "The broker has not accepted this device token. Roger will retry while open."
    }
}
