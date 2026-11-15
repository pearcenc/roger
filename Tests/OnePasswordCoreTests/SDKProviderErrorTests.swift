import Testing
@testable import OnePasswordCore

@Test func sdkProviderStatusMappingIsOperationScopedAndClosed() {
    for status in [401, 403, 408, 504] {
        for stage in [SDKFailure.Stage.signIn, .read] {
            #expect(SDKProviderError.classify(stage: stage, httpStatus: status) as? CoreError
                    == ([401, 403].contains(status) ? .auth : .timeout))
        }
    }
    #expect(SDKProviderError.classify(stage: .signIn, httpStatus: 0) as? CoreError == .auth)
    #expect(SDKProviderError.classify(stage: .read, httpStatus: 404,
                                    read: .item(vaultID: "vault", itemID: "item")) as? CoreError == .notFound)
    for status in [0, 200, 400, 404, 409, 429, 500, 502, 503, 599, -1] {
        let error = SDKProviderError.classify(stage: .read, httpStatus: status, read: .list(vaultID: "vault"))
        #expect((error as? SDKFailure)?.reason == .provider)
        #expect((error as? SDKFailure)?.category == .other)
    }
    for stage in [SDKFailure.Stage.signIn, .cleanup, .module] {
        #expect(SDKProviderError.classify(stage: stage, httpStatus: 404,
                                        read: .item(vaultID: "vault", itemID: "item")) as? CoreError != .notFound)
    }
}
