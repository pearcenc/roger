#if os(iOS)
import AuthenticationServices
import AWSAuth
import RogerCore
import SwiftUI

/// Owns only one ephemeral browser session; cancellation/timeout always resumes
/// its waiter exactly once. Browser callbacks and presentation stay on MainActor.
@MainActor private final class AWSAuthorizationBrowser: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private var continuation: CheckedContinuation<URL, any Error>?
    private var timeout: Task<Void, Never>?
    private var receiver: Task<Void, Never>?
    private var anchor: UIWindow?
    private var attemptID: UUID?

    func open(_ url: URL, callback: AWSLoopbackCallback, duration: Duration) async throws -> URL {
        guard session == nil, !Task.isCancelled else { throw AWSAuthorizationFailure.cancelled }
        guard let window = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
            .filter({ $0.activationState == .foregroundActive }).flatMap(\.windows).first(where: \.isKeyWindow) else {
            throw AWSAuthorizationFailure.cancelled
        }
        anchor = window
        let id = UUID()
        attemptID = id
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard !Task.isCancelled else {
                    continuation.resume(throwing: AWSAuthorizationFailure.cancelled); return
                }
                self.continuation = continuation
                // A loopback HTTP redirect is received by our bound listener. There is
                // no custom scheme for AuthenticationServices to intercept.
                let session = ASWebAuthenticationSession(url: url, callbackURLScheme: nil) { [weak self] _, error in
                    Task { @MainActor in
                        if let error {
                            let cancelled = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                            self?.finish(.failure(cancelled ? .cancelled : .network), id: id)
                        } else { self?.finish(.failure(.invalidCallback), id: id) }
                    }
                }
                session.prefersEphemeralWebBrowserSession = true
                session.presentationContextProvider = self
                self.session = session
                receiver = Task { [weak self] in
                    do { let url = try await callback.receive(); self?.finish(.success(url), id: id) }
                    catch { self?.finish(.failure((error as? AWSAuthorizationFailure) ?? .network), id: id) }
                }
                timeout = Task { [weak self] in
                    do { try await Task.sleep(for: duration) }
                    catch { return }
                    self?.finish(.failure(.timedOut), id: id)
                }
                if !session.start() { finish(.failure(.cancelled), id: id) }
            }
        } onCancel: {
            Task { @MainActor in self.finish(.failure(.cancelled), id: id) }
        }
    }
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { anchor ?? UIWindow() }
    private func finish(_ result: Result<URL, AWSAuthorizationFailure>, id: UUID) {
        guard attemptID == id, let continuation else { return }
        attemptID = nil
        self.continuation = nil
        timeout?.cancel(); timeout = nil
        receiver?.cancel(); receiver = nil
        let old = session; session = nil; anchor = nil
        old?.cancel()
        continuation.resume(with: result.mapError { $0 as any Error })
    }
}

struct AWSAuthorizationCheckView: View {
    let profile: AWSProfile
    @Environment(\.dismiss) private var dismiss
    @State private var issuerURL = ""
    @State private var acknowledged = false
    @State private var stage: AWSAuthorizationStage?
    @State private var failure: AWSAuthorizationFailure?
    @State private var task: Task<Void, Never>?
    @State private var browser = AWSAuthorizationBrowser()
    private var running: Bool { task != nil }
    var body: some View {
        NavigationStack {
            Form {
                Section("SSO compatibility check") {
                    Text("This check contacts AWS Identity Center, registers a public client, and opens sign-in. It requests account access, which can cover other accounts and roles assigned to you. Roger discards the tokens without obtaining role credentials or changing a trust anchor.")
                    LabeledContent("Accepted profile", value: DisplayText.sanitize(profile.fields.displayName))
                    LabeledContent("Identity Center region", value: profile.fields.ssoRegion)
                    Text("Portal: " + profile.fields.ssoStartUrl).textSelection(.enabled)
                    Text("Copy the Issuer URL from IAM Identity Center Settings. Verify it belongs to this profile's Identity Center instance; do not substitute the portal start URL.")
                    VStack(alignment: .leading) {
                        Text("Issuer URL").font(.headline)
                        TextField("Paste the verified issuer URL here", text: $issuerURL)
                            .textContentType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                            .disabled(running)
                        if issuerURL.isEmpty { Text("Paste an issuer URL to enable Start.").font(.caption) }
                    }
                    Toggle("I verified the issuer and accept this temporary SSO access", isOn: $acknowledged).disabled(running)
                    Text("This check uses a temporary callback listener accessible only on this iPhone at 127.0.0.1. Browser, callback, token exchange and Google NFC YubiKey MFA support remain unverified until observed on this iPhone. Private browser mode requests a fresh session; it does not prove fresh MFA.")
                }
                Section {
                    if let stage {
                        switch stage {
                        case .registering: Text("Registering public client…")
                        case .authorizing: Text("Registration validated. Waiting for browser authorization…")
                        case .exchanging: Text("Callback and state validated. Exchanging code…")
                        case .complete: Text("Token exchange completed and the check discarded its tokens. This is not AWS key enrollment or a verified MFA observation.")
                        }
                    }
                    if let failure { Text(failureMessage(failure) + " [" + failure.rawValue + "]").foregroundStyle(.red) }
                    if running {
                        Button("Cancel SSO check", role: .cancel) { task?.cancel() }
                    } else {
                        Button("Start SSO compatibility check") { start() }
                            .disabled(!acknowledged || issuerURL.isEmpty)
                    }
                }
            }
            .navigationTitle("Check AWS sign-in")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { task?.cancel(); dismiss() } } }
            .onDisappear { task?.cancel() }
        }
    }
    private func start() {
        guard !running, acknowledged else { return }
        let issuer = issuerURL
        let region = profile.fields.ssoRegion
        stage = nil; failure = nil
        task = Task { @MainActor in
            defer { task = nil }
            let callback = AWSLoopbackCallback()
            do {
                let redirect = try await callback.start()
                try await AWSOIDCCheck().run(region: region, issuerURL: issuer, redirectURI: redirect,
                    browser: { url, duration in try await browser.open(url, callback: callback, duration: duration) },
                    progress: { value in await MainActor.run { stage = value } })
            } catch { failure = (error as? AWSAuthorizationFailure) ?? .network }
            await callback.cancel()
        }
    }
    private func failureMessage(_ error: AWSAuthorizationFailure) -> String {
        switch error {
        case .invalidIssuer: "Use the verified Identity Center Issuer URL shown in AWS Settings. This check accepts the standard identitycenter.amazonaws.com/ssoins-… form."
        case .invalidRegion: "The configured Identity Center region is unsupported."
        case .invalidRedirect: "The local callback address is invalid."
        case .registrationRejected: "AWS rejected client registration. The candidate redirect or tenant/client settings may be unsupported. No browser or token exchange was started."
        case .endpointRejected: "AWS returned endpoints outside the expected regional OIDC endpoints. The check stopped before browser sign-in."
        case .invalidResponse: "AWS returned an invalid or unsupported response. The check stopped."
        case .malformedTokenResponse: "The token response was not valid JSON with the expected field types."
        case .invalidAccessToken: "The token response had a missing, empty or oversized access token."
        case .unsupportedTokenType: "The token response had a missing or unsupported token type."
        case .invalidTokenExpiration: "The token response had missing or unsupported expiration seconds."
        case .invalidCallback: "The callback did not exactly match this attempt, or its state/code was invalid. No code was exchanged."
        case .tokenRejected: "AWS rejected the token exchange. No role credentials were requested."
        case .denied: "Authorization was denied. No code was exchanged."
        case .cancelled: "The check was cancelled. No result was retained."
        case .timedOut: "The check timed out. Start a new explicit attempt to try again."
        case .network: "The check could not complete because of a browser or network failure."
        }
    }
}
#endif
