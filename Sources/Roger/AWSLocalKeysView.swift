#if os(iOS)
import AWSAuth
import RogerCore
import SwiftUI

extension AppModel {
    func updateAWSGenerations(_ operation: @Sendable (AWSGenerationLedger) async throws -> Void) async {
        guard !busy, let awsGenerations else { return }
        busy = true; defer { busy = false }
        do {
            try await operation(awsGenerations)
            awsGenerationMessage = "AWS generation state updated. Review the generation’s explicit state before relying on it."
        } catch {
            awsGenerationMessage = "Local operation did not complete. Retry a pending save, or discard an interrupted generation. No AWS enrollment is usable."
        }
        awsGenerationArchive = await awsGenerations.snapshot()
        awsGenerationWritePending = await awsGenerations.hasPendingWrite
    }

    func enrollAWSGeneration(_ id: String, provider: AWSLiveEnrollmentProvider) async throws {
        guard !busy, let awsGenerations, let trust = awsTrust else { throw AWSGenerationError.unavailable }
        busy = true; defer { busy = false }
        let timestamp = now
        do {
            try await awsGenerations.enroll(id, trust: trust, provider: provider, now: timestamp)
            awsGenerationMessage = "AWS enrollment completed and the exact remote identity was verified."
        } catch {
            awsGenerationMessage = "AWS enrollment did not complete. The retained generation state is authoritative."
            awsGenerationArchive = await awsGenerations.snapshot()
            awsGenerationWritePending = await awsGenerations.hasPendingWrite
            throw error
        }
        awsGenerationArchive = await awsGenerations.snapshot()
        awsGenerationWritePending = await awsGenerations.hasPendingWrite
    }
}

private struct AWSGenerationEnrollmentReview: Identifiable {
    let generation: AWSLocalGeneration
    var id: String { generation.id }
}

struct AWSLocalKeysView: View {
    @Bindable var model: AppModel
    let profile: AWSProfile
    let origin: String
    @State private var reviewSequence: UInt64?
    @State private var discardID: String?
    @State private var enrollmentReview: AWSGenerationEnrollmentReview?
    private var disabled: Bool {
        model.busy || model.awsWritePending || model.awsGenerationWritePending || model.awsGenerations == nil ||
            model.configuredOrigin != origin
    }
    private var accepted: Bool {
        model.awsTrust != nil && model.awsArchive.profiles.contains {
            $0.origin == origin && $0.profile.profileId == profile.fields.profileId &&
                (try? AWSProfile($0.profile).revision) == profile.revision
        }
    }
    var body: some View {
        Form {
            Section {
                Text("Local staging changes no AWS resource. Remote enrollment is a separate explicit action on one staged generation.")
                Text("Broker: " + DisplayText.sanitize(origin))
                Text("Profile: " + DisplayText.sanitize(profile.fields.profileId))
                Text("Profile revision: " + profile.revision.base64EncodedString()).textSelection(.enabled)
                Text("Certificate OU: " + DisplayText.sanitize(profile.fields.certificateOu))
                if let message = model.awsGenerationMessage { Text(message) }
                if model.awsGenerationWritePending {
                    Text("Disk state is uncertain. Retry saves the identical update; it does not repeat signing.")
                    Button("Retry pending local save") {
                        Task { await model.updateAWSGenerations { try await $0.retrySave() } }
                    }.disabled(model.busy)
                }
            }
            Section("Stage a new local generation") {
                if !accepted { Text("This revision is no longer accepted. Retained generations remain available for explicit cleanup.") }
                Text("Creates two separate Secure Enclave keys. Three fresh biometric authorizations sign the CA, leaf and local authentication-key check. CA lifetime: 5 × 365 days; leaf: 90 days, including five minutes of clock skew. Existing generations are retained.")
                if let sequence = reviewSequence {
                    Text("Confirm local staging for the profile and revision shown above. This does not enroll the phone with AWS.")
                    Button("Confirm and stage local keys") {
                        reviewSequence = nil
                        guard let trust = model.awsTrust else { return }
                        let now = model.now
                        Task { await model.updateAWSGenerations {
                            try await $0.stage(profile: profile, origin: origin, sequence: sequence, trust: trust, now: now)
                        } }
                    }.disabled(disabled || !accepted)
                    Button("Cancel review", role: .cancel) { reviewSequence = nil }
                } else {
                    Button("Review new local keys") { reviewSequence = model.awsArchive.sequence }.disabled(disabled || !accepted)
                }
            }
            ForEach(model.awsGenerationArchive.generations.filter {
                $0.origin == origin && $0.profile.profileId == profile.fields.profileId
            }, id: \.id) { generation in
                Section("Local generation") {
                    Text(generation.id).textSelection(.enabled)
                    Text("State: " + generation.state.rawValue + ".")
                    if generation.state == .staged || generation.state == .creating {
                        Text("Not remotely enrolled or usable.")
                    } else if generation.state == .enrolled {
                        Text("Remote identity was verified. Approved requests for this exact profile revision may create a fresh 15-minute AWS session.")
                    } else if generation.state == .enrolling || generation.state == .uncertain {
                        Text("Remote state requires explicit reconciliation. This generation is not usable.")
                    }
                    if (try? AWSProfile(generation.profile).revision) != profile.revision {
                        Text("This generation belongs to an earlier profile revision.")
                    }
                    if let fingerprint = generation.fingerprint {
                        Text("CA SHA-256: " + fingerprint).textSelection(.enabled)
                        Button("Check local key references") {
                            Task { await model.updateAWSGenerations { try await $0.checkKeys(generation.id) } }
                        }.disabled(disabled)
                    }
                    if generation.state == .creating { Text("Interrupted creation. Signing will not resume. Discard this attempt explicitly when it is no longer needed.") }
                    if generation.state == .staged {
                        Button("Enroll this generation with AWS…") {
                            enrollmentReview = .init(generation: generation)
                        }.disabled(disabled || !accepted)
                    }
                    if generation.state == .enrolled || generation.state == .enrolling || generation.state == .uncertain {
                        Text("Local discard is blocked because remote authority may exist. Reconcile or disable the exact anchor first.")
                    } else {
                        Button("Discard this local generation", role: .destructive) { discardID = generation.id }.disabled(disabled)
                    }
                }
            }
        }
        .navigationTitle("Local AWS keys")
        .confirmationDialog("Delete only this generation's local keys and certificates? This does not disable a remote anchor or revoke AWS sessions.",
            isPresented: Binding(get: { discardID != nil }, set: { if !$0 { discardID = nil } }), titleVisibility: .visible) {
                if let id = discardID {
                    Button("Discard local generation", role: .destructive) {
                        discardID = nil
                        Task { await model.updateAWSGenerations { try await $0.discard(id) } }
                    }
                }
            }
        .sheet(item: $enrollmentReview) { review in
            AWSRemoteEnrollmentView(model: model, generation: review.generation)
        }
    }
}

private struct AWSRemoteEnrollmentView: View {
    @Bindable var model: AppModel
    let generation: AWSLocalGeneration
    @Environment(\.dismiss) private var dismiss
    @State private var issuerURL = ""
    @State private var acknowledged = false
    @State private var stage: AWSAuthorizationStage?
    @State private var task: Task<Void, Never>?
    @State private var result: String?
    @State private var browser = AWSAuthorizationBrowser()
    private var running: Bool { task != nil }

    var body: some View {
        NavigationStack {
            Form {
                Section("Replace AWS trust anchor authority") {
                    Text("This signs in to AWS, disables the exact configured anchor, replaces its single certificate bundle with this generation’s CA, enables it, reads it back, and verifies Roles Anywhere authentication. The prior CA will no longer be trusted by this anchor.")
                    AWSConfigurationValue(title: "Profile", value: generation.profile.displayName)
                    AWSConfigurationValue(title: "Trust anchor", value: generation.profile.trustAnchorArn)
                    AWSConfigurationValue(title: "CA SHA-256", value: generation.fingerprint ?? "")
                    TextField("Verified Identity Center issuer URL", text: $issuerURL)
                        .textContentType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        .disabled(running)
                    Toggle("I verified the issuer and authorize replacing this exact anchor", isOn: $acknowledged)
                        .disabled(running)
                    Text("The SSO token and bootstrap role credentials remain on this phone only and are discarded. Verification requests one fresh biometric signature and discards the resulting test session without releasing it.")
                }
                Section {
                    if let stage {
                        switch stage {
                        case .registering: Text("Registering temporary public client…")
                        case .authorizing: Text("Waiting for browser authorization…")
                        case .exchanging: Text("Exchanging the bound authorization code…")
                        case .complete: Text("SSO token obtained; applying the reviewed anchor replacement…")
                        }
                    }
                    if let result { Text(result) }
                    if running {
                        Button("Cancel enrollment", role: .cancel) { task?.cancel() }
                    } else if result == nil {
                        Button("Authorize and replace anchor", role: .destructive) { start() }
                            .disabled(!acknowledged || issuerURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            .navigationTitle("Enroll AWS generation")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { task?.cancel(); dismiss() } } }
            .onDisappear { task?.cancel() }
        }
    }

    private func start() {
        guard !running, acknowledged, let keys = model.awsKeys else { return }
        let issuer = issuerURL.trimmingCharacters(in: .whitespacesAndNewlines)
        result = nil
        task = Task { @MainActor in
            defer { task = nil }
            let callback = AWSLoopbackCallback()
            do {
                let redirect = try await callback.start()
                let provider = AWSLiveEnrollmentProvider(issuerURL: issuer, redirectURI: redirect,
                    keys: keys, browser: { url, duration in
                        try await browser.open(url, callback: callback, duration: duration)
                    }, progress: { value in await MainActor.run { stage = value } })
                try await model.enrollAWSGeneration(generation.id, provider: provider)
                let state = model.awsGenerationArchive.generations.first { $0.id == generation.id }?.state
                result = state == .enrolled
                    ? "Enrollment verified. This generation is now the anchor’s active authority."
                    : "Enrollment did not complete. Review the retained generation state before retrying or changing AWS."
            } catch let failure as AWSAuthorizationFailure {
                let category: String
                switch failure {
                case .invalidIssuer: category = "invalid issuer URL"
                case .invalidRegion: category = "invalid SSO region"
                case .invalidRedirect: category = "invalid loopback redirect"
                case .invalidCallback: category = "invalid or mismatched browser callback"
                case .registrationRejected: category = "OIDC client registration rejected"
                case .tokenRejected: category = "authorization-code token exchange rejected"
                case .invalidResponse: category = "malformed OIDC registration response"
                case .endpointRejected: category = "OIDC endpoint substitution rejected"
                case .malformedTokenResponse: category = "malformed token response"
                case .invalidAccessToken: category = "missing or invalid access token"
                case .unsupportedTokenType: category = "unsupported token type"
                case .invalidTokenExpiration: category = "invalid token expiration"
                case .denied: category = "authorization denied by the identity provider"
                case .cancelled: category = "browser or task cancelled"
                case .timedOut: category = "authorization timed out"
                case .network: category = "OIDC network operation failed"
                }
                result = "Enrollment authorization failed: \(category) [\(failure.rawValue)]. No anchor operation started."
            } catch let failure as AWSProviderFailure {
                let category: String
                switch failure {
                case .invalidConfiguration: category = "invalid local/provider configuration"
                case .invalidResponse: category = "malformed or unsupported AWS response"
                case .rejected(let status): category = status == 0 ? "AWS rejected the request" : "AWS rejected the request (HTTP \(status))"
                case .expired: category = "authorization or provider deadline expired"
                case .unavailable: category = "provider network or authorization unavailable"
                }
                result = stage == .complete
                    ? "SSO token exchange completed, then enrollment failed: \(category). Review the retained generation state before retrying."
                    : "Enrollment authorization failed: \(category). No anchor success is claimed."
            } catch let failure as AWSGenerationError {
                let category: String
                switch failure {
                case .remoteMismatch: category = "anchor readback or remote authentication did not match"
                case .staleReview: category = "accepted profile revision changed"
                case .unavailable: category = "local key or provider state unavailable"
                case .interrupted: category = "generation state no longer permits enrollment"
                case .invalidArchive: category = "local generation archive invalid"
                case .limit: category = "generation limit or clock bound rejected"
                }
                result = "Enrollment failed: \(category). Review the retained generation state before retrying."
            } catch {
                result = "Enrollment did not start or was cancelled. No success is claimed."
            }
            await callback.cancel()
        }
    }
}
#endif
