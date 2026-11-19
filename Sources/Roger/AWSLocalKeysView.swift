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

    func enrollAWSGeneration(_ id: String, provider: AWSLiveEnrollmentProvider, reconcile: Bool) async throws {
        guard !busy, !awsWritePending, !awsGenerationWritePending,
              let awsGenerations, let trust = awsTrust, let origin = configuredOrigin,
              let generation = awsGenerationArchive.generations.first(where: { $0.id == id && $0.origin == origin }),
              let profile = try? AWSProfile(generation.profile)
        else { throw AWSGenerationError.unavailable }
        let status = AWSSetupStatus(profile: profile, origin: origin, sequence: awsArchive.sequence,
                                    hasGrant: true, archive: awsGenerationArchive, now: now)
        guard status.active?.id == id, reconcile ? status.next == .recover : status.next == .enroll else {
            throw AWSGenerationError.staleReview
        }
        busy = true; defer { busy = false }
        let timestamp = now
        do {
            if reconcile {
                try await awsGenerations.reconcile(id, trust: trust, provider: provider)
            } else {
                try await awsGenerations.enroll(id, trust: trust, provider: provider, now: timestamp)
            }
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
    var stagingOnly = false
    var selectedGeneration: String? = nil
    @Environment(\.dismiss) private var dismiss
    @State private var reviewSequence: UInt64?
    private var setupStatus: AWSSetupStatus {
        AWSSetupStatus(profile: profile, origin: origin, sequence: model.awsArchive.sequence,
                       hasGrant: true, archive: model.awsGenerationArchive, now: model.now)
    }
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
            if stagingOnly {
                Section("Stage local keys") {
                    if !accepted { Text("This revision is no longer accepted. Retained generations remain available for explicit cleanup.") }
                    Text("Creates two separate Secure Enclave keys. Three fresh biometric authorizations sign the CA, leaf and local authentication-key check. CA lifetime: 5 × 365 days; leaf: 90 days, including five minutes of clock skew. Existing generations are retained.")
                    if let sequence = reviewSequence {
                        Text("Confirm local staging for the profile and revision shown above. This does not enroll the phone with AWS.")
                        Button("Confirm and stage local keys") {
                            reviewSequence = nil
                            guard let trust = model.awsTrust else { return }
                            let now = model.now
                            Task {
                                await model.updateAWSGenerations {
                                    try await $0.stage(profile: profile, origin: origin, sequence: sequence, trust: trust, now: now)
                                }
                                if setupStatus.generation == .staged { dismiss() }
                            }
                        }.disabled(disabled || !accepted || setupStatus.next != .stage)
                        Button("Cancel review", role: .cancel) { reviewSequence = nil }
                    } else {
                        Button("Review new local keys") { reviewSequence = model.awsArchive.sequence }.disabled(disabled || !accepted || setupStatus.next != .stage)
                    }
                }
            }
            if !stagingOnly {
                ForEach(model.awsGenerationArchive.generations.filter {
                    $0.origin == origin && $0.id == selectedGeneration
                }, id: \.id) { generation in
                    Section("Local generation") {
                        Text(generation.id).textSelection(.enabled)
                        Text("State: " + generation.state.rawValue + ".")
                        if let failure = generation.lastEnrollmentFailure { Text(failure.message) }
                        if generation.state == .staged || generation.state == .creating {
                            Text("Not remotely enrolled or usable.")
                        } else if generation.state == .enrolled {
                            Text("Remote identity was verified during enrollment. Check the setup status for current eligibility.")
                        } else if generation.enrollment?.phase == .authorizing {
                            Text("The attempt stopped before any anchor operation. Return it to staged to review enrollment again.")
                        } else if generation.state == .enrolling || generation.state == .uncertain {
                            Text("Remote state requires explicit reconciliation. This generation is not usable.")
                        }
                        if !accepted || generation.trustSequence != model.awsArchive.sequence {
                            Text("The accepted profile or local trust changed since staging. If this generation may hold remote authority, verify the anchor with your AWS administrator.")
                        }
                        if let fingerprint = generation.fingerprint {
                            Text("CA SHA-256: " + fingerprint).textSelection(.enabled)
                            Button("Check local key references") {
                                Task { await model.updateAWSGenerations { try await $0.checkKeys(generation.id) } }
                            }.disabled(disabled)
                        }
                        if generation.state == .creating { Text("Interrupted creation. Signing will not resume. Discard this attempt explicitly when it is no longer needed.") }
                        if generation.state == .enrolled || generation.state == .enrolling || generation.state == .uncertain {
                            if generation.enrollment?.phase == .authorizing {
                                Button("Return interrupted sign-in to staged") {
                                    Task {
                                        await model.updateAWSGenerations { try await $0.recoverInterruptedAuthorization(generation.id) }
                                        if setupStatus.generation == .staged { dismiss() }
                                    }
                                }.disabled(disabled)
                            } else {
                                Text("Local discard is blocked because remote authority may exist.")
                            }
                            if generation.state != .enrolled, generation.enrollment?.phase != .authorizing,
                               accepted, generation.trustSequence == model.awsArchive.sequence,
                               setupStatus.active?.id == generation.id {
                                Button("Review exact anchor reconciliation") { enrollmentReview = .init(generation: generation) }
                                    .disabled(disabled)
                            }
                        } else {
                            Button("Discard this local generation", role: .destructive) { discardID = generation.id }.disabled(disabled)
                        }
                    }
                }
            }
        }
        .navigationTitle(stagingOnly ? "Stage local AWS keys" : "Generation recovery")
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

struct AWSRemoteEnrollmentView: View {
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
    private var reconciling: Bool { generation.state == .enrolling || generation.state == .uncertain }
    private var current: AWSLocalGeneration? {
        model.awsGenerationArchive.generations.first { $0.id == generation.id }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(reconciling ? "Reconcile exact AWS trust anchor" : "Replace AWS trust anchor authority") {
                    if reconciling {
                        Text("Roger compares the remote CA with this generation. If they match, Roger may enable the anchor and verify authentication. If verification fails, Roger may try to disable it.")
                    } else { Text("This signs in to AWS, disables the exact configured anchor, replaces its single certificate bundle with this generation’s CA, enables it, reads it back, and verifies Roles Anywhere authentication. The prior CA will no longer be trusted by this anchor.") }
                    AWSConfigurationValue(title: "Profile", value: generation.profile.displayName)
                    AWSConfigurationValue(title: "Trust anchor", value: generation.profile.trustAnchorArn)
                    AWSConfigurationValue(title: "CA SHA-256", value: generation.fingerprint ?? "")
                    TextField("Verified Identity Center issuer URL", text: $issuerURL)
                        .textContentType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        .disabled(running)
                    Toggle(reconciling ? "I verified the issuer and authorize enabling or disabling this exact anchor during reconciliation" :
                           "I verified the issuer and authorize replacing this exact anchor", isOn: $acknowledged)
                        .disabled(running)
                    Text("The SSO token and bootstrap role credentials remain on this phone only and are discarded. Verification requests one fresh biometric signature and discards the resulting test session without releasing it.")
                }
                Section {
                    if running, result == nil, let stage {
                        switch stage {
                        case .registering: Text("Registering temporary public client…")
                        case .authorizing: Text("Waiting for browser authorization…")
                        case .exchanging: Text("Exchanging the bound authorization code…")
                        case .complete: Text("SSO token obtained. Verifying enrollment…")
                        }
                    }
                    if let result { Text(result) }
                    if let failure = current?.lastEnrollmentFailure { Text(failure.message) }
                    if running {
                        Button("Cancel enrollment", role: .cancel) { task?.cancel() }
                    } else if result == nil {
                        Button(reconciling ? "Authorize reconciliation" : "Authorize and replace anchor", role: .destructive) { start() }
                            .disabled(!acknowledged || issuerURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            .navigationTitle(reconciling ? "Reconcile AWS enrollment" : "Enroll AWS generation")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { task?.cancel(); dismiss() } } }
            .onDisappear { task?.cancel() }
        }
    }

    private func start() {
        guard !running, acknowledged, model.configuredOrigin == generation.origin,
              let keys = model.awsKeys else { return }
        let issuer = issuerURL.trimmingCharacters(in: .whitespacesAndNewlines)
        result = nil
        task = Task { @MainActor in
            defer { task = nil }
            let callback = AWSLoopbackCallback()
            do {
                let provider = AWSLiveEnrollmentProvider(issuerURL: issuer, redirectURI: { try await callback.start() },
                    keys: keys, browser: { url, duration in
                        try await browser.open(url, callback: callback, duration: duration)
                    }, progress: { value in await MainActor.run { stage = value } })
                try await model.enrollAWSGeneration(generation.id, provider: provider, reconcile: reconciling)
                result = "Enrollment verified. This generation is now the anchor’s active authority."
            } catch {
                result = "Enrollment did not complete. See AWS setup for the saved state and next step."
            }
            await callback.cancel()
        }
    }
}

extension AWSLocalGeneration.EnrollmentFailure {
    var message: String {
        switch self {
        case .configuration: "Check the Identity Center issuer and profile settings."
        case .cancelled: "Enrollment authorization was cancelled."
        case .timedOut: "Authorization or the AWS request expired."
        case .browserCallback: "Roger could not validate the browser return. Retry sign-in."
        case .signInRejected: "Identity Center rejected sign-in. Verify the issuer and access with your administrator."
        case .signInResponse: "Identity Center returned an unexpected sign-in response."
        case .network: "Roger could not reach the authorization or AWS service."
        case .bootstrapRejected: "AWS rejected the bootstrap role credential request. Check the account and role assignment with your administrator."
        case .bootstrapResponse: "AWS returned an unexpected bootstrap role response."
        case .providerRejected: "AWS rejected the anchor or authentication request."
        case .providerResponse: "AWS returned an unexpected enrollment response."
        case .identityMismatch: "The remote CA or authentication did not match this generation."
        case .localState: "Roger could not complete the operation with the current local keys or trust. Review generation recovery if this persists."
        }
    }
}
#endif
