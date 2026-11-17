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
            awsGenerationMessage = "Local operation completed. AWS enrollment remains unavailable; no remote change was made."
        } catch {
            awsGenerationMessage = "Local operation did not complete. Retry a pending save, or discard an interrupted generation. No AWS enrollment is usable."
        }
        awsGenerationArchive = await awsGenerations.snapshot()
        awsGenerationWritePending = await awsGenerations.hasPendingWrite
    }
}

struct AWSLocalKeysView: View {
    @Bindable var model: AppModel
    let profile: AWSProfile
    let origin: String
    @State private var reviewSequence: UInt64?
    @State private var discardID: String?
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
                Text("Local keys and certificates only. These cannot obtain or release AWS credentials. No anchor will be changed.")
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
                    Text("State: " + generation.state.rawValue + ". Not remotely enrolled or usable.")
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
                    Button("Discard this local generation", role: .destructive) { discardID = generation.id }.disabled(disabled)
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
    }
}
#endif
