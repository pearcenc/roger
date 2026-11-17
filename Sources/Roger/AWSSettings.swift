#if os(iOS)
import SwiftUI
import RogerCore

extension AppModel {
    func updateAWSTrust(_ action: @Sendable (AWSTrustLedger) async throws -> Void) async {
        guard !busy, let awsTrust else { return }
        busy = true; defer { busy = false }
        do {
            try await action(awsTrust)
            awsMessage = "AWS configuration saved on this phone. No AWS credentials were issued."
        } catch AWSTrustError.staleReview {
            awsMessage = "AWS configuration changed while this review was open. Review it again."
        } catch {
            awsMessage = "AWS configuration was not confirmed saved. If a save is pending, retry it before making another change."
        }
        awsArchive = await awsTrust.snapshot()
        awsWritePending = await awsTrust.hasPendingWrite
    }
}

private struct AWSProfileReview: Sendable {
    let profile: AWSProfile
    let origin: String
    let sequence: UInt64
}
private struct AWSGrantReview: Identifiable, Sendable {
    let id: String
    let label: String
    let key: SSHPublicKey
    let profile: AWSProfileTrust
    let sequence: UInt64
}

struct AWSSettingsView: View {
    @Bindable var model: AppModel
    @State private var input = ""
    @State private var review: AWSProfileReview?
    @State private var grantReview: AWSGrantReview?
    @State private var inputError: String?
    private var disabled: Bool { model.busy || model.awsTrust == nil || model.awsWritePending }
    var body: some View {
        let snapshot = model.awsArchive
        Form {
            Section {
                Text("Profiles and grants are stored only on this phone, for the displayed broker origin. Accepting a profile does not enroll AWS keys or release credentials.")
                if let origin = model.configuredOrigin { AWSConfigurationValue(title: "Broker origin", value: origin) }
                else { Text("Configure a broker before accepting an AWS profile.") }
                if let message = model.awsMessage { Text(message) }
                if model.awsWritePending {
                    Text("A save is pending. AWS verification is blocked until the same update is saved.")
                    Button("Retry pending save") { Task { await model.updateAWSTrust { try await $0.flush() } } }
                        .disabled(model.busy)
                }
            }
            if let review {
                Section("Review profile configuration") {
                    AWSProfileDetails(profile: review.profile)
                    AWSConfigurationValue(title: "Accept for broker", value: review.origin)
                    Text("Accepting replaces this profile ID and removes any previous requester grants. Review and grant each requester separately afterwards.")
                    Button("Accept profile configuration") {
                        let captured = review
                        Task {
                            guard model.configuredOrigin == captured.origin else { self.review = nil; return }
                            await model.updateAWSTrust {
                                try await $0.accept(captured.profile, origin: captured.origin, expectedSequence: captured.sequence)
                            }
                            self.review = nil; input = ""
                        }
                    }.disabled(disabled)
                    Button("Cancel review", role: .cancel) { self.review = nil }
                }
            } else {
                Section("Import profile configuration") {
                    Text("Paste a profile JSON object. It must contain public configuration only.")
                    TextEditor(text: $input).frame(minHeight: 120)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    if let inputError { Text(inputError).foregroundStyle(.red) }
                    Button("Review profile") {
                        do {
                            guard let origin = model.configuredOrigin else { return }
                            let profile = try AWSProfile.load(Data(input.utf8))
                            review = .init(profile: profile, origin: origin, sequence: snapshot.sequence)
                            inputError = nil
                        } catch { inputError = "The profile configuration is invalid or uses unsupported settings." }
                    }.disabled(disabled || input.isEmpty || model.configuredOrigin == nil)
                }
            }
            ForEach(snapshot.profiles.filter { $0.origin == model.configuredOrigin }, id: \.profile.profileId) { entry in
                Section {
                    if let profile = try? AWSProfile(entry.profile) {
                        AWSProfileDetails(profile: profile)
                    }
                    Text("Configuration accepted; AWS enrollment is not implemented.").foregroundStyle(.secondary)
                    ForEach(entry.grants, id: \.requesterId) { grant in
                        AWSConfigurationValue(title: "Allowed requester", value: grant.requesterId)
                        if let key = try? SSHPublicKey(text: grant.publicKey) {
                            AWSConfigurationValue(title: "Requester fingerprint", value: key.fingerprint)
                        }
                        Button("Revoke requester grant", role: .destructive) {
                            let sequence = snapshot.sequence
                            Task { await model.updateAWSTrust {
                                try await $0.revokeGrant(grant.requesterId, profileId: entry.profile.profileId,
                                                       origin: entry.origin, expectedSequence: sequence)
                            } }
                        }.disabled(disabled)
                    }
                    if let policy = model.policy {
                        Menu("Review a requester grant") {
                            ForEach(policy.requesters, id: \.id) { requester in
                                Button(DisplayText.sanitize(requester.label + " (" + requester.id + ")")) {
                                    if let key = try? SSHPublicKey(text: requester.publicKey) {
                                        grantReview = .init(id: requester.id, label: requester.label, key: key,
                                                           profile: entry, sequence: snapshot.sequence)
                                    }
                                }
                            }
                        }.disabled(disabled || policy.requesters.isEmpty)
                    }
                    Text("Revoking a grant or removing this configuration changes local permission only. It does not disable the AWS trust anchor or revoke existing AWS sessions.")
                        .font(.subheadline).foregroundStyle(.secondary)
                    Button("Remove profile configuration", role: .destructive) {
                        let sequence = snapshot.sequence
                        Task { await model.updateAWSTrust {
                            try await $0.removeProfile(entry.profile.profileId, origin: entry.origin, expectedSequence: sequence)
                        } }
                    }.disabled(disabled)
                } header: { Text(DisplayText.sanitize(entry.profile.displayName)).lineLimit(2) }
            }
        }
        .navigationTitle("AWS configuration")
        .onChange(of: model.configuredOrigin) { _, _ in review = nil; grantReview = nil; input = "" }
        .sheet(item: $grantReview) { grant in
            NavigationStack {
                Form {
                    AWSConfigurationValue(title: "Requester", value: grant.label)
                    AWSConfigurationValue(title: "Requester ID", value: grant.id)
                    AWSConfigurationValue(title: "Fingerprint", value: grant.key.fingerprint)
                    AWSConfigurationValue(title: "Broker origin", value: grant.profile.origin)
                    if let profile = try? AWSProfile(grant.profile.profile) { AWSProfileDetails(profile: profile) }
                    Text("This permits the requester to ask for this profile. Every credential release will still need separate phone approval. No AWS credentials are issued now.")
                    Button("Grant requester access") {
                        Task {
                            guard model.configuredOrigin == grant.profile.origin,
                                  model.policy?.requesters.contains(where: {
                                      $0.id == grant.id && (try? SSHPublicKey(text: $0.publicKey)) == grant.key
                                  }) == true else { grantReview = nil; return }
                            await model.updateAWSTrust {
                                try await $0.grant(AWSGrantedRequester(requesterId: grant.id, publicKey: grant.key),
                                                   profileId: grant.profile.profile.profileId,
                                                   profileRevision: AWSProfile(grant.profile.profile).revision, origin: grant.profile.origin,
                                                   expectedSequence: grant.sequence)
                            }
                            grantReview = nil
                        }
                    }.disabled(disabled)
                }
                .navigationTitle("Review AWS grant")
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { grantReview = nil } } }
            }
        }
    }
}

private struct AWSConfigurationValue: View {
    let title: String
    let value: String
    @State private var expanded = false
    var body: some View {
        FieldBlock(title) {
            VStack(alignment: .leading, spacing: 4) {
                Text(DisplayText.sanitize(value)).lineLimit(expanded ? nil : 3).textSelection(.enabled)
                Button(expanded ? "Show less" : "Show full text") { expanded.toggle() }.font(.caption)
            }
        }
    }
}

private struct AWSProfileDetails: View {
    let profile: AWSProfile
    var body: some View {
        let f = profile.fields
        AWSConfigurationValue(title: "Profile name", value: f.displayName)
        AWSConfigurationValue(title: "Profile ID", value: f.profileId)
        AWSConfigurationValue(title: "AWS account", value: f.accountId)
        AWSConfigurationValue(title: "Target role", value: f.roleArn)
        AWSConfigurationValue(title: "Expected permissions (descriptive)", value: f.permissionScope)
        AWSConfigurationValue(title: "Session duration", value: "\(f.duration) seconds")
        AWSConfigurationValue(title: "Identity Center start URL", value: f.ssoStartUrl)
        AWSConfigurationValue(title: "Identity Center region", value: f.ssoRegion)
        AWSConfigurationValue(title: "Bootstrap role", value: f.bootstrapRole)
        AWSConfigurationValue(title: "Roles Anywhere region", value: f.region)
        AWSConfigurationValue(title: "Trust anchor", value: f.trustAnchorArn)
        AWSConfigurationValue(title: "Roles Anywhere profile", value: f.profileArn)
        AWSConfigurationValue(title: "Required certificate OU", value: f.certificateOu)
        AWSConfigurationValue(title: "Configuration revision", value: profile.revision.base64EncodedString())
    }
}
#endif
