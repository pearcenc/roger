#if os(iOS)
import SwiftUI
import RogerCore

extension AppModel {
    /// Settings refresh retries handled queue entries without reopening their review.
    func refreshAWSProposals() async {
        guard !busy, let client, let origin = configuredOrigin, let awsTrust, let policy else { return }
        busy = true; defer { busy = false }
        do {
            let ids = try await client.awsProposals()
            var pending: [AWSProfileProposal] = []
            for id in ids {
                let envelope = try await client.awsProposal(id)
                guard configuredOrigin == origin else { return }
                guard envelope.state == "pending", let proposal = envelope.proposal else { continue }
                if let record = try await awsTrust.handled(proposal, origin: origin) {
                    try await client.submitAWSProposal(record)
                } else {
                    // Untrusted broker data never becomes a review or local trust.
                    _ = try AWSVerifiedProfileProposal(proposal: proposal, policy: policy, audience: origin, now: now)
                    pending.append(proposal)
                }
            }
            awsProposals = pending
            awsMessage = "Proposal queue refreshed. Accepted configuration does not enroll AWS keys."
        } catch {
            awsProposals = []
            awsMessage = "Proposal delivery is unavailable or failed local verification. Saved decisions remain unchanged; refresh to retry."
        }
    }
    func decideAWSProposal(_ proposal: AWSProfileProposal, decision: String, origin: String, sequence: UInt64) async {
        guard let policy, configuredOrigin == origin else { return }
        let timestamp = now
        let deliver = awsProposals.contains { $0.proposalId == proposal.proposalId }
        await updateAWSTrust {
            try await $0.decideProposal(proposal, decision: decision, policy: policy,
                                       origin: origin, now: timestamp, expectedSequence: sequence)
        }
        guard !awsWritePending, let awsTrust,
              let record = try? await awsTrust.handled(proposal, origin: origin) else { return }
        awsProposals.removeAll { $0.proposalId == proposal.proposalId }
        if deliver, configuredOrigin == origin, let client {
            do { try await client.submitAWSProposal(record) }
            catch { awsMessage = "Configuration decision saved. Refresh proposals to retry delivery; the profile will not be applied again." }
        }
    }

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
    let proposal: AWSProfileProposal?
    let authorLabel: String?
    let authorFingerprint: String?
}
private struct AWSAuthorizationReview: Identifiable {
    let id = UUID()
    let profile: AWSProfile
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
    @State private var authorizationReview: AWSAuthorizationReview?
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
                    if let proposal = review.proposal {
                        AWSConfigurationValue(title: "Signed proposal author", value: review.authorLabel ?? proposal.authorId)
                        AWSConfigurationValue(title: "Author ID", value: proposal.authorId)
                        AWSConfigurationValue(title: "Author fingerprint", value: review.authorFingerprint ?? "")
                        AWSConfigurationValue(title: "Proposal ID", value: proposal.proposalId)
                        AWSConfigurationValue(title: "Proposal expires", value: Date(timeIntervalSince1970: TimeInterval(proposal.expiresAt)).formatted())
                        Text("Requested grants below are proposals only. Accepting this profile applies none of them.")
                        ForEach(proposal.requestedGrants, id: \.self) { id in
                            AWSConfigurationValue(title: "Requested requester grant", value: id)
                        }
                        if proposal.requestedGrants.isEmpty { Text("No requester grants proposed.") }
                    } else { Text("Manually supplied configuration. No author signature.") }
                    AWSProfileDetails(profile: review.profile)
                    AWSConfigurationValue(title: "Accept for broker", value: review.origin)
                    Text("Accepting replaces this profile ID and removes any previous requester grants. Review and grant each requester separately afterwards.")
                    Button("Accept profile configuration") {
                        let captured = review
                        Task {
                            guard model.configuredOrigin == captured.origin else { self.review = nil; return }
                            do {
                                if let proposal = captured.proposal {
                                    guard let policy = model.policy else { throw ApprovalError.unknownRequester }
                                    _ = try AWSVerifiedProfileProposal(proposal: proposal, policy: policy,
                                                                       audience: captured.origin, now: model.now)
                                }
                                if let proposal = captured.proposal {
                                    await model.decideAWSProposal(proposal, decision: "accepted", origin: captured.origin, sequence: captured.sequence)
                                } else {
                                    await model.updateAWSTrust {
                                        try await $0.accept(captured.profile, origin: captured.origin, expectedSequence: captured.sequence)
                                    }
                                }
                                self.review = nil; input = ""
                            } catch {
                                self.review = nil
                                inputError = "The signed proposal expired or is no longer trusted. Obtain and review a fresh proposal."
                            }
                        }
                    }.disabled(disabled)
                    if let proposal = review.proposal {
                        Button("Deny proposal", role: .destructive) {
                            Task {
                                await model.decideAWSProposal(proposal, decision: "denied", origin: review.origin, sequence: review.sequence)
                                self.review = nil; input = ""
                            }
                        }.disabled(disabled)
                    }
                    Button("Cancel review", role: .cancel) { self.review = nil }
                }
            } else {
                Section("Broker profile proposals") {
                    Button("Refresh proposals and retry saved decisions") { Task { await model.refreshAWSProposals() } }
                        .disabled(disabled || model.configuredOrigin == nil)
                    ForEach(model.awsProposals, id: \.proposalId) { proposal in
                        Button("Review proposal " + proposal.proposalId) {
                            do {
                                guard let origin = model.configuredOrigin, let policy = model.policy else { return }
                                let verified = try AWSVerifiedProfileProposal(proposal: proposal, policy: policy, audience: origin, now: model.now)
                                review = .init(profile: verified.profile, origin: origin, sequence: snapshot.sequence,
                                               proposal: proposal, authorLabel: verified.author.label, authorFingerprint: verified.authorFingerprint)
                            } catch { inputError = "Proposal expired or is no longer trusted." }
                        }.disabled(disabled)
                    }
                }
                Section("Import profile configuration") {
                    Text("Paste public profile JSON or a signed CLI proposal. A signed proposal author must already be trusted on this phone.")
                    TextEditor(text: $input).frame(minHeight: 120)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    if let inputError { Text(inputError).foregroundStyle(.red) }
                    Button("Review profile") {
                        do {
                            guard let origin = model.configuredOrigin else { return }
                            switch try StrictJSON.decode(AWSProfileImport.self, from: Data(input.utf8)) {
                            case .profile(let profile):
                                review = .init(profile: profile, origin: origin, sequence: snapshot.sequence,
                                               proposal: nil, authorLabel: nil, authorFingerprint: nil)
                            case .proposal(let proposal):
                                guard let policy = model.policy else { throw ApprovalError.unknownRequester }
                                let verified = try AWSVerifiedProfileProposal(proposal: proposal, policy: policy,
                                                                              audience: origin, now: model.now)
                                review = .init(profile: verified.profile, origin: origin, sequence: snapshot.sequence,
                                               proposal: proposal, authorLabel: verified.author.label,
                                               authorFingerprint: verified.authorFingerprint)
                            }
                            inputError = nil
                        } catch { inputError = "The configuration is invalid, or the signed proposal is expired, untrusted or intended for another broker." }
                    }.disabled(disabled || input.isEmpty || model.configuredOrigin == nil)
                }
            }
            Section("Retained local key generations") {
                if model.awsGenerationProtectionVerified {
                    Text("Local key metadata protection verified: complete file protection and excluded from backup.")
                }
                if model.awsGenerations == nil, let message = model.awsGenerationMessage { Text(message) }
                Text("Local staging is separate from AWS enrollment. Retained generations remain available for explicit cleanup after profile removal.")
                ForEach(model.awsGenerationArchive.generations.filter { $0.origin == model.configuredOrigin }, id: \.id) { generation in
                    if let profile = try? AWSProfile(generation.profile) {
                        NavigationLink("Local generation " + generation.id) {
                            AWSLocalKeysView(model: model, profile: profile, origin: generation.origin)
                        }
                    }
                }
            }
            ForEach(snapshot.profiles.filter { $0.origin == model.configuredOrigin }, id: \.profile.profileId) { entry in
                Section {
                    if let profile = try? AWSProfile(entry.profile) {
                        AWSProfileDetails(profile: profile)
                        NavigationLink("Review local AWS keys and certificates") {
                            AWSLocalKeysView(model: model, profile: profile, origin: entry.origin)
                        }.disabled(disabled)
                        Button("Check AWS sign-in compatibility") { authorizationReview = .init(profile: profile) }
                            .disabled(disabled)
                    }
                    Text("Configuration acceptance alone grants no AWS authority. Stage and explicitly enroll one local generation before credential release.").foregroundStyle(.secondary)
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
        .onChange(of: model.configuredOrigin) { _, _ in model.awsProposals = []; review = nil; grantReview = nil; input = "" }
        .sheet(item: $authorizationReview) { AWSAuthorizationCheckView(profile: $0.profile) }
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

struct AWSConfigurationValue: View {
    let title: String
    let value: String
    var body: some View { PlainValue(title: title, value: value) }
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
