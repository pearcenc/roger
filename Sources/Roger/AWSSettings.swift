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
    enum Page { case setup, profile, recovery }
    @Bindable var model: AppModel
    var page: Page = .setup
    @Environment(\.dismiss) private var dismiss
    @State private var selection: String?
    @State private var enrollment: AWSLocalGeneration?
    @State private var renewal: AWSLocalGeneration?
    @State private var input = ""
    @State private var review: AWSProfileReview?
    @State private var grantReview: AWSGrantReview?
    @State private var authorizationReview: AWSAuthorizationReview?
    @State private var inputError: String?
    private var profiles: [AWSProfileTrust] {
        model.awsArchive.profiles.filter { $0.origin == model.configuredOrigin }
    }
    private var selected: AWSProfileTrust? {
        profiles.first { $0.profile.profileId == selection } ?? profiles.first
    }
    private var disabled: Bool { model.busy || model.awsTrust == nil || model.awsWritePending }
    var body: some View {
        let snapshot = model.awsArchive
        Form {
            if model.awsMessage != nil || model.awsWritePending {
                Section {
                    if let message = model.awsMessage { Text(message) }
                    if model.awsWritePending {
                        Text("A save is pending. AWS verification is blocked until the same update is saved.")
                        Button("Retry pending save") { Task { await model.updateAWSTrust { try await $0.flush() } } }
                            .disabled(model.busy)
                    }
                }
            }
            switch page {
            case .setup:
                setup
            case .profile:
                profileIntake(sequence: snapshot.sequence)
            case .recovery:
                recovery(sequence: snapshot.sequence)
            }
        }
        .navigationTitle(page == .setup ? "AWS setup" : page == .profile ? "AWS profile configuration" : "Advanced AWS recovery")
        .onChange(of: model.configuredOrigin) { _, _ in selection = nil; model.awsProposals = []; review = nil; grantReview = nil; input = "" }
        .sheet(isPresented: Binding(get: { enrollment != nil }, set: { if !$0 { enrollment = nil } })) {
            if let enrollment { AWSRemoteEnrollmentView(model: model, generation: enrollment) }
        }
        .sheet(isPresented: Binding(get: { renewal != nil }, set: { if !$0 { renewal = nil } })) {
            if let renewal { AWSLeafRenewalView(model: model, generation: renewal) }
        }
        .sheet(item: $authorizationReview) { AWSAuthorizationCheckView(profile: $0.profile) }
        .sheet(item: $grantReview) { grant in
            grantSheet(grant)
        }
    }

    @ViewBuilder private func profileIntake(sequence: UInt64) -> some View {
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
                            if !model.awsWritePending, model.awsArchive.profiles.contains(where: {
                                $0.origin == captured.origin && $0.profile.profileId == captured.profile.fields.profileId &&
                                    (try? AWSProfile($0.profile).revision) == captured.profile.revision
                            }) { dismiss() }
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
                            review = .init(profile: verified.profile, origin: origin, sequence: sequence,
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
                            review = .init(profile: profile, origin: origin, sequence: sequence,
                                           proposal: nil, authorLabel: nil, authorFingerprint: nil)
                        case .proposal(let proposal):
                            guard let policy = model.policy else { throw ApprovalError.unknownRequester }
                            let verified = try AWSVerifiedProfileProposal(proposal: proposal, policy: policy,
                                                                          audience: origin, now: model.now)
                            review = .init(profile: verified.profile, origin: origin, sequence: sequence,
                                           proposal: proposal, authorLabel: verified.author.label,
                                           authorFingerprint: verified.authorFingerprint)
                        }
                        inputError = nil
                    } catch { inputError = "The configuration is invalid, or the signed proposal is expired, untrusted or intended for another broker." }
                }.disabled(disabled || input.isEmpty || model.configuredOrigin == nil)
            }
        }
    }

    @ViewBuilder private var setup: some View {
        if profiles.count > 1 {
            Picker("Accepted profile", selection: Binding(get: { selected?.profile.profileId }, set: { selection = $0 })) {
                ForEach(profiles, id: \.profile.profileId) { entry in
                    Text(DisplayText.sanitize(entry.profile.displayName)).tag(Optional(entry.profile.profileId))
                }
            }
        }
        if let entry = selected, let profile = try? AWSProfile(entry.profile) {
            let grantCount = entry.grants.filter { grant in
                guard let key = try? SSHPublicKey(text: grant.publicKey) else { return false }
                return model.policy?.requesters.contains {
                    $0.id == grant.requesterId && (try? SSHPublicKey(text: $0.publicKey)) == key
                } == true
            }.count
            let status = AWSSetupStatus(profile: profile, origin: entry.origin, sequence: model.awsArchive.sequence,
                                        hasGrant: grantCount > 0, archive: model.awsGenerationArchive, now: model.now)
            Section("Status") {
                AWSConfigurationValue(title: "Profile accepted", value: entry.profile.displayName)
                LabeledContent("Requester grants", value: grantCount == 0 ? "None active" : String(grantCount))
                if model.awsGenerations == nil || model.awsGenerationWritePending {
                    LabeledContent("Generation", value: "Storage unavailable")
                } else {
                    LabeledContent("Generation", value: generationLabel(status.generation))
                }
                if status.active?.state == .enrolled, let expiry = status.active?.plan?.leafNotAfter {
                    LabeledContent("Leaf expires", value: Date(timeIntervalSince1970: TimeInterval(expiry)).formatted())
                    if status.canRenew && status.next != .renew, let generation = status.active {
                        Button("Review certificate renewal") { renewal = generation }
                            .disabled(disabled || model.awsGenerationWritePending)
                    }
                }
                if let failure = status.active?.lastEnrollmentFailure { Text(failure.message) }
                if status.generation == .staged {
                    Text("Enrollment has not started an anchor change for these keys.")
                } else if status.generation == .enrolling && status.active?.enrollment?.phase == .authorizing {
                    Text("The saved attempt stopped during authorization, before its first anchor operation.")
                } else if status.generation == .enrolling || status.generation == .uncertain {
                    Text("An anchor change may have started. Verify the exact anchor before trying again.")
                } else if status.next == .recover && model.awsGenerationArchive.hasRemoteAuthorityRisk {
                    Text("Retained keys may have remote authority. Review recovery before changing the anchor.")
                }
            }
            Section("Next step") {
                if model.awsWritePending {
                    Text("Retry the pending profile save above.")
                } else if model.awsGenerationWritePending {
                    Button("Retry pending key metadata save") {
                        Task { await model.updateAWSGenerations { try await $0.retrySave() } }
                    }.disabled(model.busy)
                    Text("Retrying saves the same local update without another AWS operation.")
                } else if model.awsGenerations == nil {
                    Text("Unlock the phone and reopen Roger to check key storage again.")
                } else {
                    switch status.next {
                    case .grant:
                        if model.policy?.requesters.isEmpty == false {
                            grantMenu(entry, sequence: model.awsArchive.sequence)
                        } else { Text("Enroll a requester through the broker before granting AWS access.") }
                    case .stage:
                        NavigationLink("Review local key staging") {
                            AWSLocalKeysView(model: model, profile: profile, origin: entry.origin, stagingOnly: true)
                        }.disabled(disabled)
                    case .enroll:
                        if let generation = status.active {
                            Button("Review AWS enrollment") { enrollment = generation }.disabled(disabled)
                        }
                    case .renew:
                        if let generation = status.active {
                            Button("Review certificate renewal") { renewal = generation }.disabled(disabled)
                        }
                    case .recover:
                        NavigationLink("Review generation recovery") { AWSSettingsView(model: model, page: .recovery) }
                    case .ready:
                        Text("Run `roger aws exec --profile-file FILE --reason TEXT -- COMMAND` from a granted requester, then review the request on this phone.")
                    }
                }
            }
            if status.next != .recover || model.awsGenerationWritePending || model.awsGenerations == nil || model.awsWritePending {
                NavigationLink("Advanced AWS recovery") { AWSSettingsView(model: model, page: .recovery) }
            }
        } else {
            Section("Status") {
                LabeledContent("Profile acceptance", value: "No accepted profile")
                LabeledContent("Requester grants", value: "None")
                LabeledContent("Generation", value: "No selected profile")
            }
            Section("Next step") {
                if model.configuredOrigin != nil {
                    NavigationLink("Review a profile configuration") { AWSSettingsView(model: model, page: .profile) }
                        .disabled(disabled)
                } else { Text("Set a broker in Settings to begin.") }
            }
            if model.awsGenerationArchive.generations.contains(where: { $0.origin == model.configuredOrigin }) {
                NavigationLink("Advanced AWS recovery") { AWSSettingsView(model: model, page: .recovery) }
            }
        }
    }

    private func generationLabel(_ state: AWSSetupStatus.Generation) -> String {
        switch state {
        case .absent: "No local keys"
        case .staged: "Staged locally"
        case .enrolling: "Enrollment in progress or interrupted"
        case .uncertain: "Remote state uncertain"
        case .enrolled: "Enrolled · remote identity verified"
        case .leafExpired: "Leaf certificate expired"
        case .recovery: "Recovery required"
        }
    }

    @ViewBuilder private func recovery(sequence: UInt64) -> some View {
        Section("Retained generations") {
            if model.awsGenerationProtectionVerified {
                Text("Local key metadata protection verified: complete file protection and excluded from backup.")
            }
            Text("If a generation may hold remote authority, check the exact anchor with your AWS administrator before changing it. Actions on a retained generation require its original broker connection.")
            ForEach(model.awsGenerationArchive.generations.filter { generation in
                generation.origin == model.configuredOrigin ||
                    profiles.contains { $0.profile.trustAnchorArn == generation.profile.trustAnchorArn } &&
                    [.enrolling, .uncertain, .enrolled].contains(generation.state)
            }, id: \.id) { generation in
                if let profile = try? AWSProfile(generation.profile) {
                    NavigationLink("\(DisplayText.sanitize(generation.profile.displayName)) · \(generation.state.rawValue)") {
                        AWSLocalKeysView(model: model, profile: profile, origin: generation.origin, selectedGeneration: generation.id)
                    }
                }
            }
        }
        NavigationLink("Import or replace a profile") { AWSSettingsView(model: model, page: .profile) }.disabled(disabled)
        ForEach(profiles, id: \.profile.profileId) { entry in
            Section {
                if let profile = try? AWSProfile(entry.profile) {
                    AWSProfileDetails(profile: profile)
                    Button("Check AWS sign-in compatibility") { authorizationReview = .init(profile: profile) }
                        .disabled(disabled)
                }
                ForEach(entry.grants, id: \.requesterId) { grant in
                    AWSConfigurationValue(title: "Allowed requester", value: grant.requesterId)
                    if let key = try? SSHPublicKey(text: grant.publicKey) {
                        AWSConfigurationValue(title: "Requester fingerprint", value: key.fingerprint)
                    }
                    Button("Revoke requester grant", role: .destructive) {
                        Task {
                            await model.updateAWSTrust {
                                try await $0.revokeGrant(grant.requesterId, profileId: entry.profile.profileId,
                                                         origin: entry.origin, expectedSequence: sequence)
                            }
                        }
                    }.disabled(disabled)
                }
                grantMenu(entry, sequence: sequence)
                Text("Revoking a grant or removing this configuration changes local permission only. It does not disable the AWS trust anchor or revoke existing AWS sessions.")
                    .font(.subheadline).foregroundStyle(.secondary)
                Button("Remove profile configuration", role: .destructive) {
                    Task {
                        await model.updateAWSTrust {
                            try await $0.removeProfile(entry.profile.profileId, origin: entry.origin, expectedSequence: sequence)
                        }
                    }
                }.disabled(disabled)
            } header: { Text(DisplayText.sanitize(entry.profile.displayName)).lineLimit(2) }
        }
    }

    private func grantMenu(_ entry: AWSProfileTrust, sequence: UInt64) -> some View {
        Menu("Review a requester grant") {
            ForEach(model.policy?.requesters ?? [], id: \.id) { requester in
                Button(DisplayText.sanitize(requester.label + " (" + requester.id + ")")) {
                    if let key = try? SSHPublicKey(text: requester.publicKey) {
                        grantReview = .init(id: requester.id, label: requester.label, key: key,
                                           profile: entry, sequence: sequence)
                    }
                }
            }
        }.disabled(disabled || model.policy?.requesters.isEmpty != false)
    }

    private func grantSheet(_ grant: AWSGrantReview) -> some View {
        NavigationStack {
            Form {
                AWSConfigurationValue(title: "Requester", value: grant.label)
                AWSConfigurationValue(title: "Requester ID", value: grant.id)
                AWSConfigurationValue(title: "Fingerprint", value: grant.key.fingerprint)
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
