#if os(iOS)
import AWSAuth
import RogerCore
import SwiftUI

struct AWSLeafRenewalView: View {
    @Bindable var model: AppModel
    let generation: AWSLocalGeneration
    @Environment(\.dismiss) private var dismiss
    @State private var failure: String?
    @State private var renewedExpiry: UInt64?
    @State private var task: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            Form {
                AWSConfigurationValue(title: "Profile", value: generation.profile.displayName)
                AWSConfigurationValue(title: "Trust anchor", value: generation.profile.trustAnchorArn)
                if let renewedExpiry {
                    Label("Certificate renewed and verified", systemImage: "checkmark.circle")
                    LabeledContent("New leaf expiry", value: Date(timeIntervalSince1970: TimeInterval(renewedExpiry)).formatted())
                } else {
                    if let plan = generation.plan {
                        LabeledContent("Current leaf expiry", value: Date(timeIntervalSince1970: TimeInterval(plan.leafNotAfter)).formatted())
                        if let expiry = plan.nextLeafExpiry(at: model.now) {
                            LabeledContent("Proposed leaf expiry", value: Date(timeIntervalSince1970: TimeInterval(expiry)).formatted())
                        }
                    }
                    Text("Roger keeps the current CA and authentication key. Two biometric prompts authorize signing a new certificate and verifying it with AWS. AWS sign-in is unnecessary for this renewal.")
                    if let failure { Text(failure) }
                    if task != nil {
                        ProgressView("Renewing certificate…")
                        Button("Cancel renewal", role: .cancel) { task?.cancel() }
                    } else {
                        Button("Renew and verify certificate") { renew() }
                            .disabled(model.busy || model.awsWritePending || model.awsGenerationWritePending ||
                                      generation.plan?.nextLeafExpiry(at: model.now) == nil)
                    }
                }
            }
            .navigationTitle("Renew AWS certificate")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(renewedExpiry == nil ? "Close" : "Done") { dismiss() }.disabled(task != nil)
                }
            }
            .interactiveDismissDisabled(task != nil)
        }
    }

    private func renew() {
        guard task == nil, !model.busy, !model.awsWritePending, !model.awsGenerationWritePending,
              let trust = model.awsTrust, let keys = model.awsKeys,
              let ledger = model.awsGenerations, let leaf = generation.leafCertificate,
              model.configuredOrigin == generation.origin else { return }
        failure = nil
        let sequence = model.awsArchive.sequence
        let now = model.now
        model.busy = true
        task = Task { @MainActor in
            defer { model.busy = false; task = nil }
            do {
                let sessions = AWSRolesAnywhereSessions(keys: keys)
                try await ledger.renewLeaf(generation.id, trust: trust, sequence: sequence, expectedLeaf: leaf, now: now) {
                    try await sessions.verifyAuthentication(generation: $0)
                }
                model.awsGenerationArchive = await ledger.snapshot()
                renewedExpiry = model.awsGenerationArchive.generations.first { $0.id == generation.id }?.plan?.leafNotAfter
            } catch {
                model.awsGenerationArchive = await ledger.snapshot()
                model.awsGenerationWritePending = await ledger.hasPendingWrite
                failure = model.awsGenerationWritePending
                    ? "The verified certificate save is pending. Close this review and retry the save in AWS setup."
                    : "Renewal did not complete. Roger kept the previous certificate."
            }
        }
    }
}
#endif
