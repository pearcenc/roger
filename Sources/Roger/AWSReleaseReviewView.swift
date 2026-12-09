#if os(iOS)
import SwiftUI
import RogerCore

struct AWSReleaseReviewView: View {
    @Bindable var model: AppModel
    let request: AWSRequest
    @State private var note = ""

    private var profile: AWSProfileFields? {
        guard let origin = model.configuredOrigin else { return nil }
        return model.awsArchive.profiles.first { $0.origin == origin && $0.profile.profileId == request.profileId }?.profile
    }
    private var requester: String {
        let label = model.activeRequesters.first { $0.id == request.requesterId }?.label
        return (label.map { $0 + " (" + request.requesterId + ")" }) ?? request.requesterId
    }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Approve AWS session").font(.title2.bold())
                Text("This releases temporary AWS access keys to the requester for one command. The broker receives only encrypted bytes.")
                    .foregroundStyle(.orange)
                PlainValue(title: "Profile", value: (profile?.displayName ?? request.profileId) + " (" + request.profileId + ")")
                if let profile {
                    PlainValue(title: "AWS account", value: profile.accountId)
                    PlainValue(title: "Role", value: profile.roleArn)
                    PlainValue(title: "Expected permission scope (descriptive)", value: profile.permissionScope)
                }
                PlainValue(title: "Requested by", value: requester)
                PlainValue(title: "Reason", value: request.reason)
                FieldBlock("Session lifetime") { Text("15 minutes").monospacedDigit() }
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let current = model.approvalTime ?? UInt64(context.date.timeIntervalSince1970)
                    let remaining = request.expiresAt > current ? request.expiresAt - current : 0
                    FieldBlock("Approval deadline") { Text("\(remaining)s remaining").monospacedDigit() }
                }
                TextField("Optional denial note", text: $note, axis: .vertical).textFieldStyle(.roundedBorder)
                    .disabled(model.awsReleaseRecord(request.requestId)?.decision != nil)
            }.padding()
        }
        .approvalBar(status: model.approvalFeedback.status(for: request.requestId, busy: model.busy)) {
            if let record = model.awsReleaseRecord(request.requestId), record.decision != nil {
                if record.needsDelivery {
                    ApprovalActionButton("Retry stored decision") { Task { await model.retryAWS(request) } }
                        .buttonStyle(.borderedProminent).disabled(model.busy)
                }
            } else {
                ApprovalButtons(
                    busy: model.busy,
                    approveDisabled: profile == nil,
                    approveLabel: "Approve 15-minute AWS session",
                    approveHint: "Uses fresh biometric authorization for this AWS request"
                ) {
                    Task { await model.approveAWS(request) }
                } deny: {
                    Task { await model.denyAWS(request, note: note) }
                }
            }
        }
    }
}
#endif
