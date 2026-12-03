#if os(iOS)
import SwiftUI
import RogerCore

struct SecretReviewView: View {
    @Bindable var model: AppModel
    let request: SecretRequest
    @State private var denying = false
    @State private var note = ""
    @State private var review: SecretReview?
    private var reviewIsCurrent: Bool {
        guard let review, let current = try? model.secretReview(request) else { return false }
        return current.matchesAuthorization(of: review)
    }
    var record: SecretHistoryRecord? { model.secretRecord(request.id) }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(request.isDirectory ? "Roger vault entry IDs" : request.itemId == nil ? "List 1Password item names" : "Release 1Password secret")
                    .font(.headline)
                if !request.isDirectory {
                    if let entry = review?.credential.entry {
                        ApprovalFact(title: "Vault", value: entry.name, isLead: true)
                    } else {
                        ApprovalFact(title: "Requested vault", value: request.targetDescription, isLead: true)
                    }
                }
                if let name = request.itemName {
                    ApprovalFact(title: "Item name from requester", value: name)
                }
                if let review {
                    ApprovalRequester(name: review.requester.label)
                } else {
                    PlainValue(title: "Requested by", value: request.requesterId, emphasized: true)
                }
                if request.itemName != nil {
                    Text("Approval releases the entire supported item, including notes and supported field values.")
                    Text("Roger checks the item name in 1Password after approval and releases it only if the names match.")
                    Text("Released values stay valid until they are changed in 1Password.")
                } else if request.isDirectory {
                    Text("This requester asked for the configured Roger entry IDs.")
                } else {
                    Text("Approval sends metadata for every item in this vault, including names, IDs and categories.")
                }
                PlainValue(title: "Reason from requester", value: request.reason.isEmpty ? "No reason provided" : request.reason,
                           previewLines: 2, emphasized: true)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let now = UInt64(context.date.timeIntervalSince1970)
                    Text("Respond within \(request.expiresAt > now ? request.expiresAt - now : 0) seconds").foregroundStyle(.secondary)
                }
                if !request.isDirectory, (try? model.secretReview(request)) == nil { Text("Vault unavailable for this request. Check enrolled vaults in Settings or deny the request.").foregroundStyle(.orange) }
                if !reviewIsCurrent, (try? model.secretReview(request)) != nil {
                    Button("Review current vault and requester") { review = try? model.secretReview(request) }
                }
                if let message = model.secretMessages[request.id] { Text(message).font(.callout) }
                if let attempt = record?.attempts.last { Text("Last attempt: " + attempt.outcome).font(.caption).foregroundStyle(.secondary) }
                DisclosureGroup("Technical details") {
                    VStack(alignment: .leading, spacing: 12) {
                        if let id = request.itemId { PlainValue(title: "Item ID", value: id) }
                        PlainValue(title: "Requester ID", value: request.requesterId)
                        if let review {
                            PlainValue(title: "Requested vault", value: request.targetDescription)
                            PlainValue(title: "Vault entry ID", value: review.credential.entry.id)
                            PlainValue(title: "1Password vault ID", value: review.credential.entry.vaultID)
                            PlainValue(title: "Requester key fingerprint", value: review.requesterFingerprint)
                        }
                    }.padding(.vertical, 8)
                }
            }.padding()
        }
        .approvalBar {
            if record?.decision != nil {
                Button("Retry saving and delivery") { Task { await model.retrySecret(request) } }
                    .buttonStyle(.borderedProminent).disabled(model.busy)
            } else {
                ApprovalButtons(
                    busy: model.busy,
                    approveDisabled: !reviewIsCurrent,
                    approveLabel: "Approve 1Password request",
                    approveHint: "Uses biometric authorization to read from 1Password"
                ) {
                    if let review { Task { await model.approveSecret(review) } }
                } deny: {
                    note = ""
                    denying = true
                    model.busy = true
                }
                if model.busy && !denying { Text("Authorizing, reading and delivering…").font(.callout) }
            }
        }
        .sheet(isPresented: $denying, onDismiss: { model.busy = false; model.expire() }) {
            NavigationStack {
                Form {
                    Text("The note is returned to the requester. Denying reads nothing from 1Password.")
                    TextField("Optional note", text: $note, axis: .vertical)
                    Button("Confirm denial", role: .destructive) {
                        model.busy = false
                        Task { await model.denySecret(request, note: note); denying = false }
                    }.disabled(note.utf8.count > 4096 || request.expiresAt <= model.now)
                }.navigationTitle("Deny request")
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { denying = false } } }
            }
        }
        .task(id: request.id) { review = try? model.secretReview(request) }
        .id(request.id)
    }
}

#endif
