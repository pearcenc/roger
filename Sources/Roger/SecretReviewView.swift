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
                Text(request.itemId == nil ? "List 1Password item names" : "Release 1Password secret").font(.title2.bold())
                PlainValue(title: "Vault entry", value: (review?.credential.entry.name ?? request.hostId) + " (" + request.hostId + ")")
                if let review {
                    PlainValue(title: "1Password vault ID", value: review.credential.entry.vaultID)
                    PlainValue(title: "Requester key", value: review.requesterFingerprint)
                }
                PlainValue(title: "Requested by", value: (review?.requester.label ?? request.requesterId) + " (" + request.requesterId + ")")
                if let name = request.itemName {
                    PlainValue(title: "Requester-supplied item name", value: name)
                    if let id = request.itemId { PlainValue(title: "Item ID", value: id) }
                    Text("Approval releases the entire supported item, including notes and supported field values.")
                    Text("Released values stay valid until they are changed in 1Password.")
                } else {
                    Text("Approval sends metadata for every item in this vault, including names, IDs and categories.")
                }
                PlainValue(title: "Requester-supplied reason", value: request.reason)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let now = UInt64(context.date.timeIntervalSince1970)
                    Text("Respond within \(request.expiresAt > now ? request.expiresAt - now : 0) seconds").foregroundStyle(.secondary)
                }
                if model.tokenStates[request.hostId]?.invalidated != false { Text("No usable token enrolled. Open Settings to enroll a token. You can deny this request.").foregroundStyle(.orange) }
                if !reviewIsCurrent, (try? model.secretReview(request)) != nil {
                    Button("Review current vault and requester") { review = try? model.secretReview(request) }
                }
                if let message = model.secretMessages[request.id] { Text(message).font(.callout) }
                if let attempt = record?.attempts.last { Text("Last attempt: " + attempt.outcome).font(.caption).foregroundStyle(.secondary) }
            }.padding()
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 12) {
                if record?.decision != nil {
                    Button("Retry saving and delivery") { Task { await model.retrySecret(request) } }
                        .buttonStyle(.borderedProminent).disabled(model.busy)
                } else {
                    if model.busy { ProgressView("Authorizing, reading and delivering…") }
                    HStack(spacing: 24) {
                        Button {
                            if let review { Task { await model.approveSecret(review) } }
                        } label: {
                            DecisionMark(approved: true).frame(width: 60, height: 60).frame(maxWidth: .infinity, minHeight: 76)
                        }.accessibilityLabel("Approve").buttonStyle(.plain)
                            .disabled(model.busy || !reviewIsCurrent)
                        Button(role: .destructive) { note = ""; denying = true; model.busy = true } label: {
                            DecisionMark(approved: false).frame(width: 60, height: 60).frame(maxWidth: .infinity, minHeight: 76)
                        }.accessibilityLabel("Deny").buttonStyle(.plain).disabled(model.busy)
                    }
                }
            }.padding().background(.bar)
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
