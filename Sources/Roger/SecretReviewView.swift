#if os(iOS)
import SwiftUI
import RogerCore

struct SecretReviewView: View {
    @Bindable var model: AppModel
    let request: SecretRequest
    @State private var denying = false
    @State private var note = ""
    var review: SecretReview? { try? model.secretReview(request) }
    var record: SecretHistoryRecord? { model.secretRecord(request.id) }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(request.itemId == nil ? "List 1Password item names" : "Release 1Password secret").font(.title2.bold())
                PlainValue(title: "Vault", value: (review?.host.name ?? request.hostId) + " (" + request.hostId + ")")
                PlainValue(title: "Requested by", value: (review?.requester.label ?? request.requesterId) + " (" + request.requesterId + ")")
                if let name = request.itemName {
                    PlainValue(title: "Requester-supplied item name", value: name)
                    Text("Released values stay valid until they are changed in 1Password.")
                } else {
                    Text("Every item name in this vault will be read and sent encrypted to the requester. No secret value is released.")
                }
                PlainValue(title: "Requester-supplied reason", value: request.reason)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let now = UInt64(context.date.timeIntervalSince1970)
                    Text("Respond within \(request.expiresAt > now ? request.expiresAt - now : 0) seconds").foregroundStyle(.secondary)
                }
                if model.tokenStates[request.hostId]?.invalidated != false { Text("No usable token enrolled. Open Settings to enroll a token. You can deny this request.").foregroundStyle(.orange) }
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
                        Button { Task { await model.approveSecret(request) } } label: {
                            DecisionMark(approved: true).frame(width: 60, height: 60).frame(maxWidth: .infinity, minHeight: 76)
                        }.accessibilityLabel("Approve").buttonStyle(.plain)
                            .disabled(model.busy || review == nil || model.tokenStates[request.hostId]?.invalidated != false)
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
        .id(request.id)
    }
}

struct SecretHistoryView: View {
    @Bindable var model: AppModel
    var body: some View {
        List(model.secretHistory) { record in
            DisclosureGroup {
                PlainValue(title: "Request ID", value: record.id)
                PlainValue(title: "Vault entry", value: record.request.hostId)
                if let id = record.request.itemId { PlainValue(title: "Item ID", value: id) }
                if let name = record.request.itemName { PlainValue(title: "Reviewed item name", value: name) }
                PlainValue(title: "Decision", value: record.denialCode ?? record.decision ?? "Read not completed")
                PlainValue(title: "Delivery", value: record.delivery.rawValue)
                if let time = record.decidedAt { Text(Date(timeIntervalSince1970: Double(time)).formatted()) }
                if let note = record.denialReason { PlainValue(title: "Denial note", value: note) }
                if let digest = record.sealedDigest { PlainValue(title: "Sealed SHA256", value: digest) }
                ForEach(Array(record.attempts.enumerated()), id: \.offset) { _, attempt in
                    Text(Date(timeIntervalSince1970: Double(attempt.time)).formatted() + " · " + attempt.outcome)
                }
                if record.needsDelivery && record.audience == model.configuredOrigin {
                    Button("Retry delivery") { Task { await model.retrySecret(record.request) } }.disabled(model.busy)
                }
                Button("Delete history", role: .destructive) { Task { await model.deleteSecretHistory(record) } }.disabled(model.busy)
            } label: {
                Text(DisplayText.sanitize((record.request.itemName ?? "List item names") + " · " + record.request.hostId))
            }
        }.navigationTitle("1Password history")
    }
}
#endif
