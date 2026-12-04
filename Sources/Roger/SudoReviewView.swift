#if os(iOS)
import RogerCore
import SwiftUI

struct SudoReviewView: View {
    @Bindable var model: AppModel
    let request: SudoRequest
    @State private var confirmingDenial = false
    @State private var denialNote = ""

    var body: some View {
        let review = try? model.review(request)
        let operation = CertificateApprovalRequest.sudo(request)
        let record = model.stored(request.requestId)
        let status = model.approvalFeedback.status(for: request.requestId, busy: model.busy) ?? record?.deliveryDescription
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Open a sudo credential window").font(.headline)
                ApprovalFact(title: "Host", value: request.hostId, isLead: true)
                ApprovalFact(title: "Invoking user", value: request.invoker)
                ApprovalFact(title: "Terminal", value: request.terminal.isEmpty ? "No terminal" : request.terminal)
                if let review {
                    ApprovalRequester(name: review.requester.label)
                } else {
                    Label("This request cannot be verified.", systemImage: "exclamationmark.circle")
                }
                Text("Sudoers determines which commands are allowed. Sudo can reuse the approval within its configured credential window. Root actions can have lasting effects.")
                    .font(.subheadline)
                PlainValue(title: "Request ID", value: request.requestId)
            }.padding()
        }
        .approvalBar(status: status) {
            if let record {
                if record.needsDelivery {
                    Button(record.isDurable ? "Retry delivery" : "Retry saving and delivery") { Task { await model.retryCertificate(request.requestId) } }
                        .buttonStyle(.borderedProminent).disabled(model.busy)
                }
            } else {
                ApprovalButtons(
                    busy: model.busy,
                    approveDisabled: review == nil || model.ca == nil || model.keyInvalidated,
                    approveLabel: "Approve sudo window",
                    approveHint: "Uses biometric authorization to approve this sudo request"
                ) {
                    Task { await model.approve(operation) }
                } deny: {
                    denialNote = ""
                    confirmingDenial = true
                }
            }
        }
        .alert("Deny this sudo authentication request?", isPresented: $confirmingDenial) {
            TextField("Optional note", text: $denialNote)
            Button("Cancel", role: .cancel) {}
            Button("Deny request", role: .destructive) {
                let note = denialNote
                Task { await model.deny(operation, note: note) }
            }
            .disabled(denialNote.utf8.count > 4096)
        }
        .id(request.requestId)
    }
}
#endif
