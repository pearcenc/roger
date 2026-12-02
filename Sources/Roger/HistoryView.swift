#if os(iOS)
import SwiftUI
import RogerCore

private enum HistoryEntry: Identifiable {
    case ssh(HistoryRecord)
    case vault(SecretHistoryRecord)

    var id: String {
        switch self {
        case .ssh(let record): "ssh:" + record.id
        case .vault(let record): "vault:" + record.id
        }
    }
    var timestamp: UInt64 {
        switch self {
        case .ssh(let record): record.decidedAt
        case .vault(let record): record.decidedAt ?? record.attempts.last?.time ?? record.request.createdAt
        }
    }
    var title: String {
        switch self {
        case .ssh(let record):
            switch record.request {
            case .ssh(let request): request.account + " on " + request.hostId
            case .sudo(let request): request.invoker + " on " + request.hostId
            }
        case .vault(let record): record.request.isDirectory ? record.request.targetDescription : (record.request.itemName ?? "List item names") + " · " + record.request.targetDescription
        }
    }
    var kind: String {
        switch self {
        case .ssh(let record):
            if case .sudo = record.request { "sudo" }
            else { record.offline ? "SSH · historical file exchange" : "SSH" }
        case .vault(let record) where record.request.isDirectory: "Vault discovery"
        case .vault(let record): record.request.itemId == nil ? "1Password list" : "1Password item"
        }
    }
    var status: HistoryDecisionStatus {
        switch self {
        case .ssh(let record): record.decision == "denied" ? .denied : .approved
        case .vault(let record):
            switch record.decision {
            case "approved": .approved
            case "denied": .denied
            default: record.request.expiresAt <= UInt64(Date().timeIntervalSince1970) ? .expired : .pending
            }
        }
    }
    var needsDelivery: Bool {
        switch self {
        case .ssh(let record): record.needsDelivery
        case .vault(let record): record.needsDelivery
        }
    }
}

private enum HistoryDecisionStatus: String {
    case approved = "Approved", denied = "Denied", pending = "Pending", expired = "Expired"
    var icon: String {
        switch self {
        case .approved: "checkmark.circle.fill"
        case .denied: "xmark.circle.fill"
        case .pending: "clock"
        case .expired: "clock.badge.xmark"
        }
    }
    var color: Color {
        switch self {
        case .approved: .green
        case .denied: .red
        case .pending: .orange
        case .expired: .secondary
        }
    }
}

struct HistoryView: View {
    @Bindable var model: AppModel
    @State private var deleting: HistoryEntry?
    @State private var expandedEntryIDs = Set<String>()
    private var entries: [HistoryEntry] {
        (model.history.map(HistoryEntry.ssh) + model.secretHistory.map(HistoryEntry.vault))
            .sorted { $0.timestamp == $1.timestamp ? $0.id < $1.id : $0.timestamp > $1.timestamp }
    }
    var body: some View {
        List(entries) { entry in
            VStack(alignment: .leading, spacing: 0) {
                Button {
                    if expandedEntryIDs.contains(entry.id) { expandedEntryIDs.remove(entry.id) }
                    else { expandedEntryIDs.insert(entry.id) }
                } label: {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(DisplayText.sanitize(entry.title)).font(.body).lineLimit(1)
                                Spacer(minLength: 8)
                                HStack(spacing: 4) {
                                    Image(systemName: entry.status.icon)
                                    Text(entry.status.rawValue)
                                }
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(entry.status.color)
                                .fixedSize(horizontal: true, vertical: false)
                            }
                            Text(entry.kind + " · " + Date(timeIntervalSince1970: Double(entry.timestamp)).formatted(date: .abbreviated, time: .shortened))
                                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            if entry.needsDelivery {
                                Text("Delivery pending").font(.caption).foregroundStyle(.orange)
                            }
                        }
                        Image(systemName: expandedEntryIDs.contains(entry.id) ? "chevron.down" : "chevron.right")
                            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.vertical, 10)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityHint(expandedEntryIDs.contains(entry.id) ? "Collapse details" : "Expand details")
                if expandedEntryIDs.contains(entry.id) {
                    VStack(alignment: .leading, spacing: 12) {
                        switch entry {
                        case .ssh(let record): sshDetails(record)
                        case .vault(let record): vaultDetails(record)
                        }
                        Button("Delete history…", role: .destructive) { deleting = entry }.disabled(model.busy)
                    }
                    .padding(.top, 4).padding(.bottom, 12)
                }
            }
            .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
        }
        .listStyle(.insetGrouped)
        .environment(\.defaultMinListRowHeight, 44)
        .navigationTitle("History")
        .overlay {
            if entries.isEmpty {
                ContentUnavailableView("No history", systemImage: "clock", description: Text("SSH and 1Password decisions will appear here."))
            }
        }
        .confirmationDialog("Delete this history record?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), titleVisibility: .visible) {
            if let entry = deleting {
                Button("Delete record", role: .destructive) {
                    Task {
                        switch entry {
                        case .ssh(let record): await model.deleteHistory(record)
                        case .vault(let record): await model.deleteSecretHistory(record)
                        }
                        deleting = nil
                    }
                }
            }
        } message: {
            if case .ssh = deleting {
                Text("This does not revoke a signed certificate. Only its request ID is retained to prevent signing it again.")
            } else {
                Text("This removes the local record and any stored encrypted result. It does not revoke values already released. Its request ID is retained to prevent replay.")
            }
        }
    }

    @ViewBuilder private func sshDetails(_ record: HistoryRecord) -> some View {
        PlainValue(title: "Request ID", value: record.id)
        PlainValue(title: "Decision", value: record.decision == "denied" ? "Denied" : "Approved")
        switch record.request {
        case .ssh(let request):
            PlainValue(title: "Account", value: request.account)
            ForEach(request.sourceAddresses, id: \.self) { Text($0).font(.body.monospaced()) }
        case .sudo(let request):
            PlainValue(title: "Invoking user", value: request.invoker)
            PlainValue(title: "Terminal", value: request.terminal.isEmpty ? "No terminal" : request.terminal)
        }
        PlainValue(title: "Intent SHA256", value: record.intentDigest ?? "Unavailable")
        Text(Date(timeIntervalSince1970: Double(record.decidedAt)).formatted())
        if let ca = record.caFingerprint { PlainValue(title: "CA fingerprint", value: ca) }
        if let serial = record.serial { PlainValue(title: "Serial", value: serial) }
        PlainValue(title: "Delivery", value: record.deliveryDescription)
        if record.needsDelivery, record.audience == model.configuredOrigin {
            Button(record.isDurable ? "Retry delivery" : "Retry saving and delivery") { Task { await model.retryCertificate(record.id) } }.disabled(model.busy)
        }
        if let note = record.denialReason { PlainValue(title: "Denial note", value: note) }
        if let expiry = record.validBefore { Text("Certificate valid until \(Date(timeIntervalSince1970: Double(expiry)).formatted()). Revocation requires the CA and serial.") }
    }

    @ViewBuilder private func vaultDetails(_ record: SecretHistoryRecord) -> some View {
        PlainValue(title: "Request ID", value: record.id)
        PlainValue(title: "Vault entry", value: record.reviewedCredential?.entry.id ?? record.request.targetDescription)
        if let credential = record.reviewedCredential {
            PlainValue(title: "1Password vault ID", value: credential.entry.vaultID)
            PlainValue(title: "Token generation", value: credential.generation.uuidString)
        }
        if let id = record.request.itemId { PlainValue(title: "Item ID", value: id) }
        if let name = record.request.itemName { PlainValue(title: "Reviewed item name", value: name) }
        PlainValue(title: "Decision", value: HistoryEntry.vault(record).status.rawValue)
        if let code = record.denialCode { PlainValue(title: "Denial code", value: code) }
        PlainValue(title: "Delivery", value: record.delivery.rawValue)
        PlainValue(title: "Intent SHA256", value: record.intentDigest ?? "Unavailable")
        if let time = record.decidedAt { Text(Date(timeIntervalSince1970: Double(time)).formatted()) }
        if let note = record.denialReason { PlainValue(title: "Denial note", value: note) }
        if let digest = record.sealedDigest { PlainValue(title: "Sealed SHA256", value: digest) }
        ForEach(Array(record.attempts.enumerated()), id: \.offset) { _, attempt in
            Text(Date(timeIntervalSince1970: Double(attempt.time)).formatted() + " · " + attempt.outcome)
        }
        if record.needsDelivery && record.audience == model.configuredOrigin {
            Button("Retry delivery") { Task { await model.retrySecret(record.request) } }.disabled(model.busy)
        }
    }
}
#endif
