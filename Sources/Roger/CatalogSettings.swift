#if os(iOS)
import Foundation
import SwiftUI
import RogerCore

extension AppModel {
    func refreshCatalogStatus(entryID: String) async {
        guard !busy, registered, let client, let origin = configuredOrigin,
              catalogChecking.insert(entryID).inserted else { return }
        defer { catalogChecking.remove(entryID) }
        do {
            let status = try await client.catalogStatus(entryID: entryID)
            guard configuredOrigin == origin else { return }
            vaultCatalogStatus[entryID] = status
            vaultCatalogMessage[entryID] = nil
        } catch {
            guard configuredOrigin == origin else { return }
            vaultCatalogStatus[entryID] = nil
            vaultCatalogMessage[entryID] = "Could not check metadata discovery for this vault."
        }
    }

    func publishCatalog(entryID: String) async {
        guard !busy, !catalogChecking.contains(entryID), registered, vaultCatalogStatus[entryID]?.enabled == true,
              let client, let origin = configuredOrigin,
              let host = policy?.hosts.first(where: { $0.id == entryID && $0.kind == "vault" }),
              let vaultID = host.vaultId else { return }
        busy = true; defer { busy = false }
        vaultCatalogMessage[entryID] = "Reading item metadata…"
        do {
            let data = try await CatalogPublication.read(reader: vaultReader(entryID: entryID), vaultID: vaultID)
            guard configuredOrigin == origin,
                  policy?.hosts.contains(where: { $0.id == entryID && $0.vaultId == vaultID }) == true else {
                throw ApprovalError.policyRejected
            }
            let status = try await client.catalogStatus(entryID: entryID, method: "PUT", publication: data)
            guard configuredOrigin == origin else { return }
            vaultCatalogStatus[entryID] = status
            vaultCatalogMessage[entryID] = "Complete metadata snapshot published. Secret reads still require approval."
        } catch {
            guard configuredOrigin == origin else { return }
            // Do not claim that a failed read/upload replaced the last snapshot.
            // A lost acknowledgment is resolved by an explicit status refresh;
            // never silently repeat the provider read or publication.
            vaultCatalogMessage[entryID] = "Publication was not confirmed. Check publication status before trying again."
        }
        await refreshTokens()
    }

}

struct VaultCatalogSettings: View {
    @Bindable var model: AppModel
    let host: PhonePolicy.Host
    @State private var confirmingPublication = false
    private var status: VaultCatalogStatus? { model.vaultCatalogStatus[host.id] }

    var body: some View {
        Group {
            if let status {
                if let stamp = status.publishedAt {
                    PlainValue(title: "Last published snapshot", value: Date(timeIntervalSince1970: Double(stamp)).formatted())
                } else { Text("No metadata snapshot published.").foregroundStyle(.secondary) }
                if status.enabled {
                    Button(status.publishedAt == nil ? "Publish item metadata" : "Refresh published metadata") {
                        confirmingPublication = true
                    }
                    .disabled(model.busy || model.catalogChecking.contains(host.id) || !model.registered || !model.tokenStorageReady || model.tokenStates[host.id]?.invalidated != false)
                    Text("The broker retains item IDs, names and categories for authorized requesters. This is the last published snapshot; changes in 1Password require explicit republication.")
                        .font(.subheadline).foregroundStyle(.secondary)
                } else {
                    Text("Metadata discovery is disabled at the broker. Retained snapshots are inaccessible.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Button("Check publication status") { Task { await model.refreshCatalogStatus(entryID: host.id) } }
                .disabled(model.busy || model.catalogChecking.contains(host.id) || !model.registered)
            if let message = model.vaultCatalogMessage[host.id] { Text(message).font(.subheadline) }
        }
        .task(id: model.configuredOrigin) { await model.refreshCatalogStatus(entryID: host.id) }
        .confirmationDialog("Publish item metadata?", isPresented: $confirmingPublication, titleVisibility: .visible) {
            Button("Read and publish with biometrics") { Task { await model.publishCatalog(entryID: host.id) } }
        } message: {
            Text("The broker will retain every item’s ID, name and category and serve them to requesters authorized for this vault without further approval. No secret values or notes are published. Each secret release still needs approval.")
        }
    }
}
#endif
