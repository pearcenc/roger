#if os(iOS)
import SwiftUI
import CryptoKit
import RogersCore

struct RogerLogo: View {
    var body: some View {
        if let path = Bundle.main.path(forResource: "AppLogo", ofType: "png"),
           let image = UIImage(contentsOfFile: path) {
            Image(uiImage: image).resizable().scaledToFit()
        } else {
            Image(systemName: "checkmark.circle").resizable().scaledToFit().foregroundStyle(.green)
        }
    }
}

struct RequestsScreen: View {
    @Bindable var model: SpikeModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var settings = ProcessInfo.processInfo.arguments.contains("--show-settings")

    var body: some View {
        NavigationStack {
            Group {
                if let request = model.reviewRequest {
                    RequestReview(model: model, request: request)
                } else if model.pendingRequests.isEmpty {
                    VStack(spacing: 20) {
                        RogerLogo()
                            .frame(width: 80, height: 80)
                            .accessibilityHidden(true)
                        Text("All clear").font(.largeTitle.bold())
                        Text("No requests waiting.")
                            .font(.title3).foregroundStyle(.secondary)
                        if model.caPoint == nil {
                            Button("Set up Roger") { settings = true }.buttonStyle(.borderedProminent)
                        }
                    }.frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 16) {
                            Text("Waiting for you").font(.largeTitle.bold()).padding(.top, 12)
                            Text("Choose a request to review.").foregroundStyle(.secondary)
                            ForEach(model.pendingRequests, id: \.id) { request in
                                Button { withAnimation { model.select(request) } } label: {
                                    HStack(spacing: 16) {
                                        Image(systemName: request.isSecretSimulation ? "key.fill" : "terminal").font(.title2).foregroundStyle(.teal)
                                            .frame(width: 48, height: 48).background(.teal.opacity(0.1), in: RoundedRectangle(cornerRadius: 14))
                                        VStack(alignment: .leading, spacing: 6) {
                                            Text(request.isSecretSimulation ? "1Password secret · simulation" : "SSH access").font(.headline).foregroundStyle(.primary)
                                            Text(request.isSecretSimulation ? (request.itemName ?? "Demo item") : "Docker test host · \(request.requestedAccount)").font(.subheadline).foregroundStyle(.secondary)
                                            RequestDeadline(request: request)
                                        }
                                        Spacer(minLength: 0)
                                        Image(systemName: "chevron.right").font(.footnote.bold()).foregroundStyle(.tertiary)
                                    }.padding(20).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
                                }.buttonStyle(.plain)
                            }
                        }.padding(24)
                    }
                }
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("Roger")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    if model.pendingRequests.count > 1, model.selectedRequestID != nil {
                        Button { withAnimation { model.selectedRequestID = nil } } label: {
                            Label("Requests", systemImage: "chevron.left")
                        }.disabled(model.busy)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { settings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Settings").disabled(model.busy)
                }
            }
            .safeAreaInset(edge: .top, spacing: 0) {
                if !model.feedback.isEmpty {
                    Label(model.feedback, systemImage: "checkmark.circle.fill")
                        .font(.subheadline.weight(.medium)).foregroundStyle(.teal)
                        .padding(14).frame(maxWidth: .infinity).background(.regularMaterial)
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if !model.error.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Needs attention").font(.headline)
                        Text(model.error).font(.footnote)
                        HStack {
                            Button("Retry") { Task { await model.refreshPush() } }.disabled(model.busy)
                            Spacer()
                            Button("Dismiss") { model.error = "" }
                        }
                    }.padding(20).background(.regularMaterial)
                }
            }
            .sheet(isPresented: $settings) { RogersSettings(model: model) }
            .task {
                model.load()
                while !Task.isCancelled {
                    if scenePhase == .active { await model.refreshPush() }
                    try? await Task.sleep(for: .seconds(5))
                }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .active { Task { await model.refreshPush() } }
            }
        }.tint(.teal)
    }
}

struct RequestDeadline: View {
    let request: DockerTestRequest
    var body: some View {
        if let deadline = request.expiresAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = max(0, Int(deadline - context.date.timeIntervalSince1970))
                Text(remaining > 0 ? "\(remaining / 60)m \(remaining % 60)s to respond" : "Request expired")
                    .font(.caption.weight(.medium)).monospacedDigit()
                    .foregroundStyle(remaining < 30 ? Color.orange : Color.secondary)
            }
        }
    }
}

struct RequestReview: View {
    @Bindable var model: SpikeModel
    let request: DockerTestRequest
    @State private var denialRequest: DockerTestRequest?
    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(alignment: .leading, spacing: 28) {
                    VStack(alignment: .leading, spacing: 18) {
                        Image(systemName: request.isSecretSimulation ? "key.fill" : "terminal")
                            .font(.system(size: 32, weight: .medium)).foregroundStyle(.teal)
                            .frame(width: 72, height: 72).background(.teal.opacity(0.1), in: RoundedRectangle(cornerRadius: 22))
                        Text(request.isSecretSimulation ? "Release 1Password\nsecret" : "Allow SSH\naccess?").font(.system(.largeTitle, design: .rounded, weight: .bold))
                        Text(request.isSecretSimulation ? (request.itemName ?? "Demo item") : "Docker test host").font(.title2.weight(.semibold))
                        Text(request.isSecretSimulation ? "Rogers Demo vault" : "Sign in as \(request.requestedAccount)").font(.title3).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Requested SSH user").font(.caption).foregroundStyle(.secondary)
                        Text(request.requestedAccount).font(.headline.monospaced()).textSelection(.enabled)
                        Text("Requested source CIDRs").font(.caption).foregroundStyle(.secondary)
                        ForEach(request.sourceAddress.split(separator: ",").map(String.init), id: \.self) { cidr in
                            Text(cidr).font(.subheadline.monospaced()).textSelection(.enabled)
                        }
                    }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
                    if request.isSecretSimulation {
                        Label("Simulation · no secret will be released", systemImage: "testtube.2")
                            .font(.subheadline.weight(.semibold)).foregroundStyle(.orange)
                    }
                    VStack(alignment: .leading, spacing: 18) {
                        Label("Configured test requester", systemImage: "desktopcomputer").font(.subheadline.weight(.medium))
                        Divider()
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Requester-supplied reason").font(.caption).foregroundStyle(.secondary)
                            Text(request.reason ?? "Test access to the disposable SSH host.").font(.body).lineLimit(6)
                        }
                    }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
                    VStack(alignment: .leading, spacing: 12) {
                        Label(request.isSecretSimulation ? "Expires 60 seconds after approval (simulated)" : "Valid for 5 minutes", systemImage: "clock").font(.subheadline.weight(.semibold))
                        Text(request.isSecretSimulation ? "for cert only. 1P secrets probably remain valid" : "Grants this account’s permissions. Existing sessions continue after the certificate expires.")
                            .font(.footnote).foregroundStyle(.secondary)
                        DisclosureGroup("Technical details") {
                            VStack(alignment: .leading, spacing: 12) {
                                detail("Principal", request.principal)
                                detail("Source address", request.sourceAddress)
                                detail("Request ID", request.id.uuidString.lowercased())
                                if let leaf = try? Ed25519PublicKey.parse(request.leafPublicKey) {
                                    var wire = SSHWire(); let _ = wire.string("ssh-ed25519"); let _ = wire.string(leaf)
                                    detail("Leaf fingerprint", "SHA256:" + Data(SHA256.hash(data: wire.data)).base64EncodedString().replacingOccurrences(of: "=", with: ""))
                                }
                                Text("Requester intent signatures are not yet implemented in this test build.").font(.caption).foregroundStyle(.secondary)
                            }.padding(.top, 12)
                        }.font(.footnote)
                    }
                    Spacer(minLength: 0)

                }.padding(24).frame(minHeight: max(0, geometry.size.height - 48), alignment: .topLeading)
            }
        }
        .sheet(item: $denialRequest) { request in
            DenialDialog(model: model, request: request)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            decisions.padding(.horizontal, 24).padding(.top, 14).background(.regularMaterial)
        }
    }
    private var decisions: some View {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        VStack(spacing: 18) {
                            RequestDeadline(request: request)
                            Button {
                                model.select(request)
                                model.approve()
                            } label: {
                                HStack {
                                    if model.busy { ProgressView().tint(.white) } else { Image(systemName: "faceid") }
                                    Text(model.busy ? "Approving…" : "Approve with Face ID").fontWeight(.semibold)
                                }.frame(maxWidth: .infinity).padding(.vertical, 10)
                            }.buttonStyle(.borderedProminent).controlSize(.large)
                                .disabled(model.busy || (model.caPoint == nil && !request.isSecretSimulation) || (request.expiresAt ?? 0) <= context.date.timeIntervalSince1970)
                            Button("Deny request", role: .destructive) {
                                denialRequest = request
                            }.disabled(model.busy).padding(.bottom, 4)
                        }
                    }
    }
    private func detail(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).foregroundStyle(.secondary)
            Text(value).font(.caption.monospaced()).textSelection(.enabled)
        }
    }
}

struct DenialDialog: View {
    @Bindable var model: SpikeModel
    let request: DockerTestRequest
    @Environment(\.dismiss) private var dismiss
    @State private var reason = ""
    @State private var sending = false
    @State private var deliveryError = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("You can include a reason for the requesting agent.")
                        .foregroundStyle(.secondary)
                    ZStack(alignment: .topLeading) {
                        if reason.isEmpty {
                            Text("Reason (optional)").foregroundStyle(.tertiary)
                                .padding(.top, 8).padding(.leading, 5).allowsHitTesting(false)
                        }
                        TextEditor(text: $reason).frame(minHeight: 130)
                            .accessibilityLabel("Denial reason, optional").scrollContentBackground(.hidden)
                    }
                    if reason.utf8.count > 4096 { Text("Please shorten your reason.").foregroundStyle(.red) }
                }
                if !deliveryError.isEmpty { Section { Text(deliveryError).foregroundStyle(.red) } }
                Section {
                    Button(role: .destructive) {
                        sending = true; deliveryError = ""
                        Task {
                            if await model.denyPush(request, reason: reason) { dismiss() }
                            else { deliveryError = model.error.isEmpty ? "Could not send the denial. Try again." : model.error }
                            sending = false
                        }
                    } label: {
                        HStack {
                            if sending { ProgressView() }
                            Text(sending ? "Sending denial…" : "Deny request")
                        }.frame(maxWidth: .infinity)
                    }.disabled(sending || model.busy || reason.utf8.count > 4096)
                }
            }.navigationTitle("Deny request?").navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }.disabled(sending)
                    }
                }
        }.presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
            .interactiveDismissDisabled(sending)
    }
}

struct RogersSettings: View {
    @Bindable var model: SpikeModel
    @Environment(\.dismiss) private var dismiss
    @State private var importing = false
    private var apnsEnvironment: String {
        switch Bundle.main.object(forInfoDictionaryKey: "RogerAPNsEnvironment") as? String {
        case "development": return "Sandbox"
        case "production": return "Production"
        default: return "Not enabled"
        }
    }
    var body: some View {
        NavigationStack {
            Form {
                Section("Broker") {
                    if let connection = model.push.connection {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("URL").font(.caption).foregroundStyle(.secondary)
                            Text(connection.baseURL.absoluteString)
                                .font(.subheadline.monospaced()).textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                            Button { UIPasteboard.general.string = connection.baseURL.absoluteString } label: {
                                Label("Copy URL", systemImage: "doc.on.doc")
                            }.font(.footnote)
                        }.padding(.vertical, 4)
                        LabeledContent("Connection", value: model.push.isReachable == true ? "Connected" : model.push.isReachable == false ? "Unavailable" : "Not checked")
                            .fixedSize(horizontal: false, vertical: true)
                        LabeledContent("Last contact", value: model.push.lastContact?.formatted(date: .omitted, time: .standard) ?? "Not yet checked")
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Check connection") { Task { await model.refreshPush() } }.disabled(model.busy || model.refreshing)
                    } else {
                        Text("No broker configured").foregroundStyle(.secondary)
                    }
                }
                Section("Notifications") {
                    LabeledContent("Permission", value: model.push.notificationPermission)
                    LabeledContent("Push registration", value: model.push.registeredAt != nil ? "Registered with broker" : "Not registered this session")
                    LabeledContent("APNs environment", value: apnsEnvironment)
                    Button("Enable notifications") { Task { await model.enablePush() } }
                    if model.push.notificationPermission == "Disabled" {
                        Button("Open notification settings") {
                            if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                        }
                    }
                }
                if let connection = model.push.connection {
                    Section("Access policy") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Allowed SSH users").font(.caption).foregroundStyle(.secondary)
                            Text(connection.allowedAccounts.map { $0.isEmpty ? "None" : $0.joined(separator: ", ") } ?? "Any requested user · approval required")
                            Text("Allowed source CIDRs").font(.caption).foregroundStyle(.secondary)
                            Text(connection.allowedSourceCIDRs.map { $0.isEmpty ? "None" : $0.joined(separator: ", ") } ?? "Any requested CIDRs · approval required")
                        }.padding(.vertical, 4)
                        LabeledContent("SSH certificate validity", value: "5 minutes")
                        Text("Optional restrictions. The requested user and CIDRs are always shown before approval.").font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Section("Certificate authority") {
                    if model.caPoint == nil {
                        Text("Create your phone’s signing key to approve access.")
                        Button("Create signing key", action: model.create)
                    } else {
                        Label("Key protected by Secure Enclave", systemImage: "lock.shield")
                        Text(model.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                        if let url = model.caURL { ShareLink("Export public key", item: url) }
                    }
                }
                Section("1Password") {
                    NavigationLink("1Password spike") { OnePasswordSpikeView() }
                }
                Section {
                    DisclosureGroup("Developer tools") {
                        Button("Load prepared Docker test") { model.loadDockerTest() }
                        Button("Import Ed25519 public key") { importing = true }
                        TextEditor(text: $model.leafText).frame(minHeight: 90).font(.caption.monospaced())
                        TextField("Principal", text: $model.principal)
                        TextField("Source IPv4 CIDR", text: $model.source)
                        Button("Sign manual test certificate") { model.approve() }
                            .disabled(model.caPoint == nil || model.leafText.isEmpty || model.source.isEmpty)
                        if let url = model.certificateURL { ShareLink("Export certificate", item: url) }
                        Text(model.dockerStatus).font(.footnote)
                    }.autocorrectionDisabled().textInputAutocapitalization(.never)
                }.disabled(model.busy || model.remoteRequest)
                Section("About") {
                    LabeledContent("App", value: "Roger")
                    LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown")
                    LabeledContent("Build", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "Unknown")
                }
            }.navigationTitle("Settings").navigationBarTitleDisplayMode(.inline)
                .task { await model.push.updateNotificationPermission() }
                .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
                .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
                    switch result {
                    case .success(let url): model.importLeaf(url)
                    case .failure(let error): model.error = error.localizedDescription
                    }
                }
        }.tint(.teal)
    }
}
#endif
