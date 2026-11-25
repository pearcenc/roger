#if os(iOS)
import SwiftUI
import RogerCore

@main
struct RogerApp: App {
    @State private var model = AppModel()
    @UIApplicationDelegateAdaptor(PushDelegate.self) private var pushDelegate
    var body: some Scene {
        WindowGroup {
            MainView(model: model)
                .task { pushDelegate.model = model; await model.load() }

        }
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }
    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

struct MainView: View {
    @Bindable var model: AppModel
    @State private var settings = false
    @State private var showingHistory = false
    @State private var selectedEnrollment: String?
    @State private var queuedRejectionNotice: String?
    @State private var presentedRejectionNotice = ""
    @State private var showingRejectionNotice = false
    @Environment(\.scenePhase) private var phase
    var body: some View {
        NavigationStack {
            Group {
                if let fatal = model.fatal {
                    ContentUnavailableView("Approvals disabled", systemImage: "exclamationmark.shield", description: Text(fatal))
                } else if model.pending.isEmpty && model.pendingSecrets.isEmpty && model.pendingAWS.isEmpty && model.enrollments.isEmpty {
                    if !model.loaded {
                        ProgressView("Checking requests…")
                    } else if model.configuredOrigin == nil {
                        ContentUnavailableView("Connect to your broker", systemImage: "network",
                            description: Text("Open Settings to register this phone."))
                    } else {
                        switch model.queueStatus {
                        case .checking:
                            ProgressView("Checking requests…")
                        case .unreachable:
                            ContentUnavailableView("Broker unreachable", systemImage: "wifi.exclamationmark",
                                description: Text("Could not check for requests. Check your connection and Tailscale. Roger will retry while open."))
                        case .current:
                            ContentUnavailableView("All clear", systemImage: "checkmark.shield", description: Text("No requests waiting"))
                        }
                    }
                } else if let enrollment = model.enrollments.first(where: { $0.id == selectedEnrollment }) {
                    VStack(spacing: 0) {
                        Button("All requests") { selectedEnrollment = nil }.padding().frame(maxWidth: .infinity, alignment: .leading).disabled(model.busy)
                        EnrollmentView(model: model, enrollment: enrollment).id(enrollment.id)
                    }
                } else if model.enrollments.count == 1 && model.pending.isEmpty && model.pendingSecrets.isEmpty && model.pendingAWS.isEmpty, let enrollment = model.enrollments.first {
                    EnrollmentView(model: model, enrollment: enrollment).id(enrollment.id)
                } else if model.pendingSecrets.count == 1 && model.pending.isEmpty && model.pendingAWS.isEmpty && model.enrollments.isEmpty, let request = model.pendingSecrets.first {
                    SecretReviewView(model: model, request: request)
                } else if let selected = model.selected, let request = model.pendingSecrets.first(where: { $0.id == selected }) {
                    VStack(spacing: 0) {
                        Button("All requests") { model.selected = nil }.padding().disabled(model.busy)
                        SecretReviewView(model: model, request: request)
                    }
                } else if model.pendingAWS.count == 1 && model.pending.isEmpty && model.pendingSecrets.isEmpty && model.enrollments.isEmpty, let request = model.pendingAWS.first {
                    AWSReleaseReviewView(model: model, request: request)
                } else if let selected = model.selected, let request = model.pendingAWS.first(where: { $0.requestId == selected }) {
                    VStack(spacing: 0) {
                        Button("All requests") { model.selected = nil }.padding().disabled(model.busy)
                        AWSReleaseReviewView(model: model, request: request)
                    }
                } else if model.pending.count == 1 && model.pendingSecrets.isEmpty && model.pendingAWS.isEmpty && model.enrollments.isEmpty, let request = model.pending.first {
                    ReviewView(model: model, request: request)
                } else if let selected = model.selected, let request = model.pending.first(where: { $0.requestId == selected }) {
                    VStack(spacing: 0) {
                        Button("All requests") { model.selected = nil }.padding().frame(maxWidth: .infinity, alignment: .leading).disabled(model.busy)
                        ReviewView(model: model, request: request)
                    }
                } else {
                    List {
                        if !model.enrollments.isEmpty {
                            Section("New requesters") {
                                ForEach(model.enrollments) { enrollment in
                                    Button { selectedEnrollment = enrollment.id } label: {
                                        VStack(alignment: .leading) {
                                            Text(DisplayText.sanitize(enrollment.label))
                                            Text("Requesting registration").font(.subheadline).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                        ForEach(model.pendingSecrets) { request in
                            Button { model.selected = request.id } label: {
                                VStack(alignment: .leading) {
                                    Text(DisplayText.sanitize((request.itemName ?? "List item names") + " · " + request.hostId))
                                    Text(request.id).font(.caption)
                                }
                            }
                        }
                        ForEach(model.pendingAWS, id: \.requestId) { request in
                            Button { model.selected = request.requestId } label: {
                                VStack(alignment: .leading) {
                                    Text("AWS session · " + DisplayText.sanitize(request.profileId))
                                    Text(request.requestId).font(.caption)
                                }
                            }
                        }
                        ForEach(model.pending, id: \.requestId) { request in
                        Button { model.selected = request.requestId } label: {
                            VStack(alignment: .leading) {
                                Text(DisplayText.sanitize(request.account + " on " + request.hostId)).lineLimit(2)
                                Text(request.requestId).font(.caption).lineLimit(1)
                                if model.isDuplicate(request) { Text("Possible duplicate").foregroundStyle(.orange) }
                            }
                        }
                        }
                    }
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .safeAreaInset(edge: .top) {
                VStack(spacing: 0) {
                    HStack(alignment: .center, spacing: 16) {
                        RogerBrand().fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 16)
                        HStack(spacing: 0) {
                            Button("History", systemImage: "clock.arrow.circlepath") { showingHistory = true }
                                .frame(width: 44, height: 44).contentShape(Rectangle())
                            Button("Settings", systemImage: "gearshape") { settings = true }
                                .frame(width: 44, height: 44).contentShape(Rectangle())
                        }
                        .labelStyle(.iconOnly).font(.title3).buttonStyle(.plain)
                        .foregroundStyle(Color.black)
                        .padding(.horizontal, 4)
                        .background {
                            Capsule().fill(Color.white.shadow(.inner(color: .black.opacity(0.14), radius: 2, x: 0, y: 1)))
                                .frame(height: 36)
                        }
                        .overlay {
                            Capsule().strokeBorder(
                                LinearGradient(colors: [.black.opacity(0.18), .black.opacity(0.04), .white],
                                               startPoint: .top, endPoint: .bottom),
                                lineWidth: 1
                            ).frame(height: 36).allowsHitTesting(false)
                        }
                        .disabled(model.busy)
                    }
                    .padding(.horizontal, 16).padding(.vertical, 2)
                    .background(Color(uiColor: .secondarySystemBackground))
                    Divider()
                    if model.queueStatus == .unreachable && (!(model.pending.isEmpty && model.pendingSecrets.isEmpty && model.pendingAWS.isEmpty) || !model.enrollments.isEmpty) {
                        Text("Broker unreachable. Showing previously fetched requests.")
                            .font(.subheadline).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 8)
                    }
                }
            }
        }
        .onChange(of: model.notificationOpenCount) {
            settings = false; showingHistory = false; selectedEnrollment = nil
        }
        .onChange(of: model.secretRejectionNotice) { _, notice in
            guard let notice else { return }
            queuedRejectionNotice = notice
            model.secretRejectionNotice = nil
            presentRejectionIfReady()
        }
        .onChange(of: model.busy) { _, busy in
            if !busy { presentRejectionIfReady() }
        }
        .sheet(isPresented: $settings) { NavigationStack { SettingsView(model: model) } }
        .sheet(isPresented: $showingHistory) {
            NavigationStack {
                HistoryView(model: model)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done") { showingHistory = false }
                        }
                    }
            }
        }
        .alert("Nothing released", isPresented: $showingRejectionNotice) {
            Button("OK") { showingRejectionNotice = false }
        } message: {
            Text(presentedRejectionNotice)
        }
        .sheet(item: Binding(get: { settings ? nil : model.share }, set: { model.share = $0 })) { ShareSheet(url: $0.url) }
        .task(id: phase == .active && !settings && model.loaded) {
            guard phase == .active, !settings, model.loaded else { return }
            model.queueStatus = .checking
            await model.checkConnection()
            var tick = 0
            await model.refresh()
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                model.expire(); tick = (tick + 1) % 5
                if tick == 0 { await model.refresh() }
            }
        }
    }
    private func presentRejectionIfReady() {
        guard !model.busy, !showingRejectionNotice, let notice = queuedRejectionNotice else { return }
        queuedRejectionNotice = nil
        presentedRejectionNotice = notice
        Task { @MainActor in
            // Finish the queue/busy transition before presenting the notice.
            await Task.yield()
            showingRejectionNotice = true
        }
    }
}

struct RogerBrand: View {
    @ScaledMetric(relativeTo: .title3) private var logoSize = 20
    private let green = Color(red: 34.0 / 255, green: 166.0 / 255, blue: 58.0 / 255)
    var body: some View {
        HStack(spacing: 7) {
            if let path = Bundle.main.path(forResource: "AppLogo", ofType: "png"), let image = UIImage(contentsOfFile: path) {
                Image(uiImage: image).resizable().scaledToFit().frame(width: logoSize, height: logoSize)
                    .blendMode(.multiply).accessibilityHidden(true)
            }
            Text("Roger").font(.title3).foregroundStyle(green)
        }.accessibilityElement(children: .combine)
    }
}

struct EnrollmentView: View {
    @Bindable var model: AppModel
    let enrollment: RequesterEnrollment
    @State private var hosts: Set<String> = []
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Register requester").font(.title2.bold())
                PlainValue(title: "Requested name", value: enrollment.label)
                PlainValue(title: "Requester ID", value: enrollment.id)
                PlainValue(title: "Identity fingerprint", value: enrollment.fingerprint)
                Text("This name was supplied by the requester. Register it only if you recognize the agent you are setting up.")
                Text("Choose which SSH hosts and 1Password vaults this requester may ask to access. Every SSH or 1Password read request still needs your biometric approval.")
                ForEach(["ssh", "vault"], id: \.self) { kind in
                    let entries = model.policy?.hosts.filter { $0.kind == kind } ?? []
                    if !entries.isEmpty {
                        Text(kind == "vault" ? "Allowed 1Password vaults" : "Allowed SSH hosts").font(.headline)
                        ForEach(entries, id: \.id) { host in
                            Toggle(isOn: Binding(get: { hosts.contains(host.id) }, set: { value in
                                if value { hosts.insert(host.id) } else { hosts.remove(host.id) }
                            })) {
                                Text(DisplayText.sanitize(host.name == host.id ? host.name : host.name + " (" + host.id + ")"))
                            }.disabled(model.busy)
                        }
                    }
                }
            }.padding()
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 12) {
                Button("Register requester") { Task { await model.decideEnrollment(enrollment, hosts: Array(hosts), approve: true) } }
                    .buttonStyle(.borderedProminent).disabled(model.busy || hosts.isEmpty)
                Button("Deny registration", role: .destructive) { Task { await model.decideEnrollment(enrollment, hosts: [], approve: false) } }
                    .disabled(model.busy)
            }.frame(maxWidth: .infinity).padding().background(.bar)
        }
        .id(enrollment.id)
    }
}

struct PlainValue: View {
    let title: String
    let value: String
    @State private var expanded = false
    @State private var fullHeight: CGFloat = 0
    @State private var collapsedHeight: CGFloat = 0
    var body: some View {
        let sanitized = DisplayText.sanitize(value)
        FieldBlock(title) {
            VStack(alignment: .leading, spacing: 4) {
                Text(sanitized).foregroundStyle(.primary)
                    .lineLimit(expanded ? nil : 3).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .background {
                        // Measure both layouts at the displayed width. Character
                        // counts cannot predict wrapping or Dynamic Type truncation.
                        Text(sanitized).lineLimit(3).fixedSize(horizontal: false, vertical: true)
                            .hidden().accessibilityHidden(true)
                            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { collapsedHeight = $0 }
                    }
                    .background {
                        Text(sanitized).lineLimit(nil).fixedSize(horizontal: false, vertical: true)
                            .hidden().accessibilityHidden(true)
                            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fullHeight = $0 }
                    }
                if fullHeight > collapsedHeight + 0.5 {
                    Button(expanded ? "Show less" : "Show full text") { expanded.toggle() }.font(.caption)
                }
            }
        }
        .onChange(of: value) { _, _ in expanded = false }
    }
}

struct DecisionMark: View {
    let approved: Bool
    private var color: Color { approved ? Color(red: 34.0 / 255, green: 166.0 / 255, blue: 58.0 / 255) : .red }
    var body: some View {
        GeometryReader { geometry in
            let size = min(geometry.size.width, geometry.size.height)
            let scale = size / 100
            let transform = CGAffineTransform(scaleX: scale, y: scale)
            ZStack {
                Path { path in
                    path.addArc(center: CGPoint(x: 50, y: 50), radius: 38,
                        startAngle: .degrees(74), endAngle: .degrees(388), clockwise: false)
                    if approved {
                        path.move(to: CGPoint(x: 31, y: 51)); path.addLine(to: CGPoint(x: 43, y: 63)); path.addLine(to: CGPoint(x: 69, y: 37))
                    } else {
                        path.move(to: CGPoint(x: 37, y: 37)); path.addLine(to: CGPoint(x: 63, y: 63))
                        path.move(to: CGPoint(x: 63, y: 37)); path.addLine(to: CGPoint(x: 37, y: 63))
                    }
                }.applying(transform).stroke(color, style: StrokeStyle(lineWidth: 8 * scale, lineCap: .round, lineJoin: .round))
                Path { path in
                    path.move(to: CGPoint(x: 75.8, y: 63.7)); path.addLine(to: CGPoint(x: 75.3, y: 83.4))
                    path.addLine(to: CGPoint(x: 91.3, y: 72)); path.closeSubpath()
                }.applying(transform).fill(color)
            }
        }.aspectRatio(1, contentMode: .fit).accessibilityHidden(true)
    }
}

struct FieldBlock<Content: View>: View {
    let title: String
    let content: Content
    @ScaledMetric(relativeTo: .body) private var indent = 10
    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title; self.content = content()
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.body).foregroundStyle(.secondary)
            content.padding(.leading, indent)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct ReviewView: View {
    @Bindable var model: AppModel
    let request: CertificateRequest
    @State private var denying = false
    @State private var note = ""
    var resolved: CertificateReview? { try? model.review(request) }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Approve SSH login").font(.title2.bold())
                PlainValue(title: "Host", value: (resolved?.host.name ?? request.hostId) + " (" + request.hostId + ")")
                PlainValue(title: "Requested login user", value: request.account).font(.title3)
                FieldBlock("Requested source addresses") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(request.sourceAddresses, id: \.self) { source in
                            Text(source == "0.0.0.0/0" ? source + " — any source address" : source)
                                .font(.body.monospaced()).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                        }
                    }
                }
                if let review = resolved {
                    PlainValue(title: "Requested by", value: review.requester.label + " (" + request.requesterId + ")")
                } else { Text("Unknown requester or rejected request. Approval is unavailable.").foregroundStyle(.red) }
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let now = model.approvalTime ?? UInt64(context.date.timeIntervalSince1970)
                    let remaining = request.expiresAt > now ? request.expiresAt - now : 0
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Label("Login window", systemImage: "clock")
                            Spacer()
                            Text(Duration.seconds(request.durationSeconds),
                                 format: .units(allowed: [.hours, .minutes, .seconds], width: .abbreviated))
                                .monospacedDigit()
                        }
                        HStack {
                            Text("New logins until")
                            Spacer()
                            Text(Date(timeIntervalSince1970: Double(now) + Double(request.durationSeconds)),
                                 format: .dateTime.hour().minute().second()).monospacedDigit()
                        }.font(.subheadline).foregroundStyle(.secondary)
                        HStack {
                            Text("Respond within")
                            Spacer()
                            Text(String(format: "%d:%02d", remaining / 60, remaining % 60)).monospacedDigit()
                        }.font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                Text("Approval allows repeated logins during this window. Existing sessions can continue after it ends.")
                    .font(.subheadline).foregroundStyle(.secondary)
                PlainValue(title: "Requester-supplied reason", value: request.reason)
                if model.isDuplicate(request) { Text("Possible duplicate request. Each request requires its own decision.").foregroundStyle(.orange) }

            }.padding()
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 12) {
                if let record = model.stored(request.requestId) {
                    Text(record.deliveryDescription).font(.callout)
                    if let note = record.denialReason { PlainValue(title: "Denial note", value: note) }
                    Button(record.isDurable ? "Retry delivery" : "Retry saving and delivery") { Task { await model.retry(request) } }
                        .buttonStyle(.borderedProminent).disabled(model.busy)
                } else {
                    HStack(spacing: 24) {
                        Button { Task { await model.approve(request) } } label: {
                            Group {
                                if model.busy { ProgressView().controlSize(.large) }
                                else { DecisionMark(approved: true).frame(width: 60, height: 60) }
                            }.frame(maxWidth: .infinity, minHeight: 76).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Approve")
                        .accessibilityHint("Uses biometric authorization to approve this SSH request")
                        .disabled(model.busy || resolved == nil || model.ca == nil || model.keyInvalidated)
                        Button(role: .destructive) { note = ""; denying = true; model.busy = true } label: {
                            DecisionMark(approved: false).frame(width: 60, height: 60)
                                .frame(maxWidth: .infinity, minHeight: 76).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain).accessibilityLabel("Deny").disabled(model.busy)
                    }

                }
            }.padding().background(.bar)
        }
        .sheet(isPresented: $denying, onDismiss: { model.busy = false; model.expire() }) {
            NavigationStack {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                Form {
                    if request.expiresAt <= UInt64(context.date.timeIntervalSince1970) {
                        Text("This request expired. Close this dialog; no decision will be sent.")
                    } else {
                        Text("The note is returned to the requesting agent. It grants no access.")
                        TextField("Optional note", text: $note, axis: .vertical).lineLimit(3...8)
                        Text("\(note.utf8.count) / 4096 UTF-8 bytes").font(.caption)
                        Button("Confirm denial", role: .destructive) {
                            model.busy = false
                            Task { await model.deny(request, note: note); denying = false }
                        }.disabled(note.utf8.count > 4096)
                    }
                }
                }
                .navigationTitle("Deny request")
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { denying = false } } }
            }.presentationDetents([.medium, .large])
        }
    }
}

struct SettingsView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var removeBroker = false
    @State private var replace = false
    @State private var resetLocalData = false
    @ScaledMetric(relativeTo: .body) private var detailIndent = 10
    var body: some View {
        Form {
            Section("Broker") {
                if model.hasBrokerRegistration {
                    if let origin = model.configuredOrigin { PlainValue(title: "Configured origin", value: origin) }
                } else {
                    TextField("HTTPS broker origin", text: $model.brokerURLInput)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    Button("Register this phone") { Task { await model.register() } }
                        .disabled(model.busy || model.ca == nil || model.brokerURLInput.isEmpty)
                }
                PlainValue(title: "Status", value: model.connection)
                if let contact = model.lastContact { PlainValue(title: "Last contact", value: contact.formatted()) }
                Button("Check connection") { Task { await model.checkConnection() } }
                    .disabled(model.busy || model.configuredOrigin == nil)
                if model.configuredOrigin != nil {
                    Button("Remove broker", role: .destructive) { removeBroker = true }.disabled(model.busy)
                }
            }
            Section("Notifications") {
                PlainValue(title: "Permission", value: model.notificationPermission)
                if model.notificationsDenied {
                    Button("Open notification settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                    }
                } else if !model.notificationsAllowed {
                    Button("Enable notifications") { Task { await model.requestNotifications() } }
                }
                PlainValue(title: "Broker sending", value: model.pushSetup.brokerConfigured.map { $0 ? "Configured" : "Disabled" } ?? "Not confirmed")
                PlainValue(title: "APNs environment", value: model.pushSetup.environment ?? "Not enabled in this build")
                PlainValue(title: "Device token", value: model.pushSetup.tokenIssued ? "Issued" : "Not issued")
                PlainValue(title: "Broker acceptance", value: model.pushSetup.tokenAccepted ? "Accepted" : "Not accepted")
                Text(model.pushSetup.summary).font(.subheadline)
                Text(model.pushSetup.detail).font(.subheadline).foregroundStyle(.secondary)
                if model.notificationsAllowed {
                    Button("Retry notification setup") { Task { await model.checkConnection(); await model.requestNotifications() } }
                }
            }
            Section("Certificate authority") {
                if let ca = model.ca {
                    PlainValue(title: "CA fingerprint", value: ca.fingerprint)
                    if model.keyInvalidated { Text("CA key invalidated. Enroll a new key and update host trust. The old key is still trusted on hosts until removed.").foregroundStyle(.red) }
                    Button("Share CA public key") { model.exportCA() }
                    Button("Replace CA key…", role: .destructive) { replace = true }
                } else {
                    Text("Create a Secure Enclave CA key to approve requests. Its private key cannot be exported.")
                    Button("Create CA key") { Task { await model.createCA() } }.disabled(model.busy || model.fatal != nil)
                }
            }
            Section("AWS") {
                NavigationLink("AWS setup and status") { AWSSettingsView(model: model) }
            }
            VaultTokenSettings(model: model)
            Section("Registered requesters") {
                if let policy = model.policy, !policy.requesters.isEmpty {
                    ForEach(policy.requesters, id: \.id) { requester in
                        VStack(alignment: .leading, spacing: 14) {
                            PlainValue(title: "Name", value: requester.label)
                            PlainValue(title: "Requester ID", value: requester.id)
                            let hosts = policy.hosts.filter { $0.requesters.contains(where: { $0.id == requester.id }) }
                            if hosts.isEmpty { PlainValue(title: "Allowed access", value: "None") }
                            ForEach(["ssh", "vault"], id: \.self) { kind in
                                let entries = hosts.filter { $0.kind == kind }
                                if !entries.isEmpty {
                                    FieldBlock(kind == "vault" ? "Allowed 1Password vaults" : "Allowed SSH hosts") {
                                        VStack(alignment: .leading, spacing: 12) {
                                            ForEach(entries, id: \.id) { host in
                                                VStack(alignment: .leading, spacing: 4) {
                                                    Text(DisplayText.sanitize(host.name == host.id ? host.name : host.name + " (" + host.id + ")")).foregroundStyle(.primary)
                                                    if let access = host.requesters.first(where: { $0.id == requester.id }) {
                                                        VStack(alignment: .leading, spacing: 4) {
                                                            if let accounts = access.allowedAccounts {
                                                                Text(DisplayText.sanitize(accounts.isEmpty ? "Login users: none permitted" : "Login users: " + accounts.joined(separator: ", ")))
                                                            }
                                                            if let sources = access.allowedSourceCIDRs {
                                                                Text(sources.isEmpty ? "Sources: none permitted" : "Sources: " + sources.joined(separator: ", "))
                                                            }
                                                        }.font(.subheadline).foregroundStyle(.secondary).padding(.leading, detailIndent)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if model.requesterTrust.contains(where: { $0.origin == model.configuredOrigin && $0.enrollment.id == requester.id && !$0.acknowledged }) {
                                PlainValue(title: "Registration status", value: "Saved; delivery pending")
                            }
                        }.padding(.vertical, 4)
                    }
                } else { Text("No registered requesters").foregroundStyle(.secondary) }
                Text("New requesters appear for approval when they run roger register. Registration does not grant a login.").font(.subheadline)
            }
            Section {
                DisclosureGroup("Developer tools") {
                    if let ca = model.ca { PlainValue(title: "CA public key", value: ca.text) }
                }
                Text("Version \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "") (\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""))").font(.caption)
            }
            Section("Device retirement") {
                Button("Erase all local Roger data…", role: .destructive) {
                    model.localDataResetMessage = nil
                    resetLocalData = true
                }.disabled(model.busy)
                Text("Returns this app to first-launch state. Remote host, broker, 1Password and AWS cleanup remains separate.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .task(id: phase) {
            guard phase == .active else { return }
            await model.refreshNotificationPermission()
            await model.refreshTokens()
            while !Task.isCancelled {
                await model.checkConnection()
                do { try await Task.sleep(for: .seconds(5)) } catch { return }
            }
        }
        .navigationTitle("Settings")
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        .confirmationDialog("Replace the CA key?", isPresented: $replace, titleVisibility: .visible) {
            Button("Replace CA and transport keys", role: .destructive) { Task { await model.createCA(replace: true) } }
        } message: { Text("The old CA remains trusted on hosts until you remove it. Enroll the new public key on every host and pair again. Existing certificates remain valid until expiry or revocation.") }
        .sheet(item: $model.share) { ShareSheet(url: $0.url) }
        .sheet(isPresented: $resetLocalData) { LocalDataResetView(model: model) }
        .confirmationDialog("Remove broker?", isPresented: $removeBroker, titleVisibility: .visible) {
            Button("Remove broker", role: .destructive) { model.removeBroker() }
        } message: {
            Text("Remove this broker connection from Roger? Your CA key, requester trust and history stay on this phone. You can then enter and register a different broker.")
        }
    }
}

#else
import Foundation
@main struct RogerApp {
    static func main() { print("Roger is an iPhone app. Use ./build.sh to build for a physical device.") }
}
#endif
