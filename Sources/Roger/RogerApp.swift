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
    @State private var reviewTransition = ApprovalReviewTransition()
    @State private var queuedRejectionNotice: String?
    @State private var presentedRejectionNotice = ""
    @State private var showingRejectionNotice = false
    @Environment(\.scenePhase) private var phase
    var body: some View {
        let review = displayedReview
        let showingReview = phase == .active && !settings && !showingHistory && !showingRejectionNotice
        let delay = showingReview ? reviewTransition.delay : nil
        NavigationStack {
            Group {
                if let fatal = model.fatal {
                    ContentUnavailableView("Approvals disabled", systemImage: "exclamationmark.shield", description: Text(fatal))
                } else if pendingReviewCount == 0 {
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
                } else if let review {
                    VStack(spacing: 0) {
                        if pendingReviewCount > 1 {
                            Button("All requests") { clearSelection() }
                                .padding().frame(maxWidth: .infinity, alignment: .leading).disabled(model.busy)
                        }
                        reviewContent(review)
                            .id(review.identity)
                            .environment(\.approvalReviewControls, reviewControls(for: review.identity))
                    }
                } else {
                    List {
                        if !model.enrollments.isEmpty {
                            Section("New requesters") {
                                ForEach(model.enrollments) { enrollment in
                                    Button { clearSelection(); selectedEnrollment = enrollment.id } label: {
                                        VStack(alignment: .leading) {
                                            Text(DisplayText.sanitize(enrollment.label))
                                            Text("Requesting registration").font(.subheadline).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                        ForEach(model.pendingSecrets) { request in
                            Button { clearSelection(); model.selected = request.id } label: {
                                VStack(alignment: .leading) {
                                    Text(DisplayText.sanitize(request.isDirectory ? request.targetDescription : (request.itemName ?? "List item names") + " · " + request.targetDescription))
                                    Text(request.id).font(.caption)
                                }
                            }
                        }
                        ForEach(model.pendingAWS, id: \.requestId) { request in
                            Button { clearSelection(); model.selected = request.requestId } label: {
                                VStack(alignment: .leading) {
                                    Text("AWS session · " + DisplayText.sanitize(request.profileId))
                                    Text(request.requestId).font(.caption)
                                }
                            }
                        }
                        ForEach(model.pending, id: \.requestId) { request in
                            Button { clearSelection(); model.selected = request.requestId } label: {
                                VStack(alignment: .leading) {
                                    switch request {
                                    case .ssh(let ssh):
                                        Text(DisplayText.sanitize(ssh.account + " on " + ssh.hostId)).lineLimit(2)
                                        if model.isDuplicate(ssh) { Text("Possible duplicate").foregroundStyle(.orange) }
                                    case .sudo(let sudo):
                                        Text("sudo · " + sudo.invoker + " on " + sudo.hostId).lineLimit(2)
                                    }
                                    Text(request.requestId).font(.caption).lineLimit(1)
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
                            Button("History", systemImage: "clock.arrow.circlepath") { reviewTransition.clearNotice(); showingHistory = true }
                                .frame(width: 44, height: 44).contentShape(Rectangle())
                            Button("Settings", systemImage: "gearshape") { reviewTransition.clearNotice(); settings = true }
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
                    if let notice = reviewTransition.notice {
                        Text(notice).font(.callout)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 16).padding(.vertical, 8).background(.bar)
                    } else if let notice = model.approvalFeedback.notice {
                        HStack(alignment: .top, spacing: 12) {
                            Text(notice).frame(maxWidth: .infinity, alignment: .leading)
                            Button("Dismiss approval status", systemImage: "xmark") { model.approvalFeedback.clearNotice() }
                                .labelStyle(.iconOnly)
                                .frame(minWidth: 44, minHeight: 44)
                        }
                        .font(.callout).padding(.leading, 16).padding(.trailing, 8)
                        .padding(.vertical, 6).background(.bar)
                    }
                    if model.queueStatus == .unreachable && (!(model.pending.isEmpty && model.pendingSecrets.isEmpty && model.pendingAWS.isEmpty) || !model.enrollments.isEmpty) {
                        Text("Broker unreachable. Showing previously fetched requests.")
                            .font(.subheadline).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 8)
                    }
                }
            }
        }
        .onChange(of: review?.identity, initial: true) { _, next in
            let previous = reviewTransition.review
            let previousEnd = previous.flatMap { end(of: $0) }
            let failure = previous?.id.requestID == model.approvalFeedback.noticeRequestID ? model.approvalFeedback.notice : nil
            reviewTransition.show(next, previousEnd: previousEnd, previousFailure: failure)
            if reviewTransition.delay != nil { model.approvalFeedback.clearNotice() }
        }
        .task(id: delay) {
            guard let delay else { return }
            do { try await Task.sleep(for: .seconds(1)) } catch { return }
            guard !Task.isCancelled else { return }
            reviewTransition.finishDelay(delay)
        }
        .onChange(of: model.notificationOpenCount) {
            settings = false; showingHistory = false; clearSelection()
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
        .task(id: phase == .active && model.loaded) {
            guard phase == .active, model.loaded else { return }
            await model.refreshApprovalBadge(force: true)
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                await model.refreshApprovalBadge()
            }
        }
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
    private enum QueueReview {
        case enrollment(RequesterEnrollment)
        case certificate(CertificateApprovalRequest)
        case secret(SecretRequest)
        case aws(AWSRequest)

        var identity: ApprovalReviewTransition.Review {
            switch self {
            case .enrollment(let item): .init(id: .enrollment(item.id, fingerprint: item.fingerprint), expiresAt: item.expiresAt)
            case .certificate(let item): .init(id: .certificate(item.requestId), expiresAt: item.expiresAt)
            case .secret(let item): .init(id: .secret(item.id), expiresAt: item.expiresAt)
            case .aws(let item): .init(id: .aws(item.requestId), expiresAt: item.expiresAt)
            }
        }
    }

    private var pendingReviewCount: Int {
        model.enrollments.count + model.pending.count + model.pendingSecrets.count + model.pendingAWS.count
    }

    private var displayedReview: QueueReview? {
        guard model.fatal == nil else { return nil }
        if let selectedEnrollment, let enrollment = model.enrollments.first(where: { $0.id == selectedEnrollment }) {
            return .enrollment(enrollment)
        }
        if let selected = model.selected {
            if let request = model.pending.first(where: { $0.requestId == selected }) { return .certificate(request) }
            if let request = model.pendingSecrets.first(where: { $0.id == selected }) { return .secret(request) }
            if let request = model.pendingAWS.first(where: { $0.requestId == selected }) { return .aws(request) }
        }
        guard pendingReviewCount == 1 else { return nil }
        return model.enrollments.first.map(QueueReview.enrollment)
            ?? model.pending.first.map(QueueReview.certificate)
            ?? model.pendingSecrets.first.map(QueueReview.secret)
            ?? model.pendingAWS.first.map(QueueReview.aws)
    }

    private func end(of review: ApprovalReviewTransition.Review) -> ApprovalReviewTransition.End? {
        switch review.id {
        case .enrollment(let id, let fingerprint):
            if model.enrollments.contains(where: { $0.id == id && $0.fingerprint == fingerprint && $0.expiresAt == review.expiresAt }) {
                return nil
            }
            if model.requesterTrust.contains(where: {
                $0.origin == model.configuredOrigin && $0.enrollment.id == id && $0.enrollment.fingerprint == fingerprint
            }) {
                return .decided
            }
        case .certificate(let id):
            if model.pending.contains(where: { $0.requestId == id }) { return nil }
            if model.stored(id) != nil, review.expiresAt > model.now { return .decided }
        case .secret(let id):
            if model.pendingSecrets.contains(where: { $0.id == id }) { return nil }
            if model.secretRecord(id)?.decision != nil, review.expiresAt > model.now { return .decided }
        case .aws(let id):
            if model.pendingAWS.contains(where: { $0.requestId == id }) { return nil }
            if model.awsReleaseRecord(id)?.decision != nil, review.expiresAt > model.now { return .decided }
        }
        return review.expiresAt <= model.now ? .expired : .unavailable
    }

    private func clearSelection() {
        selectedEnrollment = nil
        model.selected = nil
        reviewTransition.clearNotice()
    }

    private func reviewControls(for review: ApprovalReviewTransition.Review) -> ApprovalReviewControls {
        ApprovalReviewControls(locked: !reviewTransition.permitsDecision(for: review)) {
            guard displayedReview?.identity == review, reviewTransition.permitsDecision(for: review) else { return false }
            reviewTransition.clearNotice()
            return true
        }
    }

    @ViewBuilder private func reviewContent(_ review: QueueReview) -> some View {
        switch review {
        case .enrollment(let enrollment): EnrollmentView(model: model, enrollment: enrollment)
        case .certificate(.ssh(let request)): ReviewView(model: model, request: request)
        case .certificate(.sudo(let request)): SudoReviewView(model: model, request: request)
        case .secret(let request): SecretReviewView(model: model, request: request)
        case .aws(let request): AWSReleaseReviewView(model: model, request: request)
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
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Register requester").font(.title2.bold())
                PlainValue(title: "Requested name", value: enrollment.label)
                PlainValue(title: "Requester ID", value: enrollment.id)
                PlainValue(title: "Identity fingerprint", value: enrollment.fingerprint)
                Text("Compare the fingerprint with the output of roger register on the requester. The requester supplied the name.")
                Text("Registration lets this requester ask for SSH access, sudo authentication, and reads from enrolled vaults. Approval requires biometrics.")
            }.padding()
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 12) {
                ApprovalActionButton("Register requester") { Task { await model.decideEnrollment(enrollment, approve: true) } }
                    .buttonStyle(.borderedProminent).disabled(model.busy)
                ApprovalActionButton("Deny registration", role: .destructive) { Task { await model.decideEnrollment(enrollment, approve: false) } }
                    .disabled(model.busy)
            }.frame(maxWidth: .infinity).padding().background(.bar)
        }
        .id(enrollment.id)
    }
}

struct PlainValue: View {
    let title: String
    let value: String
    var previewLines = 3
    var emphasized = false
    @State private var expanded = false
    @State private var fullHeight: CGFloat = 0
    @State private var collapsedHeight: CGFloat = 0
    var body: some View {
        let sanitized = DisplayText.sanitize(value)
        FieldBlock(title, emphasized: emphasized) {
            VStack(alignment: .leading, spacing: 4) {
                Text(sanitized).foregroundStyle(.primary)
                    .lineLimit(expanded ? nil : previewLines).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .background {
                        // Measure both layouts at the displayed width. Character
                        // counts cannot predict wrapping or Dynamic Type truncation.
                        Text(sanitized).lineLimit(previewLines).fixedSize(horizontal: false, vertical: true)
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

struct FieldBlock<Content: View>: View {
    let title: String
    let emphasized: Bool
    let content: Content
    @ScaledMetric(relativeTo: .body) private var indent = 10
    init(_ title: String, emphasized: Bool = false, @ViewBuilder content: () -> Content) {
        self.title = title; self.emphasized = emphasized; self.content = content()
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(emphasized ? .headline : .body)
                .foregroundStyle(emphasized ? Color.primary : Color.secondary)
            content.padding(.leading, emphasized ? 0 : indent)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct ApprovalFact: View {
    let title: String
    let value: String
    var isLead = false

    var body: some View {
        PlainValue(title: title, value: value, emphasized: true)
            .font(isLead ? .largeTitle.bold() : .title3.bold())
            .accessibilityAddTraits(isLead ? .isHeader : [])
    }
}

struct ApprovalRequester: View {
    let name: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ApprovalFact(title: "Requested by", value: name)
            Label("Registered requester", systemImage: "checkmark.shield").font(.subheadline)
        }
    }
}

struct ReviewView: View {
    @Bindable var model: AppModel
    let request: CertificateRequest
    @State private var denying = false
    @State private var note = ""
    var resolved: CertificateReview? { try? model.review(request) }

    var body: some View {
        let record = model.stored(request.requestId)
        let status = model.approvalFeedback.status(for: request.requestId, busy: model.busy) ?? record?.deliveryDescription
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("SSH access").font(.headline)
                ApprovalFact(title: "Host", value: request.hostId, isLead: true)
                ApprovalFact(title: "Sign in as", value: request.account)
                scopeSummary
                if let review = resolved {
                    ApprovalRequester(name: review.requester.label)
                } else {
                    Label("Requester could not be verified. Approval unavailable.", systemImage: "exclamationmark.circle")
                        .foregroundStyle(.primary)
                }
                PlainValue(title: "Reason from requester", value: request.reason.isEmpty ? "No reason provided" : request.reason,
                           previewLines: 2, emphasized: true)
                if let note = model.stored(request.requestId)?.denialReason {
                    PlainValue(title: "Denial note", value: note)
                }
                DisclosureGroup("Technical details") {
                    VStack(alignment: .leading, spacing: 12) {
                        PlainValue(title: "Source CIDRs", value: request.sourceAddresses.joined(separator: "\n"))
                        PlainValue(title: "Requester ID", value: request.requesterId)
                        if let review = resolved {
                            PlainValue(title: "Requester key fingerprint", value: review.requesterFingerprint)
                            PlainValue(title: "Certificate principal", value: review.principal)
                        }
                        Text("Approval allows repeated logins during the login window. Existing sessions can continue after it ends.")
                            .font(.subheadline)
                    }.padding(.vertical, 8)
                }.font(.body)
            }.padding()
        }
        .approvalBar(status: status) {
            if let record {
                if record.needsDelivery {
                    ApprovalActionButton(record.isDurable ? "Retry delivery" : "Retry saving and delivery") { Task { await model.retryCertificate(request.requestId) } }
                        .buttonStyle(.borderedProminent).disabled(model.busy)
                }
            } else {
                ApprovalButtons(
                    busy: model.busy,
                    approveDisabled: resolved == nil || model.ca == nil || model.keyInvalidated,
                    approveLabel: "Approve SSH",
                    approveHint: "Uses biometric authorization to approve this SSH request"
                ) {
                    Task { await model.approve(.ssh(request)) }
                } deny: {
                    note = ""
                    denying = true
                    model.busy = true
                }
            }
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
                            Task { await model.deny(.ssh(request), note: note); denying = false }
                        }.disabled(note.utf8.count > 4096)
                    }
                }
                }
                .navigationTitle("Deny request")
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { denying = false } } }
            }.presentationDetents([.medium, .large])
        }
    }

    private var scopeSummary: some View {
        VStack(alignment: .leading, spacing: 10) {
            ApprovalFact(title: "Window for new logins", value: Duration.seconds(request.durationSeconds)
                .formatted(.units(allowed: [.hours, .minutes, .seconds], width: .wide)))
            if let count = try? SourceAddresses(request.sourceAddresses).coveredAddressCount {
                if count >= 65_536 {
                    FieldBlock("Source scope", emphasized: true) {
                        Label(count == 1 << 32 ? "Any IPv4 address" : "Broad scope: \(count.formatted()) IPv4 addresses",
                              systemImage: "exclamationmark.triangle.fill")
                            .font(.title3.bold())
                            .padding(8)
                            .background(.orange.opacity(0.16), in: RoundedRectangle(cornerRadius: 8))
                    }
                } else if count == 1, let source = request.sourceAddresses.first {
                    ApprovalFact(title: "Source scope", value: "One source IP · \(source.replacingOccurrences(of: "/32", with: ""))")
                } else {
                    ApprovalFact(title: "Source scope", value: "\(count.formatted()) IPv4 addresses")
                }
            }
            if model.isDuplicate(request) {
                Label("Possible duplicate request", systemImage: "exclamationmark.triangle")
                    .font(.subheadline.bold())
            }
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let clock = UInt64(context.date.timeIntervalSince1970)
                let now = model.approvalTime ?? clock
                let remaining = request.expiresAt > clock ? request.expiresAt - clock : 0
                VStack(alignment: .leading, spacing: 4) {
                    Text("New logins until \(Date(timeIntervalSince1970: Double(now) + Double(request.durationSeconds)), format: .dateTime.hour().minute().second()) if approved now")
                    Text(remaining > 0 ? "\(String(format: "%d:%02d", remaining / 60, remaining % 60)) to decide" : "Request expired")
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .monospacedDigit()
            }
        }
        .foregroundStyle(.primary)
    }
}

struct SettingsView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var removeBroker = false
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
                    if model.keyInvalidated { Text("CA key invalidated. Retire this broker installation and set up Roger afresh. Remove old CA trust from each SSH host.").foregroundStyle(.red) }
                    Button("Share CA public key") { model.exportCA() }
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
                ForEach(model.activeRequesters) { requester in
                    PlainValue(title: "Name", value: requester.label)
                    PlainValue(title: "Requester ID", value: requester.id)
                    PlainValue(title: "Fingerprint", value: requester.fingerprint)
                    Button("Revoke requester", role: .destructive) {
                        Task { await model.revokeRequester(requester) }
                    }.disabled(model.busy)
                }
                if model.activeRequesters.isEmpty { Text("No registered requesters") }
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
