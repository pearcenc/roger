#if os(iOS)
import SwiftUI
import VisionKit
import AVFoundation
import RogerCore
import OnePasswordCore

struct VaultTokenSettings: View {
    @Bindable var model: AppModel
    private var vaults: [VaultEntry] {
        model.tokenStates.values.map { $0.credential.entry }.sorted { $0.id < $1.id }
    }
    var body: some View {
        ForEach(vaults, id: \.id) { host in
            Section("1Password · " + DisplayText.sanitize(host.name)) {
                PlainValue(title: "Roger entry ID", value: host.id)
                PlainValue(title: "Vault ID", value: host.vaultID)
                if let status = model.tokenStates[host.id] {
                    PlainValue(title: "Token", value: status.invalidated ? "Invalidated — enroll again" : "Enrolled")
                    PlainValue(title: "Enrolled", value: status.enrolledAt.formatted())
                    Button("Test connection", systemImage: "network") {
                        Task { await model.testVaultConnection(entryID: host.id) }
                    }
                    .disabled(model.busy || !model.tokenStorageReady || status.invalidated)
                    switch model.vaultConnectionStatus[host.id] {
                    case .testing:
                        ProgressView("Checking vault access…")
                    case .succeeded(let date):
                        Label("Connection verified", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                        PlainValue(title: "Last checked", value: date.formatted())
                    case .failed(let detail):
                        Text(detail).foregroundStyle(.red)
                    case nil:
                        EmptyView()
                    }
                    Text("Uses fresh biometric approval to read item names and verify vault access. No item values are read, and no names are displayed or saved.")
                        .font(.subheadline).foregroundStyle(.secondary)
                    NavigationLink("Replace token") { TokenEnrollmentView(model: model, host: host) }
                        .disabled(model.busy || !model.tokenStorageReady)
                    Button("Forget token", role: .destructive) { Task { await model.forgetToken(entryID: host.id) } }
                        .disabled(model.busy || !model.tokenStorageReady)
                } else {
                    PlainValue(title: "Token", value: "Not enrolled")
                    NavigationLink("Enroll token") { TokenEnrollmentView(model: model, host: host) }
                        .disabled(model.busy || !model.tokenStorageReady)
                }
            }
        }
        Section("1Password vaults") {
            NavigationLink("Enroll a vault") { VaultSetupView(model: model) }
                .disabled(model.busy || !model.tokenStorageReady)
            if let message = model.tokenMessage { Text(message).foregroundStyle(.red) }
        }
        if !vaults.isEmpty {
            Section("1Password SDK") {
                PlainValue(title: "Version", value: OnePasswordCore.sdkVersion)
                PlainValue(title: "Module SHA256", value: OnePasswordCore.moduleSHA256)
                Text("Each read requires fresh biometric approval. Released values remain valid until changed in 1Password.")
                    .font(.subheadline).foregroundStyle(.secondary)
                if let message = model.tokenMessage { Text(message).foregroundStyle(.red) }
            }
        }
    }
}

private struct VaultSetupView: View {
    @Bindable var model: AppModel
    @State private var id = ""
    @State private var name = ""
    @State private var vaultID = ""

    var body: some View {
        Form {
            TextField("Entry ID", text: $id).textInputAutocapitalization(.never).autocorrectionDisabled()
            TextField("Display name", text: $name)
            TextField("1Password vault ID", text: $vaultID).textInputAutocapitalization(.never).autocorrectionDisabled()
            Text("Enrolled requesters can list these entry IDs. Use a distinct ID for each vault.")
            if let entry = try? VaultEntry(id: id, name: name, vaultID: vaultID), model.tokenStates[id] == nil {
                NavigationLink("Continue to token") { TokenEnrollmentView(model: model, host: entry) }
            } else if model.tokenStates[id] != nil {
                Text("This entry ID is already enrolled. Use its vault settings to replace the token.")
            }
        }.navigationTitle("Enroll vault")
    }
}

struct TokenEnrollmentView: View {
    @Bindable var model: AppModel
    let host: VaultEntry
    @State private var scanning = false
    @State private var ready = false
    @State private var replacementPermit: UUID?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                Text("Create a 1Password service account with read-only access to this vault and an expiry. Its token is shown once. Roger stores it encrypted on this phone.")
                PlainValue(title: "Vault", value: host.name)
                PlainValue(title: "Vault ID", value: host.vaultID)
            }
            Section {
                PasteButton(payloadType: String.self) { values in
                    // Only the system paste control reads the clipboard. Clear
                    // it without inspecting it, even if the input is invalid.
                    UIPasteboard.general.items = []
                    guard values.count == 1, let token = values.first else {
                        model.tokenMessage = "Paste exactly one service-account token."; return
                    }
                    Task { await enroll(token) }
                }.disabled(model.busy || !ready)
                Button("Scan token QR code", systemImage: "qrcode.viewfinder") { scanning = true }
                    .disabled(model.busy || !ready)
            } footer: {
                Text("Pasting can expose the token to clipboard managers and Universal Clipboard. A QR code is visible to anything watching the screen; create it locally, never with a website, and clear the screen afterward.")
            }
            Section {
                Text("A token extracted from the phone works without Roger until its service account is deleted. Manage upstream token revocation in 1Password. For a lost phone, revoke the service account in 1Password.")
                if let message = model.tokenMessage { Text(message).foregroundStyle(.red) }
                if model.busy { ProgressView("Protecting token…") }
            }
        }
        .navigationTitle(model.tokenStates[host.id] == nil ? "Enroll token" : "Replace token")
        .navigationBarBackButtonHidden(model.busy)
        .task {
            model.tokenMessage = nil
            if model.tokenStates[host.id] != nil {
                guard let permit = await model.beginTokenReplacement(entryID: host.id) else { dismiss(); return }
                replacementPermit = permit
            }
            ready = true
        }
        .sheet(isPresented: $scanning) {
            NavigationStack {
                TokenQRScanner { token in
                    scanning = false
                    Task { await enroll(token) }
                }
                .navigationTitle("Scan service-account token")
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { scanning = false } } }
            }
        }
    }
    private func enroll(_ token: String) async {
        if await model.enrollToken(token, entry: host, replacementPermit: replacementPermit) { dismiss() }
    }
}

/// Recognizes only QR barcodes. The payload goes straight to wrapping and is
/// never rendered, highlighted, logged, copied or written to a file.
private struct TokenQRScanner: UIViewControllerRepresentable {
    let receive: (String) -> Void
    func makeUIViewController(context: Context) -> TokenScannerController { TokenScannerController(receive: receive) }
    func updateUIViewController(_ controller: TokenScannerController, context: Context) {}
}

private final class TokenScannerController: UIViewController, DataScannerViewControllerDelegate {
    private let receive: (String) -> Void
    private var scanner: DataScannerViewController?
    private var received = false
    private var starting = false
    init(receive: @escaping (String) -> Void) { self.receive = receive; super.init(nibName: nil, bundle: nil) }
    required init?(coder: NSCoder) { fatalError("init(coder:) is unsupported") }
    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
    }
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !starting, !received else { return }
        guard DataScannerViewController.isSupported else { unavailable(); return }
        starting = true
        Task { [weak self] in
            let allowed = await AVCaptureDevice.requestAccess(for: .video)
            guard let self else { return }
            self.starting = false
            guard self.viewIfLoaded?.window != nil else { return }
            guard allowed, DataScannerViewController.isAvailable else { self.unavailable(); return }
            if self.scanner == nil {
                let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                                        recognizesMultipleItems: false, isHighFrameRateTrackingEnabled: false,
                                                        isHighlightingEnabled: false)
                scanner.delegate = self
                self.addChild(scanner); scanner.view.frame = self.view.bounds
                scanner.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
                self.view.addSubview(scanner.view); scanner.didMove(toParent: self)
                self.scanner = scanner
            }
            do { try self.scanner?.startScanning() } catch { self.unavailable() }
        }
    }
    override func viewWillDisappear(_ animated: Bool) { scanner?.stopScanning(); super.viewWillDisappear(animated) }
    func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
        guard !received else { return }
        for case .barcode(let barcode) in addedItems {
            guard let token = barcode.payloadStringValue else { continue }
            received = true; scanner.stopScanning(); receive(token); return
        }
    }
    func dataScanner(_ scanner: DataScannerViewController,
                     becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) { unavailable() }
    private func unavailable() {
        scanner?.stopScanning()
        let label = UILabel()
        label.text = "Camera scanning is unavailable. Allow camera access in iOS Settings, or use the system paste control."
        label.numberOfLines = 0; label.textAlignment = .center
        label.frame = view.bounds.insetBy(dx: 24, dy: 48)
        label.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        label.backgroundColor = .systemBackground
        view.addSubview(label)
    }
}
#endif
