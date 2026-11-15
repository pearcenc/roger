// Native macOS/Xcode helper for setup, provisioning validation and bundling.
import Foundation
import CryptoKit

struct BuildError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

func require(_ condition: Bool, _ message: String) throws {
    if !condition { throw BuildError(message) }
}

@discardableResult
func run(_ args: [String], input: Data? = nil) throws -> Data {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = args
    let output = Pipe()
    process.standardOutput = output
    process.standardError = FileHandle.standardError
    if let input {
        let pipe = Pipe()
        process.standardInput = pipe
        try process.run()
        pipe.fileHandleForWriting.write(input)
        try pipe.fileHandleForWriting.close()
    } else {
        try process.run()
    }
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    try require(process.terminationStatus == 0, "\(args.prefix(2).joined(separator: " ")) exited \(process.terminationStatus)")
    return data
}

func object(_ data: Data) throws -> [String: Any] {
    guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw BuildError("Expected a JSON object")
    }
    return value
}

func plist(_ data: Data) throws -> [String: Any] {
    guard let value = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
        throw BuildError("Expected a property list dictionary")
    }
    return value
}

func writePlist(_ value: [String: Any], _ path: String) throws {
    try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
        .write(to: URL(fileURLWithPath: path), options: .atomic)
}

func sha256(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func fingerprint(_ data: Data) -> String {
    Insecure.SHA1.hash(data: data).map { String(format: "%02X", $0) }.joined()
}

func prompt(_ text: String) throws -> String {
    print(text, terminator: " ")
    guard let line = readLine(), !line.isEmpty else { throw BuildError("A value is required") }
    return line
}

func choose(_ title: String, _ choices: [String]) throws -> Int {
    try require(!choices.isEmpty, "No \(title) found")
    for (index, choice) in choices.enumerated() { print("\(index + 1). \(choice)") }
    if choices.count == 1 { return 0 }
    let answer = try prompt("Choose \(title) [1-\(choices.count)]:")
    guard let index = Int(answer), choices.indices.contains(index - 1) else { throw BuildError("Invalid selection") }
    return index - 1
}

struct Config {
    let values: [String: String]
    subscript(_ name: String) -> String { values[name] ?? "" }
    var appID: String { self["TEAM_ID"] + "." + self["BUNDLE_ID"] }

    func validate(install: Bool) throws {
        var names = ["TEAM_ID", "BUNDLE_ID", "DEV_IDENTITY", "PROVISIONING_PROFILE", "POLICY_FILE"]
        if install { names.append("DEVICE_ID") }
        let missing = names.filter { self[$0].isEmpty }
        try require(missing.isEmpty, "Missing \(missing.joined(separator: ", ")); run ./signing/setup.sh")
        try require(self["TEAM_ID"].range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil, "Invalid TEAM_ID")
        try require(self["BUNDLE_ID"].range(of: "^[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+$", options: .regularExpression) != nil, "Invalid BUNDLE_ID")
        try require(["", "development", "production"].contains(self["APNS_ENVIRONMENT"]), "Invalid APNS_ENVIRONMENT")
        try require(self["DEVICE_ID"].isEmpty || self["DEVICE_ID"].range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil, "Invalid DEVICE_ID")
    }
}

func installed() throws -> [String: [String: String]] {
    let url = URL(fileURLWithPath: "signing/installed")
    if !FileManager.default.fileExists(atPath: url.path) { return [:] }
    return try JSONDecoder().decode([String: [String: String]].self, from: Data(contentsOf: url))
}

func identityGuard(_ config: Config, install: Bool, newIdentity: Bool) throws {
    guard install, let old = try installed()[config["DEVICE_ID"]],
          old["TEAM_ID"] != config["TEAM_ID"] || old["BUNDLE_ID"] != config["BUNDLE_ID"] else { return }
    let warning = "Changing this device's signing identity loses access to the CA key, transport key and enrolled tokens; hosts need a new CA, pairing and token enrollment."
    try require(newIdentity, warning + " Refusing install; use --new-identity to proceed.")
    print(warning)
}

func profile(_ config: Config, install: Bool) throws -> [String: Any] {
    let data = try plist(run(["security", "cms", "-D", "-i", config["PROVISIONING_PROFILE"]]))
    guard let entitlements = data["Entitlements"] as? [String: Any] else { throw BuildError("Profile has no entitlements") }
    try require((data["ApplicationIdentifierPrefix"] as? [String]) == [config["TEAM_ID"]],
                "Profile uses a legacy App ID prefix; register a new bundle ID with the team ID as prefix.")
    try require(entitlements["application-identifier"] as? String == config.appID, "Profile application identifier must equal \(config.appID); register a new explicit bundle ID.")
    try require((data["TeamIdentifier"] as? [String])?.contains(config["TEAM_ID"]) == true && entitlements["com.apple.developer.team-identifier"] as? String == config["TEAM_ID"], "Profile belongs to a different team")
    try require(entitlements["get-task-allow"] as? Bool == true, "Expected an Apple Development profile")
    try require((data["ExpirationDate"] as? Date ?? .distantPast) > Date(), "Provisioning profile has expired")
    if install {
        try require((data["ProvisionedDevices"] as? [String])?.contains(config["DEVICE_ID"]) == true, "DEVICE_ID is not covered by the profile (use the phone's hardware UDID)")
    }
    let groups = entitlements["keychain-access-groups"] as? [String] ?? []
    try require(groups.contains(config.appID) || groups.contains(config["TEAM_ID"] + ".*"), "Profile does not permit the app's keychain group")
    if !config["APNS_ENVIRONMENT"].isEmpty {
        try require(entitlements["aps-environment"] as? String == config["APNS_ENVIRONMENT"], "Profile does not permit APNS_ENVIRONMENT")
    }
    let identities = String(decoding: try run(["security", "find-identity", "-v", "-p", "codesigning"]), as: UTF8.self)
    let hashes = (data["DeveloperCertificates"] as? [Data] ?? []).map(fingerprint)
    try require(identities.components(separatedBy: .newlines).contains { line in
        line.contains(config["DEV_IDENTITY"]) && hashes.contains(where: line.contains)
    }, "DEV_IDENTITY is not a valid signing identity included in the profile")
    return entitlements
}

func requestedEntitlements(_ config: Config) throws -> [String: Any] {
    var template = try String(contentsOfFile: "Resources/Roger.entitlements.in", encoding: .utf8)
    template = template.replacingOccurrences(of: "@TEAM_ID@", with: config["TEAM_ID"])
        .replacingOccurrences(of: "@BUNDLE_ID@", with: config["BUNDLE_ID"])
    try require(!template.contains("@"), "Unfilled entitlement placeholder")
    var values = try plist(Data(template.utf8))
    try require(values["keychain-access-groups"] as? [String] == [config.appID], "Entitlements must contain exactly the app's own keychain access group")
    try require(values["application-identifier"] as? String == config.appID && values["com.apple.developer.team-identifier"] as? String == config["TEAM_ID"], "Entitlement identifiers do not match configuration")
    try require(Set(values.keys) == Set(["application-identifier", "com.apple.developer.team-identifier", "keychain-access-groups", "get-task-allow"]), "Unexpected entitlement in template")
    if !config["APNS_ENVIRONMENT"].isEmpty { values["aps-environment"] = config["APNS_ENVIRONMENT"] }
    return values
}

func prepare(_ config: Config, binary: String, sdkVersion: String) throws {
    let fm = FileManager.default
    let app = "build/Roger.app"
    if fm.fileExists(atPath: app) { try fm.removeItem(atPath: app) }
    try fm.createDirectory(atPath: app, withIntermediateDirectories: true)
    try fm.copyItem(atPath: binary, toPath: app + "/Roger")
    let text = try String(contentsOfFile: "Resources/Info.plist", encoding: .utf8)
        .replacingOccurrences(of: "@BUNDLE_ID@", with: config["BUNDLE_ID"])
    var info = try plist(Data(text.utf8))
    let release = try String(contentsOfFile: "internal/version/VERSION", encoding: .utf8)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    try require(release.range(of: "^[0-9]+\\.[0-9]+\\.[0-9]+$", options: .regularExpression) != nil, "Invalid release version")
    info["CFBundleShortVersionString"] = release
    if let build = ProcessInfo.processInfo.environment["BUILD_NUMBER"] {
        try require(build.range(of: "^[1-9][0-9]{0,3}(\\.[0-9]{1,2}){0,2}$", options: .regularExpression) != nil, "Invalid BUILD_NUMBER")
        info["CFBundleVersion"] = build
    }
    info["RogerKeychainAccessGroup"] = config.appID
    info["RogerAPNSEnvironment"] = config["APNS_ENVIRONMENT"]
    info["DTPlatformName"] = "iphoneos"
    info["DTPlatformVersion"] = sdkVersion
    info["DTSDKName"] = "iphoneos" + sdkVersion
    info["CFBundleSupportedPlatforms"] = ["iPhoneOS"]
    let partial = "build/icon-info.plist"
    _ = try run(["xcrun", "actool", "build/Roger.xcassets", "--compile", app,
                 "--platform", "iphoneos", "--minimum-deployment-target", "18.0", "--app-icon", "RogerIcon",
                 "--target-device", "iphone", "--output-partial-info-plist", partial])
    info.merge(try plist(Data(contentsOf: URL(fileURLWithPath: partial)))) { _, new in new }
    try writePlist(info, app + "/Info.plist")
    try fm.copyItem(atPath: "build/AppLogo.png", toPath: app + "/AppLogo.png")
    let policy = try Data(contentsOf: URL(fileURLWithPath: config["POLICY_FILE"]))
    let policyObject = try object(policy)
    try require((policyObject["v"] as? Int) == 1 && policyObject["requesters"] is [Any] && policyObject["hosts"] is [[String: Any]], "POLICY_FILE must be a v1 phone policy; run RogerPolicyCheck for full validation")
    try policy.write(to: URL(fileURLWithPath: app + "/policy.json"))
    print("Policy SHA256 \(sha256(policy))")
    if (policyObject["hosts"] as? [[String: Any]] ?? []).contains(where: { $0["kind"] as? String == "vault" }) {
        _ = try run(["bash", "scripts/fetch-op-core.sh"])
        try fm.copyItem(atPath: "build/onepassword/core.wasm", toPath: app + "/OnePasswordCore.wasm")
        try fm.copyItem(atPath: "third_party/onepassword/LICENSE", toPath: app + "/OnePasswordCore.LICENSE")
    }
    try fm.copyItem(atPath: config["PROVISIONING_PROFILE"], toPath: app + "/embedded.mobileprovision")
    try writePlist(requestedEntitlements(config), "build/Roger.entitlements")
}

func verify(_ config: Config, install: Bool) throws {
    _ = try run(["codesign", "--verify", "--strict", "build/Roger.app"])
    let signed = try plist(run(["codesign", "-d", "--entitlements", ":-", "build/Roger.app"]))
    let requested = try requestedEntitlements(config)
    try require(NSDictionary(dictionary: signed).isEqual(to: requested), "Signed entitlements do not match the requested entitlements")
    _ = try profile(config, install: install)
    let embedded = try Data(contentsOf: URL(fileURLWithPath: "build/Roger.app/embedded.mobileprovision"))
    try require(embedded == Data(contentsOf: URL(fileURLWithPath: config["PROVISIONING_PROFILE"])), "Embedded profile differs from the validated profile")
}

func ascData(_ args: [String]) throws -> [String: Any] {
    try object(run(["asc"] + args))
}
func resourceID(_ value: [String: Any]) throws -> String {
    guard let data = value["data"] as? [String: Any], let id = data["id"] as? String else { throw BuildError("asc response has no resource ID") }
    return id
}
func resources(_ value: [String: Any]) throws -> [[String: Any]] {
    guard let data = value["data"] as? [[String: Any]] else { throw BuildError("asc response has no data array") }
    return data
}
func automaticProfile(bundle: String, device: String, certificate: Data) throws -> String {
    // A successful read establishes authentication before any portal writes.
    let certificates = try resources(ascData(["certificates", "list", "--certificate-type", "DEVELOPMENT", "--paginate"]))
    guard let cert = certificates.first(where: {
        guard let attrs = $0["attributes"] as? [String: Any], let encoded = attrs["certificateContent"] as? String,
              let data = Data(base64Encoded: encoded) else { return false }
        return data == certificate
    }), let certID = cert["id"] as? String else { throw BuildError("asc has no development certificate matching the local identity") }
    let bundles = try resources(ascData(["bundle-ids", "list", "--identifier", bundle]))
    let bundleID: String
    if let existing = bundles.first {
        guard let id = existing["id"] as? String else { throw BuildError("asc bundle has no ID") }
        bundleID = id
    } else {
        bundleID = try resourceID(ascData(["bundle-ids", "create", "--identifier", bundle, "--name", "Roger", "--platform", "IOS"]))
    }
    _ = try ascData(["bundle-ids", "capabilities", "add", "--bundle", bundleID, "--capability", "PUSH_NOTIFICATIONS", "--if-exists", "skip"])
    let devices = try resources(ascData(["devices", "list", "--udid", device]))
    let deviceID: String
    if let existing = devices.first {
        try require((existing["attributes"] as? [String: Any])?["status"] as? String == "ENABLED", "Device is disabled in the developer portal")
        guard let id = existing["id"] as? String else { throw BuildError("asc device has no ID") }
        deviceID = id
    } else {
        deviceID = try resourceID(ascData(["devices", "register", "--name", "Roger iPhone", "--udid", device, "--platform", "IOS"]))
    }
    let id = try resourceID(ascData(["profiles", "create", "--name", "Roger development \(Int(Date().timeIntervalSince1970))", "--profile-type", "IOS_APP_DEVELOPMENT", "--bundle", bundleID, "--certificate", certID, "--device", deviceID]))
    let path = FileManager.default.currentDirectoryPath + "/signing/development.mobileprovision"
    _ = try run(["asc", "profiles", "download", "--id", id, "--output", path])
    return path
}

func setup(force: Bool) throws {
    let fm = FileManager.default
    try require(force || !fm.fileExists(atPath: "signing/local.config"), "signing/local.config exists; use --force to replace it")
    let login = fm.homeDirectoryForCurrentUser.path + "/Library/Keychains/login.keychain-db"
    let identityText = String(decoding: try run(["security", "find-identity", "-v", "-p", "codesigning", login]), as: UTF8.self)
    let identities = identityText.components(separatedBy: .newlines).filter { $0.contains("\"Apple Development:") }
    let line = identities[try choose("Apple Development identity", identities)]
    guard let hashRange = line.range(of: "[A-Fa-f0-9]{40}", options: .regularExpression) else { throw BuildError("Identity has no certificate fingerprint") }
    let hash = String(line[hashRange]).uppercased()
    let all = String(decoding: try run(["security", "find-certificate", "-a", "-p", login]), as: UTF8.self)
    var pem: String?
    var certData: Data?
    for part in all.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst() {
        guard let end = part.range(of: "-----END CERTIFICATE-----") else { continue }
        let body = String(part[..<end.lowerBound])
        guard let data = Data(base64Encoded: body, options: .ignoreUnknownCharacters), fingerprint(data) == hash else { continue }
        pem = "-----BEGIN CERTIFICATE-----" + body + "-----END CERTIFICATE-----\n"
        certData = data
    }
    guard let pem, let certData else { throw BuildError("Cannot find the selected certificate in the login keychain") }
    let subject = String(decoding: try run(["openssl", "x509", "-noout", "-subject", "-nameopt", "sep_multiline"], input: Data(pem.utf8)), as: UTF8.self)
    guard let ou = subject.components(separatedBy: .newlines).map({ $0.trimmingCharacters(in: .whitespaces) }).first(where: { $0.hasPrefix("OU=") || $0.hasPrefix("OU =") }), let team = ou.split(separator: "=").last?.trimmingCharacters(in: .whitespaces) else { throw BuildError("Certificate subject has no team ID (OU)") }
    let prefix = try prompt("Reverse-DNS prefix (for example com.example):")
    try require(prefix.range(of: "^[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+$", options: .regularExpression) != nil, "Invalid reverse-DNS prefix")
    let bundle = prefix + ".roger"
    let temporary = "build/setup-devices.json"
    _ = try run(["xcrun", "devicectl", "list", "devices", "--json-output", temporary])
    let listing = try object(Data(contentsOf: URL(fileURLWithPath: temporary)))
    let devices = (listing["result"] as? [String: Any])?["devices"] as? [[String: Any]] ?? []
    // Xcode 27 uses properties; earlier versions expose hardwareProperties.
    let phones: [(String, String)] = devices.compactMap { device in
        let props = device["properties"] as? [String: Any] ?? [:]
        let hardware = props["hardware"] as? [String: Any] ?? device["hardwareProperties"] as? [String: Any] ?? [:]
        let details = props["state"] as? [String: Any] ?? device["deviceProperties"] as? [String: Any] ?? [:]
        let type = hardware["deviceType"] as? String ?? ""
        guard type == "iPhone", hardware["reality"] as? String != "simulated", let udid = hardware["udid"] as? String else { return nil }
        return (details["name"] as? String ?? "iPhone", udid)
    }
    let phone = phones[try choose("iPhone", phones.map { "\($0.0) (\($0.1))" })]
    let profilePath: String
    do {
        profilePath = try automaticProfile(bundle: bundle, device: phone.1, certificate: certData)
    } catch {
        print("Automatic provisioning unavailable: \(error)")
        print("In developer.apple.com/account/resources: register an explicit iOS App ID \(bundle) under team \(team), enable Push Notifications, register device \(phone.1), then create and download an iOS App Development profile covering that App ID, this certificate and this phone. Use the team ID as the App ID prefix.")
        let source = try prompt("Absolute path to the downloaded .mobileprovision:")
        try require(source.hasPrefix("/"), "Profile path must be absolute")
        profilePath = fm.currentDirectoryPath + "/signing/development.mobileprovision"
        if URL(fileURLWithPath: source).standardized.path != profilePath {
            if fm.fileExists(atPath: profilePath) { try fm.removeItem(atPath: profilePath) }
            try fm.copyItem(atPath: source, toPath: profilePath)
        }
    }
    let config = Config(values: ["TEAM_ID": team, "BUNDLE_ID": bundle, "DEV_IDENTITY": hash,
        "PROVISIONING_PROFILE": profilePath, "DEVICE_ID": phone.1, "APNS_ENVIRONMENT": "development",
        "POLICY_FILE": fm.currentDirectoryPath + "/Resources/policy.json"])
    try config.validate(install: true)
    _ = try profile(config, install: true)
    let keys = ["TEAM_ID", "BUNDLE_ID", "DEV_IDENTITY", "PROVISIONING_PROFILE", "DEVICE_ID", "APNS_ENVIRONMENT", "POLICY_FILE"]
    let text = keys.map { "\($0)='\(config[$0].replacingOccurrences(of: "'", with: "'\\''"))'" }.joined(separator: "\n") + "\n"
    try Data(text.utf8).write(to: URL(fileURLWithPath: "signing/local.config"), options: .atomic)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: "signing/local.config")
    print("Wrote signing/local.config. Review POLICY_FILE, then run ./build.sh --install.")
}

do {
    let args = Array(CommandLine.arguments.dropFirst())
    let command = args.first ?? ""
    let config = Config(values: ProcessInfo.processInfo.environment)
    let install = args.contains("--install")
    switch command {
    case "setup": try setup(force: args.contains("--force"))
    case "preflight":
        try config.validate(install: install)
        try identityGuard(config, install: install, newIdentity: args.contains("--new-identity"))
        _ = try profile(config, install: install)
        _ = try requestedEntitlements(config)
    case "prepare":
        try require(args.count == 3, "prepare requires a binary and SDK version")
        try prepare(config, binary: args[1], sdkVersion: args[2])
    case "verify": try verify(config, install: install)
    case "record":
        var records = try installed()
        records[config["DEVICE_ID"]] = ["TEAM_ID": config["TEAM_ID"], "BUNDLE_ID": config["BUNDLE_ID"]]
        try JSONEncoder().encode(records).write(to: URL(fileURLWithPath: "signing/installed"), options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: "signing/installed")
    default: throw BuildError("Unknown signing helper command")
    }
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
