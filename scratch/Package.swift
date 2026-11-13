// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Roger",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [.library(name: "RogerCore", targets: ["RogerCore"]),
               .executable(name: "certificate-spike", targets: ["CertificateSpike"]),
               .executable(name: "Roger", targets: ["Roger"])],
    dependencies: [.package(url: "https://github.com/swiftwasm/WasmKit.git", exact: "0.4.2")],
    targets: [.target(name: "RogerCore"),
              .target(name: "OnePasswordCore", dependencies: [.product(name: "WasmKit", package: "WasmKit")]),
              .executableTarget(name: "CertificateSpike", dependencies: ["RogerCore"]),
              .executableTarget(name: "Roger", dependencies: ["RogerCore", "OnePasswordCore"]),
              .testTarget(name: "RogerCoreTests", dependencies: ["RogerCore"]),
              .testTarget(name: "OnePasswordCoreTests", dependencies: ["OnePasswordCore"])])
