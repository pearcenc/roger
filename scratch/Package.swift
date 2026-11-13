// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Rogers",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [.library(name: "RogersCore", targets: ["RogersCore"]),
               .executable(name: "certificate-spike", targets: ["CertificateSpike"]),
               .executable(name: "Rogers", targets: ["Rogers"])],
    dependencies: [.package(url: "https://github.com/swiftwasm/WasmKit.git", exact: "0.4.2")],
    targets: [.target(name: "RogersCore"),
              .target(name: "OnePasswordCore", dependencies: [.product(name: "WasmKit", package: "WasmKit")]),
              .executableTarget(name: "CertificateSpike", dependencies: ["RogersCore"]),
              .executableTarget(name: "Rogers", dependencies: ["RogersCore", "OnePasswordCore"]),
              .testTarget(name: "RogersCoreTests", dependencies: ["RogersCore"]),
              .testTarget(name: "OnePasswordCoreTests", dependencies: ["OnePasswordCore"])])
