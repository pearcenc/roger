// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Rogers",
    platforms: [.iOS(.v18), .macOS(.v14)],
    products: [.library(name: "RogersCore", targets: ["RogersCore"]),
               .executable(name: "certificate-spike", targets: ["CertificateSpike"]),
               .executable(name: "Rogers", targets: ["Rogers"])],
    targets: [.target(name: "RogersCore"),
              .executableTarget(name: "CertificateSpike", dependencies: ["RogersCore"]),
              .executableTarget(name: "Rogers", dependencies: ["RogersCore"]),
              .testTarget(name: "RogersCoreTests", dependencies: ["RogersCore"])])
