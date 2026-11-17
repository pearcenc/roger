// swift-tools-version: 6.3
import PackageDescription

let package = Package(
    name: "Roger",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [
        .library(name: "RogerCore", targets: ["RogerCore"]),
        .library(name: "AWSAuth", targets: ["AWSAuth"]),
        .library(name: "OnePasswordCore", targets: ["OnePasswordCore"]),
        .executable(name: "Roger", targets: ["Roger"]),
    ],
    // Upstream epoch interruption, pinned so pure Wasm loops obey read deadlines.
    dependencies: [.package(url: "https://github.com/swiftwasm/WasmKit.git",
                            revision: "09b5718094c62495c137817a214c025c29656969")],
    targets: [
        .target(name: "RogerCore"),
        .target(name: "AWSAuth", dependencies: ["RogerCore"]),
        .target(name: "OnePasswordCore", dependencies: [.product(name: "WasmKit", package: "WasmKit")]),
        .executableTarget(name: "RogerPolicyCheck", dependencies: ["RogerCore"]),
        .executableTarget(name: "Roger", dependencies: ["RogerCore", "OnePasswordCore", "AWSAuth"]),
        .testTarget(name: "RogerCoreTests", dependencies: ["RogerCore"]),
        .testTarget(name: "AWSAuthTests", dependencies: ["AWSAuth"]),
        .testTarget(name: "OnePasswordCoreTests", dependencies: [
            "OnePasswordCore", .product(name: "WAT", package: "WasmKit"),
        ]),
    ],
    swiftLanguageModes: [.v6]
)
