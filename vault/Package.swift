// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Vault",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "VaultApp", targets: ["VaultApp"]),
        .executable(name: "vault", targets: ["vault"]),
        .executable(name: "vault-testkit", targets: ["vault-testkit"]),
        .executable(name: "vault-keyholder", targets: ["vault-keyholder"]),
    ],
    targets: [
        .target(
            name: "VaultCore",
            linkerSettings: [.linkedFramework("Security"), .linkedFramework("CryptoKit")]
        ),
        .executableTarget(
            name: "VaultApp",
            dependencies: ["VaultCore"],
            linkerSettings: [
                .linkedFramework("AppKit"), .linkedFramework("Carbon"),
                .linkedFramework("LocalAuthentication"),
            ]
        ),
        .executableTarget(name: "vault", dependencies: ["VaultCore"]),
        .executableTarget(name: "vault-keyholder", dependencies: ["VaultCore"]),
        .executableTarget(
            name: "vault-testkit",
            dependencies: ["VaultCore"],
            linkerSettings: [.linkedFramework("AppKit")]
        ),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"]),
    ],
    swiftLanguageModes: [.v5]
)
