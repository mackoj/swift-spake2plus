// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "swift-spake2plus",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1),
    ],
    products: [
        // SPAKE2+ (RFC 9383) over P-256 with SHA-256, plus the draft-01 key schedule Matter uses. No Foundation.
        .library(name: "SPAKE2Plus", targets: ["SPAKE2Plus"])
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto", "4.0.0"..<"6.0.0")
    ],
    targets: [
        .target(
            name: "SPAKE2Plus",
            dependencies: [.product(name: "Crypto", package: "swift-crypto")],
            swiftSettings: strictSettings
        ),
        .testTarget(
            name: "SPAKE2PlusTests",
            dependencies: ["SPAKE2Plus", .product(name: "Crypto", package: "swift-crypto")],
            swiftSettings: strictSettings
        ),
    ],
    swiftLanguageModes: [.v6]
)

var strictSettings: [SwiftSetting] {
    [
        .strictMemorySafety(),
        .enableUpcomingFeature("ExistentialAny"),
        .enableUpcomingFeature("InternalImportsByDefault"),
        .enableUpcomingFeature("MemberImportVisibility"),
        .treatAllWarnings(as: .error),
    ]
}
