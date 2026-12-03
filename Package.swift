// swift-tools-version: 6.0
//
// DaywardKit — the open-source agent-coordination protocol module.
//
// Dayward is a propose-only coordination protocol that lets two people's
// AI assistants prepare logistics (scheduling, plans, shared tasks) for
// their humans to review and confirm. Agents never commit anything;
// commitment is defined to be a human act on both sides. The protocol
// requires that of implementations but does not and cannot enforce it on
// the wire — see Spec/PROTOCOL.md §1.1. A consent/delegation vocabulary
// (Consent/) exists in this package but has no wire carriage: see
// Spec/MESSAGES.md §12 before describing this package as "consent-scoped."
//
// Dependencies: Foundation and the CryptoKit API (system CryptoKit on Apple
// platforms, apple/swift-crypto on Linux). No UI or persistence frameworks.

import PackageDescription

let package = Package(
    name: "DaywardKit",
    platforms: [
        // 0.7: CryptoKit's MLDSA65 and XWingMLKEM768X25519 are iOS 26 /
        // macOS 26 API. The string form keeps the declared Swift 6.0 tools
        // floor (the `.v26` enum cases need tools 6.2).
        .iOS("26.0"),
        .macOS("26.0")       // No UIKit/iOS-only API is used.
    ],
    products: [
        .library(
            name: "DaywardKit",
            targets: ["DaywardKit"]
        )
    ],
    dependencies: [
        // 4.4+ requires newer Swift tools; keep the declared Swift 6.0 floor.
        .package(url: "https://github.com/apple/swift-crypto.git", "4.3.0"..<"4.4.0")
    ],
    targets: [
        .target(
            name: "DaywardKit",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))
            ],
            path: "Sources/DaywardKit",
            resources: [
                // Hand-written JSON Schema docs (draft 2020-12) for
                // every committed wire type, plus their README index. Copied
                // verbatim (not processed) so tests can load them via
                // Bundle.module and consumers can vendor them unmodified.
                .copy("Schemas")
            ]
        ),
        .executableTarget(
            name: "DaywardInterop",
            dependencies: [
                "DaywardKit",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))
            ],
            path: "tools/InteropSwift"
        ),
        .testTarget(
            name: "DaywardKitTests",
            dependencies: [
                "DaywardKit",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))
            ],
            path: "Tests/DaywardKitTests"
        )
    ]
)
