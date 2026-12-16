// swift-tools-version:5.9
//
// SwiftPM manifest for the Apple platforms. It sits at the repository root
// because SwiftPM resolves a package by repository URL and looks for the
// manifest there.
//
// The binary target is a build output, not a committed file: run
// `apple/scripts/build-xcframework.sh` (or let CI do it) before building or
// testing from a checkout. Released versions instead point at an XCFramework
// attached to the release, so a consumer needs no Rust toolchain.

import PackageDescription

let package = Package(
    name: "PqMobile",
    // iOS only for now: the XCFramework this package links carries the
    // iOS device and simulator slices and nothing else. Declaring macOS here
    // would make a macOS build fail at link time instead of resolve time.
    platforms: [
        .iOS(.v13),
    ],
    products: [
        .library(name: "PqMobile", targets: ["PqMobile"]),
    ],
    targets: [
        // Assembled from the Rust `staticlib` for device + simulator slices.
        .binaryTarget(
            name: "pq_mobile_ffiFFI",
            path: "apple/Frameworks/pq_mobile_ffiFFI.xcframework"
        ),
        // The UniFFI-generated Swift surface, tracked in git so a Swift
        // consumer can read the API without generating it, exactly as the
        // Kotlin bindings are.
        .target(
            name: "PqMobile",
            dependencies: ["pq_mobile_ffiFFI"],
            path: "crates/pq-mobile-ffi/bindings/apple",
            exclude: [
                "pq_mobile_ffiFFI.h",
                "pq_mobile_ffiFFI.modulemap",
            ],
            sources: ["pq_mobile_ffi.swift"]
        ),
        .testTarget(
            name: "PqMobileTests",
            dependencies: ["PqMobile"],
            path: "apple/Tests/PqMobileTests",
            resources: [.copy("Resources")]
        ),
    ]
)
