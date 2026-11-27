// swift-tools-version: 5.9
// Swift Package Manager manifest for distributing Blackhawk prebuilt XCFrameworks.
// Release artifacts are published on GitHub Releases (`BlackhawkFFI.xcframework.zip`).
import PackageDescription

let package = Package(
    name: "Blackhawk",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "Blackhawk",
            targets: ["Blackhawk"]
        ),
    ],
    targets: [
        .target(
            name: "Blackhawk",
            dependencies: ["blackhawkFFI"],
            path: "swift/Sources/Blackhawk"
        ),
        .binaryTarget(
            name: "blackhawkFFI",
            // Replace tag + checksum when publishing a GitHub Release archive.
            url: "https://github.com/nighthawk-apps/blackhawk/releases/download/v0.3.0/blackhawkFFI.xcframework.zip",
            checksum: "0000000000000000000000000000000000000000000000000000000000000000"
        ),
    ]
)
