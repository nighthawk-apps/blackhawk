// swift-tools-version: 5.9
// Not a working package on v0.4.0. The checksum is a placeholder and
// swift/Sources/Blackhawk does not exist. Restore this manifest when a
// release attaches blackhawkFFI.xcframework.zip. See docs/tasks/single-unifomr.md.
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
