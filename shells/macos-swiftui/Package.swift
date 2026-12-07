// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "QWGuardSwiftUI",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "QWGuardSwiftUI", targets: ["QWGuardSwiftUI"])
    ],
    targets: [
        .executableTarget(name: "QWGuardSwiftUI")
    ]
)
