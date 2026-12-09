// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "QWGuardSwiftUI",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "QWGuardSwiftUI", targets: ["QWGuardSwiftUI"])
    ],
    targets: [
        .target(
            name: "CToolkit",
            path: "Sources/CToolkit",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("toolkit_native"),
                .unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", "@executable_path"])
            ]
        ),
        .executableTarget(name: "QWGuardSwiftUI", dependencies: ["CToolkit"])
    ],
    swiftLanguageModes: [.v5]
)
