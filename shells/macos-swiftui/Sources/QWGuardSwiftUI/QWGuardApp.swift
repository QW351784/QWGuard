import SwiftUI

@main
struct QWGuardApp: App {
    var body: some Scene {
        WindowGroup("QWGuard 1.2.0") {
            VStack(spacing: 14) {
                Text("QWGuard 1.2.0")
                    .font(.system(size: 34, weight: .semibold))
                Text("Rust core + SwiftUI shell")
                    .font(.title3)
                    .foregroundStyle(.secondary)
            }
            .frame(minWidth: 760, minHeight: 500)
        }
    }
}
