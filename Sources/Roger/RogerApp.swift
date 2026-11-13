#if os(iOS)
import SwiftUI

@main
struct RogerApp: App {
    var body: some Scene {
        WindowGroup {
            ContentUnavailableView(
                "Roger",
                systemImage: "checkmark.shield",
                description: Text("Repository scaffold. Approval and signing are not implemented yet.")
            )
        }
    }
}
#else
import Foundation

@main
struct RogerApp {
    static func main() {
        print("Roger is an iPhone app. Use ./build.sh to build for a physical device.")
    }
}
#endif
