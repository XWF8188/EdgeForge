import SwiftUI

@main
struct EdgeForgeApp: App {
    @StateObject private var serverStore = ServerStore()
    @StateObject private var historyStore = HistoryStore()

    var body: some Scene {
        WindowGroup {
            RootTabView()
                .environmentObject(serverStore)
                .environmentObject(historyStore)
        }
    }
}
