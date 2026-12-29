import SwiftUI

@main
struct EdgeForgeApp: App {
    @StateObject private var serverStore = ServerStore()
    @StateObject private var historyStore = HistoryStore()
    @StateObject private var serverStatusStore = ServerStatusStore()

    var body: some Scene {
        WindowGroup {
            RootTabView()
                .environmentObject(serverStore)
                .environmentObject(historyStore)
                .environmentObject(serverStatusStore)
        }
    }
}
