import SwiftUI

/// 四个 Tab：CF 优选 / RackNerd 测速 / 中转部署 / 历史报告。
/// 界面保持原生轻量：不堆玻璃层/模糊/动画，流畅耗电优先。
struct RootTabView: View {
    var body: some View {
        TabView {
            ScanView()
                .tabItem { Label("CF 优选", systemImage: "bolt.horizontal") }
            RackNerdView()
                .tabItem { Label("RackNerd", systemImage: "server.rack") }
            RelayView()
                .tabItem { Label("中转部署", systemImage: "arrow.left.arrow.right") }
            HistoryView()
                .tabItem { Label("历史", systemImage: "clock.arrow.circlepath") }
        }
    }
}
