import SwiftUI

/// 四个 Tab：CF 优选 / 机房测速（DMIT + RackNerd）/ 中转部署 / 历史报告。
/// 界面保持原生轻量：不堆玻璃层/模糊/动画，流畅耗电优先。
/// 外观三模式（日间/夜间/跟随系统，默认跟随系统）在历史页设置，
/// 这里统一应用 preferredColorScheme。
struct RootTabView: View {
    @AppStorage(AppConfig.appearanceStorageKey)
    private var appearanceRaw = AppearanceMode.system.rawValue

    var body: some View {
        TabView {
            ScanView()
                .tabItem { Label("CF 优选", systemImage: "bolt.horizontal") }
            DatacenterView()
                .tabItem { Label("机房测速", systemImage: "server.rack") }
            RelayView()
                .tabItem { Label("中转部署", systemImage: "arrow.left.arrow.right") }
            HistoryView()
                .tabItem { Label("历史", systemImage: "clock.arrow.circlepath") }
        }
        .preferredColorScheme(
            AppearanceMode(rawValue: appearanceRaw)?.colorScheme)
    }
}
