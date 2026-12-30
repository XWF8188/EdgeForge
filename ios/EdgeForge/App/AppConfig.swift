import Foundation
import SwiftUI

/// App 名称与版本集中放这里（EdgeForge，xiao 2026-12-29 定名；改名只改本文件 +
/// ios/project.yml + 目录名）。界面文案一律引用 displayName，
/// 不要在各处写死 App 名。报告与界面文案统一用 EdgeForge；
/// 唯服务器上已部署的 relay 短码命令名保留原样（见 RelayCommand）。
/// 桌面名不带版本号（project.yml CFBundleDisplayName 只写 EdgeForge），
/// 版本在 App 内设置页底部版本行可见，引用本文件 version。
enum AppConfig {
    static let displayName = "EdgeForge"
    static let version = "0.1.11"

    /// 外观模式的 @AppStorage 键（RootTabView 应用、SettingsView 设置共用）。
    static let appearanceStorageKey = "app.appearance"

    /// 设置页各组折叠状态的 @AppStorage 键（默认展开，用户折叠后持久化）。
    static let backupExpandedStorageKey = "settings.expanded.backup"
    static let cacheExpandedStorageKey = "settings.expanded.cache"
    static let historyExpandedStorageKey = "settings.expanded.history"
}

/// 外观三模式：日间 / 夜间 / 跟随系统（默认跟随系统）。
/// rawValue 即持久化值，不要改已有 case 的 rawValue。
enum AppearanceMode: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: return "跟随系统"
        case .light: return "日间"
        case .dark: return "夜间"
        }
    }

    /// nil = 跟随系统（preferredColorScheme 传 nil 即不强制）。
    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}
