import Foundation

/// App 名称与版本集中放这里（EdgeForge，xiao 2026-12-29 定名；改名只改本文件 +
/// ios/project.yml + 目录名）。界面文案一律引用 displayName，
/// 不要在各处写死 App 名。仓库/项目名 edgeIP-forge 是另一回事，
/// 报告与命令里出现的 edgeIP-forge 指仓库与脚本，不随 App 改名。
enum AppConfig {
    static let displayName = "EdgeForge"
    static let version = "0.1.1"
}
