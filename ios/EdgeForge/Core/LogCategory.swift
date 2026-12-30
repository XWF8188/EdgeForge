import Foundation

/// 历史日志三分类：优选 IP / 机房测速 / 中转部署。
/// 新记录保存时按类选文件名前缀；旧记录无类型字段，按文件名前缀
/// 归类，前缀认不出的再按报告标题推断，仍认不出的归优选 IP
/// （旧版本历史绝大多数是 CF 优选报告）。纯逻辑，可单测。
enum LogCategory: String, CaseIterable, Equatable {
    case cfScan
    case datacenter
    case relay

    var displayName: String {
        switch self {
        case .cfScan: return "优选 IP"
        case .datacenter: return "机房测速"
        case .relay: return "中转部署"
        }
    }

    /// 设置页历史日志三类折叠状态的 AppStorage 键（默认展开=常开，用户折叠后持久化）。
    var expandedStorageKey: String {
        "history.expanded.\(rawValue)"
    }

    /// 新记录默认文件名前缀。优选 IP 沿用旧 cf-best-report，
    /// 与旧记录同前缀；机房测速细分 DMIT/RackNerd 前缀由调用方传。
    var defaultFilePrefix: String {
        switch self {
        case .cfScan: return "cf-best-report"
        case .datacenter: return "datacenter-report"
        case .relay: return "relay-report"
        }
    }

    /// 按文件名前缀推断；认不出返回 nil（再走标题推断）。
    static func infer(fileName: String) -> LogCategory? {
        let name = fileName.lowercased()
        if name.hasPrefix("cf-best-report") || name.hasPrefix("cf-report") {
            return .cfScan
        }
        if name.hasPrefix("dmit-report") || name.hasPrefix("racknerd-report")
            || name.hasPrefix("datacenter-report") {
            return .datacenter
        }
        if name.hasPrefix("relay-report") || name.hasPrefix("deploy-report") {
            return .relay
        }
        return nil
    }

    /// 前缀认不出时按报告开头标题推断；仍认不出归优选 IP。
    static func infer(fileName: String, head: String) -> LogCategory {
        if let byName = infer(fileName: fileName) { return byName }
        let text = head.lowercased()
        if text.contains("dmit") || text.contains("racknerd")
            || text.contains("机房测速") {
            return .datacenter
        }
        if text.contains("中转部署") || text.contains("部署日志")
            || text.contains("一键部署") || text.contains("卸载全部部署") {
            return .relay
        }
        return .cfScan
    }
}
