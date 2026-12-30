import Foundation

/// App 缓存清理（v0.1.10）：只清 Library/Caches、tmp 两个缓存目录
/// 的内容与 URLCache 网络缓存。不碰 Documents（历史日志）、
/// UserDefaults（服务器列表/设置/host key 指纹）与 Keychain
/// （SSH 密码/私钥/口令）。删顶层条目本身，软链只删链接不跟随。
/// tmp 里的导出备份临时文件（edgeforge-backup-*.json）保留不删，
/// 大小统计也排除它，显示即实际可清大小。
enum CacheService {
    /// 缓存目录（仅此两处，新增清理范围先改这里并同步文案）。
    static var directories: [URL] {
        var urls: [URL] = []
        if let caches = FileManager.default.urls(
            for: .cachesDirectory, in: .userDomainMask).first {
            urls.append(caches)
        }
        urls.append(FileManager.default.temporaryDirectory)
        return urls
    }

    /// 保留不删的条目：导出备份临时文件（分享进行中防误删）。
    static func isPreserved(_ url: URL) -> Bool {
        url.lastPathComponent.hasPrefix("edgeforge-backup-")
            && url.pathExtension == "json"
    }

    /// 缓存总大小（字节）：两目录递归文件大小之和（排除保留项）。
    static func totalBytes(directories: [URL] = directories) -> Int64 {
        directories.reduce(0) { $0 + directoryBytes($1) }
    }

    private static func directoryBytes(_ directory: URL) -> Int64 {
        let manager = FileManager.default
        guard let enumerator = manager.enumerator(
            at: directory,
            includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey],
            options: []) else { return 0 }
        var total: Int64 = 0
        for case let url as URL in enumerator {
            let values = try? url.resourceValues(
                forKeys: [.fileSizeKey, .isRegularFileKey])
            if values?.isRegularFile == true, !isPreserved(url) {
                total += Int64(values?.fileSize ?? 0)
            }
        }
        return total
    }

    struct ClearResult: Equatable {
        let freedBytes: Int64
        let failedCount: Int
    }

    /// 清空两目录内容（保留目录本身）+ URLCache。
    /// 逐项删、失败计数不静默，返回实际释放与失败数。
    @discardableResult
    static func clear(directories: [URL] = directories) -> ClearResult {
        let before = totalBytes(directories: directories)
        let manager = FileManager.default
        var failed = 0
        for directory in directories {
            let items = (try? manager.contentsOfDirectory(
                at: directory, includingPropertiesForKeys: nil)) ?? []
            for item in items where !isPreserved(item) {
                do {
                    try manager.removeItem(at: item)
                } catch {
                    failed += 1
                }
            }
        }
        URLCache.shared.removeAllCachedResponses()
        let after = totalBytes(directories: directories)
        return ClearResult(freedBytes: max(0, before - after),
                           failedCount: failed)
    }

    /// 字节数格式化（B/KB/MB/GB，1024 进制，一位小数）。
    static func formatBytes(_ bytes: Int64) -> String {
        if bytes < 1024 { return "\(bytes) B" }
        let units = ["KB", "MB", "GB", "TB"]
        var value = Double(bytes) / 1024
        var unit = units[0]
        for next in units.dropFirst() {
            if value < 1024 { break }
            value /= 1024
            unit = next
        }
        return String(format: "%.1f %@", value, unit)
    }
}
