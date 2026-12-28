import Foundation

/// 测速报告历史：存 App 沙盒 Documents/reports/ 下的 .md 文件，
/// 文件名 cf-best-report-<时间>.md（与脚本报告命名一致）。
@MainActor
final class HistoryStore: ObservableObject {
    struct ReportFile: Identifiable, Equatable {
        let url: URL
        let modifiedAt: Date
        var id: String { url.path }
        var name: String { url.lastPathComponent }
    }

    @Published private(set) var files: [ReportFile] = []

    private var directory: URL {
        let documents = FileManager.default.urls(for: .documentDirectory,
                                                 in: .userDomainMask)[0]
        return documents.appendingPathComponent("reports", isDirectory: true)
    }

    init() {
        reload()
    }

    func reload() {
        let manager = FileManager.default
        guard let urls = try? manager.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: [.contentModificationDateKey]) else {
            files = []
            return
        }
        files = urls
            .filter { $0.pathExtension == "md" }
            .map { url in
                let date = (try? url.resourceValues(
                    forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                return ReportFile(url: url, modifiedAt: date)
            }
            .sorted { $0.modifiedAt > $1.modifiedAt }
    }

    /// 保存一份报告，返回文件 URL；失败返回 nil。
    @discardableResult
    func save(report: String, prefix: String = "cf-best-report", now: Date = Date()) -> URL? {
        let manager = FileManager.default
        do {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            var url = directory.appendingPathComponent(
                "\(prefix)-\(formatter.string(from: now)).md")
            // 同一秒内保存两份时加后缀，避免覆盖
            var suffix = 2
            while manager.fileExists(atPath: url.path) {
                url = directory.appendingPathComponent(
                    "\(prefix)-\(formatter.string(from: now))-\(suffix).md")
                suffix += 1
            }
            try report.write(to: url, atomically: true, encoding: .utf8)
            reload()
            return url
        } catch {
            return nil
        }
    }

    func delete(_ file: ReportFile) {
        try? FileManager.default.removeItem(at: file.url)
        reload()
    }

    func content(of file: ReportFile) -> String {
        (try? String(contentsOf: file.url, encoding: .utf8)) ?? "（读取失败）"
    }
}
